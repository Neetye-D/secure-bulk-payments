#!/usr/bin/env python3
"""
paycrypto.py - cryptography layer for the bulk-payments project (CST4067).

What it does
  * Confidentiality (Week 2, symmetric crypto): the sort code and account number of
    every payment line are encrypted with AES-256-GCM. The 256-bit data key lives in
    Azure Key Vault and is read at run time with the VM's managed identity, so it is
    never written to disk or into code.
  * Integrity / non-repudiation (Week 3, asymmetric crypto): each encrypted batch file
    is signed with the Maker's RSA-3072 private key using RSA-PSS with SHA-256.
    Anyone with the public key can verify that the file is unchanged and who signed it.

Design choices worth explaining in the report
  * GCM is authenticated encryption: decryption fails if a ciphertext is altered.
  * A fresh random 96-bit nonce is used for every field (never reuse a nonce with GCM).
  * Associated data = "batch_id|line_no|field" binds each ciphertext to its own row and
    column, so an attacker cannot swap an encrypted account number between lines.
  * The signature covers the whole encrypted file, so any added, removed or edited line
    is detected before processing.

Commands
  python paycrypto.py init-key                     # one-off: create data key in Key Vault
  python paycrypto.py gen-signing-key --user maker06
  python paycrypto.py encrypt  IN.csv OUT.csv
  python paycrypto.py decrypt  IN.csv OUT.csv
  python paycrypto.py sign     FILE --user maker06
  python paycrypto.py verify   FILE --user maker06
  python paycrypto.py selftest                     # offline test of every control
"""
import argparse
import base64
import csv
import os
import sys
import tempfile

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_URL = os.environ.get("KEYVAULT_URL", "https://kv-m00849148.vault.azure.net")
DATA_KEY_SECRET = "payments-data-key"
KEY_DIR = os.path.expanduser(os.environ.get("KEY_DIR", "~/cst4067-project/keys"))
SENSITIVE = ["sort_code", "account_number"]          # fields encrypted at field level


# ------------------------------------------------------------------ data key (Key Vault)
def _secret_client():
    from azure.identity import ManagedIdentityCredential   # the VM's own identity
    from azure.keyvault.secrets import SecretClient
    return SecretClient(vault_url=VAULT_URL, credential=ManagedIdentityCredential())


def init_data_key():
    """Create a random 256-bit key and store it in Key Vault (run once).
    Needs a write role for a few minutes only (Key Vault Secrets Officer)."""
    client = _secret_client()
    try:
        client.get_secret(DATA_KEY_SECRET)
        print(f"'{DATA_KEY_SECRET}' already exists in Key Vault - not replaced.")
        return
    except Exception:
        pass
    key = AESGCM.generate_key(bit_length=256)
    client.set_secret(DATA_KEY_SECRET, base64.b64encode(key).decode(), content_type="AES-256 key (base64)")
    print(f"Created '{DATA_KEY_SECRET}' in {VAULT_URL} (value never printed).")


def load_data_key():
    value = _secret_client().get_secret(DATA_KEY_SECRET).value
    key = base64.b64decode(value)
    if len(key) != 32:
        raise ValueError("data key must be 32 bytes (AES-256)")
    return key


# ------------------------------------------------------------------ field encryption
def _aad(row, field):
    return f"{row['batch_id']}|{row['line_no']}|{field}".encode()


def encrypt_value(aes, row, field):
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, row[field].encode(), _aad(row, field))
    return base64.b64encode(nonce + ct).decode()


def decrypt_value(aes, row, field):
    blob = base64.b64decode(row[field + "_enc"])
    return aes.decrypt(blob[:12], blob[12:], _aad(row, field)).decode()


def encrypt_csv(src, dst, key):
    aes = AESGCM(key)
    with open(src, newline="", encoding="utf-8") as fi, open(dst, "w", newline="", encoding="utf-8") as fo:
        reader = csv.DictReader(fi)
        out_fields = [f + "_enc" if f in SENSITIVE else f for f in reader.fieldnames]
        writer = csv.DictWriter(fo, fieldnames=out_fields)
        writer.writeheader()
        n = 0
        for row in reader:
            out = {k: v for k, v in row.items() if k not in SENSITIVE}
            for f in SENSITIVE:
                out[f + "_enc"] = encrypt_value(aes, row, f)
            writer.writerow(out)
            n += 1
    return n


def decrypt_csv(src, dst, key):
    aes = AESGCM(key)
    with open(src, newline="", encoding="utf-8") as fi, open(dst, "w", newline="", encoding="utf-8") as fo:
        reader = csv.DictReader(fi)
        out_fields = [f[:-4] if f.endswith("_enc") else f for f in reader.fieldnames]
        writer = csv.DictWriter(fo, fieldnames=out_fields)
        writer.writeheader()
        n = 0
        for row in reader:
            out = {k: v for k, v in row.items() if not k.endswith("_enc")}
            for f in SENSITIVE:
                out[f] = decrypt_value(aes, row, f)       # raises InvalidTag if tampered
            writer.writerow({k: out[k] for k in out_fields})
            n += 1
    return n


# ------------------------------------------------------------------ signatures
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def key_paths(user):
    return os.path.join(KEY_DIR, f"{user}_private.pem"), os.path.join(KEY_DIR, f"{user}_public.pem")


def gen_signing_key(user):
    os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
    priv_path, pub_path = key_paths(user)
    if os.path.exists(priv_path):
        print(f"Key for {user} already exists: {priv_path}")
        return
    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # owner read/write only
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    with open(pub_path, "wb") as f:
        f.write(priv.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"RSA-3072 key pair for {user}:\n  private {priv_path} (mode 600)\n  public  {pub_path}")


def sign_file(path, priv):
    with open(path, "rb") as f:
        sig = priv.sign(f.read(), PSS, hashes.SHA256())
    with open(path + ".sig", "wb") as f:
        f.write(base64.b64encode(sig))
    return path + ".sig"


def verify_file(path, pub):
    with open(path, "rb") as f:
        data = f.read()
    with open(path + ".sig", "rb") as f:
        sig = base64.b64decode(f.read())
    try:
        pub.verify(sig, data, PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def load_private(user):
    with open(key_paths(user)[0], "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public(user):
    with open(key_paths(user)[1], "rb") as f:
        return serialization.load_pem_public_key(f.read())


# ------------------------------------------------------------------ self-test
def selftest(sample=None):
    """Offline test of every control with a temporary key; prints PASS/FAIL lines."""
    results = []

    def check(name, ok):
        results.append(ok)
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")

    key = AESGCM.generate_key(bit_length=256)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pub = priv.public_key()
    with tempfile.TemporaryDirectory() as d:
        src = sample or os.path.join(d, "plain.csv")
        if not sample:
            with open(src, "w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["batch_id", "line_no", "beneficiary_name", "sort_code", "account_number", "amount"])
                w.writerow(["B1", "1", "Test Person", "123456", "12345678", "100.00"])
                w.writerow(["B1", "2", "Other Person", "654321", "87654321", "200.00"])
        enc, dec = os.path.join(d, "enc.csv"), os.path.join(d, "dec.csv")
        n = encrypt_csv(src, enc, key)
        text = open(enc).read()
        plain_rows = list(csv.DictReader(open(src)))
        check(f"encrypted {n} rows; no plaintext account numbers in output",
              not any(r["account_number"] in text for r in plain_rows))
        decrypt_csv(enc, dec, key)
        dec_rows = list(csv.DictReader(open(dec)))
        check("decryption restores the original values",
              all(a[f] == b[f] for a, b in zip(plain_rows, dec_rows) for f in SENSITIVE))
        try:
            decrypt_csv(enc, dec, AESGCM.generate_key(bit_length=256))
            check("wrong key is rejected", False)
        except InvalidTag:
            check("wrong key is rejected", True)
        rows = list(csv.DictReader(open(enc)))
        rows[0]["account_number_enc"], rows[1]["account_number_enc"] = \
            rows[1]["account_number_enc"], rows[0]["account_number_enc"]
        swapped = os.path.join(d, "swapped.csv")
        with open(swapped, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=rows[0].keys())
            w.writeheader(); w.writerows(rows)
        try:
            decrypt_csv(swapped, dec, key)
            check("ciphertext swapped between rows is rejected (AAD binding)", False)
        except InvalidTag:
            check("ciphertext swapped between rows is rejected (AAD binding)", True)
        sign_file(enc, priv)
        check("valid signature is accepted", verify_file(enc, pub))
        with open(enc, "a") as f:
            f.write("B1,99,maker99,,,,,,999999.00,GBP,,,,\n")      # attacker adds a line
        check("tampered file (extra line) is rejected", not verify_file(enc, pub))
        other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        sign_file(enc, other)
        check("signature from a different user's key is rejected", not verify_file(enc, pub))
    print(f"Self-test: {sum(results)}/{len(results)} passed")
    return all(results)


# ------------------------------------------------------------------ CLI
def main():
    p = argparse.ArgumentParser(description="Bulk-payment cryptography layer")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-key")
    g = sub.add_parser("gen-signing-key"); g.add_argument("--user", required=True)
    for c in ("encrypt", "decrypt"):
        s = sub.add_parser(c); s.add_argument("src"); s.add_argument("dst")
    for c in ("sign", "verify"):
        s = sub.add_parser(c); s.add_argument("file"); s.add_argument("--user", required=True)
    t = sub.add_parser("selftest"); t.add_argument("--sample", help="optional plaintext CSV to test with")
    a = p.parse_args()

    if a.cmd == "init-key":
        init_data_key()
    elif a.cmd == "gen-signing-key":
        gen_signing_key(a.user)
    elif a.cmd == "encrypt":
        print(f"Encrypted {encrypt_csv(a.src, a.dst, load_data_key())} rows -> {a.dst}")
    elif a.cmd == "decrypt":
        print(f"Decrypted {decrypt_csv(a.src, a.dst, load_data_key())} rows -> {a.dst}")
    elif a.cmd == "sign":
        print(f"Signature written: {sign_file(a.file, load_private(a.user))}")
    elif a.cmd == "verify":
        ok = verify_file(a.file, load_public(a.user))
        print("Signature VALID" if ok else "Signature INVALID - file rejected")
        sys.exit(0 if ok else 1)
    elif a.cmd == "selftest":
        sys.exit(0 if selftest(a.sample) else 1)


if __name__ == "__main__":
    main()

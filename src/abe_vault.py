#!/usr/bin/env python3
"""
abe_vault.py - Phase 9b: Ciphertext-Policy Attribute-Based Encryption (CP-ABE) for approved
payment batches (CST4067).

The problem it solves (lessons-log entry 23)
  Until now every file was protected by ONE AES data key in Key Vault, and the VM's managed
  identity can read that key. So any OS user on the VM, and the admin, could in principle
  decrypt every batch. Linux groups protected the *workflow*, not the *data*.

  CP-ABE puts the access rule INSIDE the ciphertext. When a batch is approved, its release
  copy is encrypted under a policy such as
        (CHECKER or AUDITOR) and HIGHVALUE and E202612
  Each user holds a personal key that carries their attributes (e.g. AUDITOR, HIGHVALUE,
  E202612). Decryption works only if the user's attributes satisfy the policy. This is enforced
  by mathematics (bilinear pairings), not by an 'if' in the program, so it still holds if
  someone downloads the blob directly from storage or copies the database.

Scheme and library
  * FAME (Agrawal & Chase, ACM CCS 2017) from the Charm library (charm-crypto-framework 0.62),
    on the BN254 pairing curve. Charm was the library named in the Week 7 checkpoint (O5).
  * Hybrid encryption (like PGP/TLS): a random group element K is ABE-encrypted; SHA-256(K)
    is the AES-256-GCM key that encrypts the actual file. ABE is slow, AES is fast.
  * The AES-GCM associated data binds the ciphertext to its batch id and policy text, so a
    ciphertext cannot be relabelled or moved to another batch without detection.

Attributes (from policy.json, so they always match the Linux groups used by RBAC/MLS)
  role       MAKER, CHECKER, AUDITOR, ADMIN  (role attributes only for roles that read)
  clearance  ROUTINE, HIGHVALUE              (MLS level turned into an attribute)
  epoch      e.g. E202612                     (key period: revocation = move to a new epoch and
                                               issue keys only to users who still qualify)

Who holds what
  * Attribute authority = the admin, using sudo. The MASTER key lives in /root/bulkpay-abe/
    (root only, mode 600). It can create any key: this 'key escrow' is a known property of
    single-authority ABE and is listed as a limitation (multi-authority ABE removes it).
  * Public parameters: /opt/bulkpay/abe/public.key (readable by the app group).
  * Each user's key: ~/.bulkpay/abe_user.key (owner only, mode 600).

Commands (as root: sudo /opt/bulkpay/.venv/bin/python /opt/bulkpay/src/abe_vault.py ...)
  setup                 create the master key and public parameters (once)
  keygen USER           issue USER a key from their Linux groups (re-run after group changes)
  selftest              access/denial, tamper, collusion and revocation checks (no Azure needed)
  bench                 timings and sizes for policies of 2..16 attributes
"""
import argparse
import base64
import grp
import hashlib
import json
import os
import pwd
import sys
import time

from charm.core.engine.util import bytesToObject, objectToBytes
from charm.schemes.abenc.ac17 import AC17CPABE
from charm.toolbox.pairinggroup import GT, PairingGroup
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE = os.environ.get("BULKPAY_HOME", "/opt/bulkpay")
POLICY_PATH = os.environ.get("BULKPAY_POLICY", os.path.join(BASE, "policy.json"))
PUBLIC_PATH = os.environ.get("ABE_PUBLIC", os.path.join(BASE, "abe", "public.key"))
MASTER_PATH = os.environ.get("ABE_MASTER", "/root/bulkpay-abe/master.key")
CURVE = "BN254"
FORMAT = "bulkpay-abe-v1"


class AccessDenied(Exception):
    """The key's attributes do not satisfy the ciphertext policy (or the data was altered)."""


# ------------------------------------------------------------------ scheme objects
def scheme():
    group = PairingGroup(CURVE)
    return group, AC17CPABE(group, 2)                 # k = 2 (the paper's recommended setting)


def _dump(obj, group):
    return objectToBytes(obj, group)                  # Charm's serialisation (base64 of pickled elements)


def _load(raw, group):
    return bytesToObject(raw, group)


def _write_private(path, data, uid=None, gid=None):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # never world-readable, even briefly
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    if uid is not None:
        os.chown(os.path.dirname(path), uid, gid)
        os.chown(path, uid, gid)


# ------------------------------------------------------------------ policy.json -> attributes
def load_abe_policy(path=None):
    with open(path or POLICY_PATH, encoding="utf-8") as f:
        p = json.load(f)
    if "abe" not in p:
        raise ValueError("policy.json has no 'abe' section")
    return p


def attributes_for_groups(groups, p):
    """Turn Linux groups into ABE attributes with the same rules as RBAC/MLS in workflow.py."""
    abe = p["abe"]
    roles = {p["group_roles"][g] for g in groups if g in p["group_roles"]}
    attrs = {abe["role_attributes"][r] for r in roles if r in abe["role_attributes"]}
    levels = p["levels"]
    cleared = [p["clearance_groups"][g] for g in groups if g in p["clearance_groups"]]
    clearance = max(cleared + [p["default_clearance"]], key=lambda c: levels[c])
    # MLS: a user cleared for a level also holds every level below it
    attrs |= {abe["clearance_attributes"][lv] for lv in levels if levels[lv] <= levels[clearance]}
    attrs.add(abe["epoch"])
    return sorted(attrs)


def policy_for(classification, p):
    abe = p["abe"]
    return f"({abe['batch_policies'][classification]}) and {abe['epoch']}"


def linux_groups(user):
    gid = pwd.getpwnam(user).pw_gid
    return {g.gr_name for g in grp.getgrall() if user in g.gr_mem} | {grp.getgrgid(gid).gr_name}


# ------------------------------------------------------------------ hybrid encrypt / decrypt
def seal(data, policy, label, pk, group=None, abe=None):
    """Encrypt bytes so that only keys whose attributes satisfy `policy` can open them."""
    if group is None:
        group, abe = scheme()
    k = group.random(GT)                               # random session secret in the target group
    ct = abe.encrypt(pk, k, policy)                    # the slow, policy-enforcing part
    ct.pop("policy")                                   # stored as text below, re-parsed on open
    aes_key = hashlib.sha256(group.serialize(k)).digest()
    nonce = os.urandom(12)
    aad = f"{FORMAT}|{label}|{policy}".encode()        # binds ciphertext to batch id and policy
    body = AESGCM(aes_key).encrypt(nonce, data, aad)
    env = {"format": FORMAT, "scheme": f"FAME-AC17/{CURVE}", "label": label, "policy": policy,
           "abe_ct": _dump(ct, group).decode(), "nonce": base64.b64encode(nonce).decode(),
           "body": base64.b64encode(body).decode()}
    return json.dumps(env).encode()


def open_sealed(blob, sk, pk, group=None, abe=None):
    """Return the plaintext, or raise AccessDenied. Never returns partial data."""
    if group is None:
        group, abe = scheme()
    env = json.loads(blob)
    if env.get("format") != FORMAT:
        raise ValueError("not a bulkpay ABE file")
    ct = _load(env["abe_ct"].encode(), group)
    ct["policy"] = abe.util.createPolicy(env["policy"])
    if not abe.util.prune(ct["policy"], sk["attr_list"]):
        raise AccessDenied(f"attributes {sk['attr_list']} do not satisfy policy '{env['policy']}'")
    try:
        k = abe.decrypt(pk, ct, sk)
    except Exception:                                  # malformed or mismatched key parts
        raise AccessDenied("ABE decryption failed: key parts do not match this ciphertext")
    if k is None:
        raise AccessDenied("ABE decryption failed")
    aes_key = hashlib.sha256(group.serialize(k)).digest()
    aad = f"{FORMAT}|{env['label']}|{env['policy']}".encode()
    try:
        return AESGCM(aes_key).decrypt(base64.b64decode(env["nonce"]), base64.b64decode(env["body"]), aad)
    except Exception:                                  # InvalidTag: wrong key material or altered file
        raise AccessDenied("decryption failed: key does not match or the file/policy was altered")


def peek_policy(blob):
    return json.loads(blob)["policy"]


# ------------------------------------------------------------------ key files
def load_public(path=None):
    group, abe = scheme()
    with open(path or PUBLIC_PATH, "rb") as f:
        return _load(f.read(), group), group, abe


def load_user_key(path=None):
    path = path or os.environ.get("ABE_KEY") or os.path.expanduser("~/.bulkpay/abe_user.key")
    group, _ = scheme()
    with open(path, "rb") as f:
        return _load(f.read(), group)


# ------------------------------------------------------------------ admin commands
def cmd_setup(a):
    if os.path.exists(MASTER_PATH) and not a.force:
        print(f"Master key already exists at {MASTER_PATH} (use --force to replace ALL keys)")
        return 1
    group, abe = scheme()
    t = time.perf_counter()
    pk, msk = abe.setup()
    ms = (time.perf_counter() - t) * 1000
    _write_private(MASTER_PATH, _dump(msk, group))
    os.makedirs(os.path.dirname(PUBLIC_PATH), exist_ok=True)
    with open(PUBLIC_PATH, "wb") as f:
        f.write(_dump(pk, group))
    try:                                               # public parameters readable by the app group
        os.chown(os.path.dirname(PUBLIC_PATH), 0, grp.getgrnam("bp-app").gr_gid)
        os.chown(PUBLIC_PATH, 0, grp.getgrnam("bp-app").gr_gid)
        os.chmod(os.path.dirname(PUBLIC_PATH), 0o750)
        os.chmod(PUBLIC_PATH, 0o640)
    except (KeyError, PermissionError):
        pass
    print(f"FAME/{CURVE} set up in {ms:.0f} ms")
    print(f"  master key (root only, 600): {MASTER_PATH}")
    print(f"  public parameters (root:bp-app, 640): {PUBLIC_PATH}")
    return 0


def cmd_keygen(a):
    p = load_abe_policy()
    group, abe = scheme()
    with open(MASTER_PATH, "rb") as f:
        msk = _load(f.read(), group)
    with open(PUBLIC_PATH, "rb") as f:
        pk = _load(f.read(), group)
    attrs = attributes_for_groups(linux_groups(a.user), p)
    sk = abe.keygen(pk, msk, attrs)
    pw = pwd.getpwnam(a.user)
    path = os.path.join(pw.pw_dir, ".bulkpay", "abe_user.key")
    _write_private(path, _dump(sk, group), pw.pw_uid, pw.pw_gid)
    print(f"key issued to {a.user}: attributes {attrs}")
    print(f"  saved to {path} (owner {a.user}, mode 600)")
    return 0


def cmd_selftest(a):
    """Offline checks with a throw-away authority (does not touch the real keys)."""
    group, abe = scheme()
    pk, msk = abe.setup()
    p = {"group_roles": {"bp-maker": "maker", "bp-checker": "checker", "bp-auditor": "auditor"},
         "levels": {"Routine": 0, "High-value": 1}, "clearance_groups": {"bp-clear-high": "High-value"},
         "default_clearance": "Routine",
         "abe": {"epoch": "E202612", "role_attributes": {"maker": "MAKER", "checker": "CHECKER", "auditor": "AUDITOR"},
                 "clearance_attributes": {"Routine": "ROUTINE", "High-value": "HIGHVALUE"},
                 "batch_policies": {"Routine": "CHECKER or AUDITOR",
                                    "High-value": "(CHECKER or AUDITOR) and HIGHVALUE"}}}
    users = {"checker01": {"bp-checker"}, "checker02": {"bp-checker", "bp-clear-high"},
             "auditor01": {"bp-auditor", "bp-clear-high"}, "maker06": {"bp-maker"}}
    keys = {u: abe.keygen(pk, msk, attributes_for_groups(g, p)) for u, g in users.items()}
    data = b"batch_id,line_no,amount\nB1,1,25000.00\n"
    results = []

    def check(name, ok):
        results.append(ok)
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")

    def can_open(blob, sk):
        try:
            return open_sealed(blob, sk, pk, group, abe) == data
        except AccessDenied:
            return False

    routine = seal(data, policy_for("Routine", p), "B-R", pk, group, abe)
    high = seal(data, policy_for("High-value", p), "B-H", pk, group, abe)
    check("checker01 (CHECKER, ROUTINE) opens a Routine batch", can_open(routine, keys["checker01"]))
    check("checker01 cannot open a High-value batch", not can_open(high, keys["checker01"]))
    check("checker02 (CHECKER, HIGHVALUE) opens a High-value batch", can_open(high, keys["checker02"]))
    check("auditor01 (AUDITOR, HIGHVALUE) opens both", can_open(high, keys["auditor01"]) and can_open(routine, keys["auditor01"]))
    check("maker06 cannot open even a Routine batch", not can_open(routine, keys["maker06"]))
    # tampering: change one byte of the AES body, or relabel the ciphertext to another batch
    env = json.loads(high)
    body = bytearray(base64.b64decode(env["body"])); body[0] ^= 1
    env["body"] = base64.b64encode(bytes(body)).decode()
    check("a flipped bit in the file is detected", not can_open(json.dumps(env).encode(), keys["auditor01"]))
    env = json.loads(high); env["label"] = "B-OTHER"
    check("moving the ciphertext to another batch id is detected", not can_open(json.dumps(env).encode(), keys["auditor01"]))
    env = json.loads(high); env["policy"] = policy_for("Routine", p)
    check("rewriting the policy text to a weaker one does not help", not can_open(json.dumps(env).encode(), keys["checker01"]))
    # collusion: checker01 (has CHECKER) and maker06 pool their keys; neither alone has HIGHVALUE.
    # A third user, 'clerk', has HIGHVALUE but no reading role. Pooling key parts must fail.
    clerk = abe.keygen(pk, msk, ["MAKER", "HIGHVALUE", "ROUTINE", "E202612"])
    pooled = {"attr_list": sorted(set(keys["checker01"]["attr_list"]) | {"HIGHVALUE"}),
              "K_0": keys["checker01"]["K_0"], "Kp": keys["checker01"]["Kp"],
              "K": {**clerk["K"], **keys["checker01"]["K"]}}
    check("collusion: checker01 + a HIGHVALUE clerk pooling key parts cannot open High-value",
          not can_open(high, pooled))
    # revocation by epoch: new period E202701; a key from the old epoch cannot open new files
    p2 = json.loads(json.dumps(p)); p2["abe"]["epoch"] = "E202701"
    new_file = seal(data, policy_for("High-value", p2), "B-N", pk, group, abe)
    check("revocation: an old-epoch key (E202612) cannot open a new-epoch file", not can_open(new_file, keys["auditor01"]))
    renewed = abe.keygen(pk, msk, attributes_for_groups(users["auditor01"], p2))
    check("revocation: a re-issued key (E202701) can", can_open(new_file, renewed))
    print(f"selftest: {sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


def cmd_bench(a):
    group, abe = scheme()
    pk, msk = abe.setup()
    data = os.urandom(a.size)
    rows = []
    for n in (2, 4, 8, 16):
        attrs = [f"A{i}" for i in range(n)]
        policy = " and ".join(attrs)
        times = {"keygen": [], "seal": [], "open": []}
        for _ in range(a.reps):
            t = time.perf_counter(); sk = abe.keygen(pk, msk, attrs); times["keygen"].append(time.perf_counter() - t)
            t = time.perf_counter(); blob = seal(data, policy, "bench", pk, group, abe); times["seal"].append(time.perf_counter() - t)
            t = time.perf_counter(); out = open_sealed(blob, sk, pk, group, abe); times["open"].append(time.perf_counter() - t)
            assert out == data
        rows.append({"attributes_in_policy": n, **{f"{k}_ms": round(1000 * sorted(v)[len(v) // 2], 1) for k, v in times.items()},
                     "overhead_bytes": len(blob) - a.size, "user_key_bytes": len(_dump(sk, group))})
    print(f"FAME/{CURVE}, payload {a.size:,} bytes, median of {a.reps} runs")
    cols = list(rows[0])
    print("  ".join(cols))
    for r in rows:
        print("  ".join(str(r[c]).rjust(len(c)) for c in cols))
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"curve": CURVE, "payload_bytes": a.size, "reps": a.reps, "rows": rows}, f, indent=2)
        print(f"saved {a.json}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="abe_vault", description="CP-ABE attribute authority (Phase 9b)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup"); s.add_argument("--force", action="store_true")
    k = sub.add_parser("keygen"); k.add_argument("user")
    sub.add_parser("selftest")
    b = sub.add_parser("bench"); b.add_argument("--size", type=int, default=15_000)
    b.add_argument("--reps", type=int, default=5); b.add_argument("--json", default="")
    a = ap.parse_args(argv)
    if a.cmd in ("setup", "keygen") and os.geteuid() != 0:
        print("run as root (sudo): only the attribute authority may use the master key")
        return 3
    return {"setup": cmd_setup, "keygen": cmd_keygen, "selftest": cmd_selftest, "bench": cmd_bench}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())

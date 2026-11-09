#!/usr/bin/env python3
"""
batchstore.py - batch submission workflow and MongoDB record keeping (CST4067 project).

submit pipeline for one bulk-payment file (Maker):
  1. validate every line (sort code, account number, amount, currency) -> summary
  2. compute a content fingerprint = HMAC-SHA256(data key, canonical payment lines).
     It ignores batch id and timestamps, so a REPLAYED batch (same payments, new id)
     produces the same fingerprint and is rejected by a UNIQUE index in MongoDB.
     HMAC (not a plain hash) is used so the stored fingerprint reveals nothing about
     the payment details to someone who reads the database.
  3. encrypt sort codes / account numbers (AES-256-GCM, paycrypto.py)
  4. sign the encrypted file with the Maker's RSA key (RSA-PSS, paycrypto.py)
  5. upload file + signature to Blob Storage container 'raw' (managed identity, HTTPS)
  6. insert the batch record in MongoDB with status 'Submitted'

The MongoDB password is read from Key Vault at run time and never stored in code.

Commands
  python batchstore.py init                       # collection, schema validation, indexes
  python batchstore.py submit FILE.csv --user maker06
  python batchstore.py list
"""
import argparse
import csv
import datetime as dt
import hashlib
import hmac
import os
import re
import sys
import tempfile
from urllib.parse import quote_plus

import paycrypto

STORAGE_URL = os.environ.get("STORAGE_URL", "https://cst4067m00849148.blob.core.windows.net")
RAW_CONTAINER = "raw"
DB_NAME = "bulkpay"
DB_USER = "bulkpay_app"
DB_PW_SECRET = "mongo-app-password"

# ------------------------------------------------------------------ validation (pure Python)
SORT_RE, ACC_RE = re.compile(r"^\d{6}$"), re.compile(r"^\d{8}$")


def validate_rows(rows):
    """Return (summary, cleaned rows). Format noise is cleaned; real errors are counted."""
    errors = {"BAD_SORT_CODE": 0, "BAD_ACCOUNT": 0, "NON_POSITIVE_AMOUNT": 0,
              "BAD_CURRENCY": 0, "DUPLICATE_LINE": 0}
    seen, cleaned = set(), []
    for r in rows:
        r = {k: (v.strip() if isinstance(v, str) else v) for k, v in r.items()}
        r["beneficiary_name"] = " ".join(r["beneficiary_name"].split()).title()
        r["payment_ref"] = " ".join(r["payment_ref"].split()).upper()
        if not SORT_RE.match(r["sort_code"]):
            errors["BAD_SORT_CODE"] += 1
        if not ACC_RE.match(r["account_number"]):
            errors["BAD_ACCOUNT"] += 1
        try:
            if float(r["amount"]) <= 0:
                errors["NON_POSITIVE_AMOUNT"] += 1
        except ValueError:
            errors["NON_POSITIVE_AMOUNT"] += 1
        if r["currency"].upper() != "GBP":
            errors["BAD_CURRENCY"] += 1
        key = (r["sort_code"], r["account_number"], r["amount"], r["payment_ref"])
        if key in seen:
            errors["DUPLICATE_LINE"] += 1
        seen.add(key)
        cleaned.append(r)
    summary = {"lines": len(rows), "errors": errors, "error_lines": sum(errors.values()),
               "valid": sum(errors.values()) == 0}
    return summary, cleaned


def fingerprint(rows, key):
    """Keyed fingerprint of the payment content only (order-independent)."""
    canon = sorted(f"{r['sort_code']}|{r['account_number']}|{r['amount']}|{r['payment_ref']}" for r in rows)
    return hmac.new(key, "\n".join(canon).encode(), hashlib.sha256).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ MongoDB
def db():
    from pymongo import MongoClient
    pw = paycrypto._secret_client().get_secret(DB_PW_SECRET).value
    uri = f"mongodb://{quote_plus(DB_USER)}:{quote_plus(pw)}@127.0.0.1:27017/{DB_NAME}?authSource={DB_NAME}"
    return MongoClient(uri, serverSelectionTimeoutMS=5000)[DB_NAME]


BATCH_SCHEMA = {"$jsonSchema": {
    "bsonType": "object",
    "required": ["batch_id", "submitted_by", "status", "fingerprint", "file_sha256",
                 "blob_path", "line_count", "total_amount", "classification", "submitted_at"],
    "properties": {
        "batch_id": {"bsonType": "string"},
        "submitted_by": {"bsonType": "string"},
        "status": {"enum": ["Submitted", "Approved", "Rejected", "Processed"]},
        "fingerprint": {"bsonType": "string", "minLength": 64, "maxLength": 64},
        "file_sha256": {"bsonType": "string", "minLength": 64, "maxLength": 64},
        "line_count": {"bsonType": "int", "minimum": 1},
        "total_amount": {"bsonType": "double"},
        "classification": {"enum": ["Routine", "High-value"]},
    }}}


def init_db():
    d = db()
    if "batches" not in d.list_collection_names():
        d.create_collection("batches", validator=BATCH_SCHEMA, validationLevel="strict")
    else:
        d.command("collMod", "batches", validator=BATCH_SCHEMA, validationLevel="strict")
    d.batches.create_index("batch_id", unique=True)
    d.batches.create_index("fingerprint", unique=True)          # blocks replayed batches
    d.batches.create_index([("status", 1), ("submitted_at", -1)])
    print("Collection 'batches' ready: schema validation + unique indexes on batch_id and fingerprint")
    for ix in d.batches.list_indexes():
        print("  index:", ix["name"], dict(ix["key"]), "unique" if ix.get("unique") else "")


# ------------------------------------------------------------------ submit
def submit(path, user):
    from pymongo.errors import DuplicateKeyError
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    batch_id = rows[0]["batch_id"]
    summary, cleaned = validate_rows(rows)
    key = paycrypto.load_data_key()
    fp = fingerprint(cleaned, key)
    d = db()

    if d.batches.find_one({"fingerprint": fp}, {"_id": 1}):
        print(f"REJECTED {batch_id}: identical payment content already submitted (replay/duplicate).")
        return 2

    with tempfile.TemporaryDirectory() as tmp:
        clean_csv, enc_csv = os.path.join(tmp, "clean.csv"), os.path.join(tmp, f"{batch_id}.csv")
        with open(clean_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=rows[0].keys())
            w.writeheader(); w.writerows(cleaned)
        paycrypto.encrypt_csv(clean_csv, enc_csv, key)
        paycrypto.sign_file(enc_csv, paycrypto.load_private(user))
        file_hash = sha256_file(enc_csv)
        blob_path = f"{dt.date.today():%Y/%m/%d}/{batch_id}.csv"
        upload(enc_csv, blob_path)
        upload(enc_csv + ".sig", blob_path + ".sig")

    amounts = [float(r["amount"]) for r in cleaned if _is_float(r["amount"])]
    doc = {"batch_id": batch_id, "submitted_by": user, "status": "Submitted",
           "fingerprint": fp, "file_sha256": file_hash, "blob_path": f"{RAW_CONTAINER}/{blob_path}",
           "signature_path": f"{RAW_CONTAINER}/{blob_path}.sig", "line_count": len(rows),
           "total_amount": round(sum(amounts), 2), "classification": rows[0]["classification"],
           "payment_type": rows[0]["payment_type"], "validation": summary,
           "submitted_at": dt.datetime.now(dt.timezone.utc), "history": [
               {"action": "Submitted", "by": user, "at": dt.datetime.now(dt.timezone.utc)}]}
    try:
        d.batches.insert_one(doc)
    except DuplicateKeyError:
        print(f"REJECTED {batch_id}: duplicate batch id or fingerprint (unique index).")
        return 2
    v = summary
    print(f"SUBMITTED {batch_id} by {user}: {len(rows)} lines, £{doc['total_amount']:,.2f}, "
          f"{doc['classification']}, validation {'OK' if v['valid'] else 'ISSUES ' + str({k: n for k, n in v['errors'].items() if n})}")
    print(f"  blob: {doc['blob_path']} (+ .sig)   sha256: {file_hash[:16]}...   fingerprint: {fp[:16]}...")
    return 0


def _is_float(s):
    try:
        float(s); return True
    except ValueError:
        return False


def upload(local, blob_name):
    from azure.identity import ManagedIdentityCredential
    from azure.storage.blob import BlobServiceClient
    svc = BlobServiceClient(account_url=STORAGE_URL, credential=ManagedIdentityCredential())
    with open(local, "rb") as f:
        svc.get_blob_client(RAW_CONTAINER, blob_name).upload_blob(f, overwrite=False)


def list_batches():
    for b in db().batches.find({}, {"_id": 0, "batch_id": 1, "submitted_by": 1, "status": 1,
                                    "line_count": 1, "total_amount": 1, "classification": 1}).sort("submitted_at", 1):
        print(f"{b['batch_id']:<16} {b['status']:<10} {b['submitted_by']:<8} {b['line_count']:>5} lines  "
              f"£{b['total_amount']:>14,.2f}  {b['classification']}")


def main():
    p = argparse.ArgumentParser(description="Bulk-payment batch store")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    s = sub.add_parser("submit"); s.add_argument("file"); s.add_argument("--user", required=True)
    sub.add_parser("list")
    a = p.parse_args()
    if a.cmd == "init":
        init_db()
    elif a.cmd == "submit":
        sys.exit(submit(a.file, a.user))
    elif a.cmd == "list":
        list_batches()


if __name__ == "__main__":
    main()

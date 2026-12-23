#!/usr/bin/env python3
"""
anchor_attack_demo.py - insider attacks used to test the WORM anchors (workflow v1.5).

It plays an administrator who can read the Key Vault data key through the VM identity, which
is the one person the HMAC audit chain on its own cannot stop. Run it ONLY on the demo database.
Every change is backed up to a file first, and 'restore' puts the original documents back.

  rebuild-chain --drop SEQ   delete audit entry SEQ and re-compute every MAC after it with the
                             real audit key, so 'audit --verify' finds the chain itself intact
  drop-release RELEASE_ID    delete one DP release from the ledger (this would hand back its
                             epsilon budget)
  restore                    put back everything saved by the last attack
  worm-probe ANCHOR_NAME     try to overwrite and then delete an anchor blob with the VM identity;
                             both must be refused by the immutability policy
"""
import argparse
import json
import os
import sys

import batchstore
import workflow

BACKUP = os.path.expanduser("~/anchor_demo_backup.json")


def save(audit_docs, releases):
    for d in audit_docs + releases:
        d.pop("_id", None)
        if "at" in d and not isinstance(d["at"], str):          # ledger 'at' is a datetime
            d["at"] = {"$dt": d["at"].isoformat()}
    with open(BACKUP, "w", encoding="utf-8") as f:
        json.dump({"audit_log": audit_docs, "dp_releases": releases}, f)
    os.chmod(BACKUP, 0o600)
    print(f"backup written to {BACKUP}")


def rebuild_chain(db, key, drop):
    docs = list(db.audit_log.find(sort=[("seq", 1)]))
    if not any(d["seq"] == drop for d in docs):
        sys.exit(f"no audit entry with seq {drop}")
    save([dict(d) for d in docs], [])
    kept = [d for d in docs if d["seq"] != drop]
    prev = workflow.GENESIS
    for i, d in enumerate(kept, start=1):                        # renumber and re-sign
        d.pop("_id", None)
        d["seq"], d["prev"] = i, prev
        d["mac"] = workflow._entry_mac(key, d)
        prev = d["mac"]
    db.audit_log.delete_many({})
    db.audit_log.insert_many(kept)
    print(f"deleted seq {drop} and re-signed {len(kept)} entries with the real audit key")


def drop_release(db, rid):
    doc = db.dp_releases.find_one({"release_id": rid})
    if doc is None:
        sys.exit(f"no DP release {rid}")
    save([], [dict(doc)])
    db.dp_releases.delete_one({"release_id": rid})
    print(f"deleted DP release {rid} (epsilon {doc['epsilon']}) from the ledger")


def restore(db):
    import datetime as dt
    with open(BACKUP, encoding="utf-8") as f:
        b = json.load(f)
    if b["audit_log"]:
        db.audit_log.delete_many({})
        db.audit_log.insert_many(b["audit_log"])
        print(f"audit_log restored ({len(b['audit_log'])} entries)")
    for r in b["dp_releases"]:
        if isinstance(r.get("at"), dict):
            r["at"] = dt.datetime.fromisoformat(r["at"]["$dt"])
        db.dp_releases.insert_one(r)
        print(f"DP release {r['release_id']} restored")


def worm_probe(name):
    from azure.core.exceptions import HttpResponseError
    blob = workflow._blob_service().get_blob_client(workflow.ANCHOR_CONTAINER, name)
    for what, action in (("overwrite", lambda: blob.upload_blob(b"{}", overwrite=True)),
                         ("delete", blob.delete_blob)):
        try:
            action()
            print(f"{what}: ALLOWED  <- the container has no active immutability policy")
        except HttpResponseError as e:
            print(f"{what}: REFUSED  HTTP {e.status_code} {e.error_code}")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("rebuild-chain").add_argument("--drop", type=int, required=True)
    sub.add_parser("drop-release").add_argument("release_id")
    sub.add_parser("restore")
    sub.add_parser("worm-probe").add_argument("anchor_name")
    a = p.parse_args(argv)
    if a.cmd == "worm-probe":
        return worm_probe(a.anchor_name)
    db = batchstore.db()
    if a.cmd == "rebuild-chain":
        rebuild_chain(db, workflow.audit_key(), a.drop)
    elif a.cmd == "drop-release":
        drop_release(db, a.release_id)
    else:
        restore(db)


if __name__ == "__main__":
    main()

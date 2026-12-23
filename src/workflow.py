#!/usr/bin/env python3
"""
workflow.py - Phase 8: roles, maker-checker approval, MLS clearance and a tamper-evident
audit log for the bulk-payments project (CST4067).

Starting point: the Week 9 lab (rbac_alerts.py, mls_abe_decisions.py). Its README lists three
limitations, and this module removes each of them:
  1. "The command-line username is unverified"  -> identity is the operating-system account
     that is running the program (authenticated by its own SSH key); roles come from Linux
     group membership, so nobody can claim to be someone else by typing a name.
  2. "The policy is editable by the local OS user" -> the policy lives in /opt/bulkpay and is
     owned by root; application users can read it but not change it.
  3. "The audit file is not tamper-proof"  -> every decision (ALLOW and DENY) is appended to a
     hash-chained log in MongoDB. Each entry carries an HMAC of its content plus the previous
     entry's HMAC, so editing, deleting or re-ordering any entry breaks the chain ('audit --verify').

Controls enforced on 'approve'
  * RBAC            the caller must hold a role that has the 'approve' permission
  * maker-checker   the approver must not be the submitter (checked in Python AND in the
                    MongoDB update filter, so it also holds if two requests race)
  * MLS             Bell-LaPadula "no read up": a High-value batch can only be seen or approved
                    by a user whose clearance dominates it (group bp-clear-high)
  * integrity       the stored file is downloaded and its SHA-256 and the maker's RSA-PSS
                    signature are verified before the status changes

Commands (installed as the 'bulkpay' command, see Phase 8 set-up)
  bulkpay whoami
  bulkpay submit FILE.csv                 maker
  bulkpay list                            everyone, filtered by role and clearance
  bulkpay approve BATCH_ID [--override R] checker (refused if validation found issues, unless overridden)
  bulkpay reject  BATCH_ID --reason TEXT  checker
  bulkpay audit [--verify] [--last N]     auditor / admin (--verify also checks the WORM anchors)
  bulkpay anchor                          auditor / admin: write the audit-chain head and the DP
                                          ledger digest to the immutable 'anchors' container
  bulkpay report [--release ID]           auditor: read a differentially private report (Phase 7)
  bulkpay open BATCH_ID [--out FILE]      anyone: open the CP-ABE sealed release copy (Phase 9b);
                                          succeeds only if YOUR key's attributes satisfy its policy
  bulkpay export BATCH_ID                 checker: (re)create the sealed copy of an approved batch

Phase 9b (CP-ABE): when a batch is approved, a release copy (sort codes and accounts decrypted)
is sealed with attribute-based encryption under a policy derived from its MLS classification and
stored in processed/approved/. Reading it needs a personal ABE key, not the VM-wide AES key.
  bulkpay init                            admin (collections, indexes, genesis entry)

WORM anchoring (v1.5): the HMAC chain only proves the log was not changed by someone WITHOUT the
audit key. Anyone who can read the Key Vault data key (the VM identity, so root or the admin) could
delete an entry and re-compute every MAC after it, and the chain would still verify. 'bulkpay anchor'
copies the current head (seq + MAC) and a digest of the differential-privacy ledger into a blob
container with a time-based immutability (WORM) policy. Blobs there can be created but not
overwritten or deleted while the policy runs, and the VM identity has only data-plane rights, so
it cannot remove the policy. 'audit --verify' then checks that the chain still contains every
anchored head and that every anchored ledger entry is still present and unchanged.
"""
import argparse
import datetime as dt
import grp
import hashlib
import hmac
import json
import os
import pwd
import sys
import tempfile

BASE = os.environ.get("BULKPAY_HOME", "/opt/bulkpay")
POLICY_PATH = os.environ.get("BULKPAY_POLICY", os.path.join(BASE, "policy.json"))
PUBLIC_KEY_DIR = os.path.join(BASE, "keys")
GENESIS = "0" * 64
EXIT_DENY = 3
VERSION = "1.5"
ANCHOR_CONTAINER = os.environ.get("BULKPAY_ANCHORS", "anchors")


# ------------------------------------------------------------------ identity and policy
def current_user():
    """The OS account running this process - set by the SSH login, not by an argument."""
    return pwd.getpwuid(os.getuid()).pw_name


def user_groups(user):
    gid = pwd.getpwnam(user).pw_gid
    return {g.gr_name for g in grp.getgrall() if user in g.gr_mem} | {grp.getgrgid(gid).gr_name}


def load_policy(path=POLICY_PATH):
    with open(path, encoding="utf-8") as f:
        policy = json.load(f)
    for k in ("group_roles", "roles", "clearance_groups", "levels"):
        if k not in policy:
            raise ValueError(f"policy is missing '{k}'")
    return policy


class Subject:
    """Who is asking: user name, roles (from groups) and MLS clearance (from groups)."""

    def __init__(self, user, groups, policy):
        self.user, self.policy = user, policy
        self.roles = sorted({policy["group_roles"][g] for g in groups if g in policy["group_roles"]})
        self.permissions = {p for r in self.roles for p in policy["roles"].get(r, [])}
        levels = policy["levels"]
        cleared = [policy["clearance_groups"][g] for g in groups if g in policy["clearance_groups"]]
        self.clearance = max(cleared + [policy["default_clearance"]], key=lambda c: levels[c])

    def can(self, permission):
        return permission in self.permissions

    def dominates(self, classification):
        """Bell-LaPadula: subject level >= object level (no read up)."""
        lv = self.policy["levels"]
        return lv[self.clearance] >= lv[classification]

    def __str__(self):
        return f"{self.user} (roles={','.join(self.roles) or 'none'}, clearance={self.clearance})"


# ------------------------------------------------------------------ tamper-evident audit log
def audit_key():
    """Separate key for the audit log, derived from the Key Vault data key with HKDF, so the
    data key itself is never used for two purposes."""
    import paycrypto
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"bulkpay audit log v1").derive(paycrypto.load_data_key())


def _entry_mac(key, entry):
    body = {k: entry[k] for k in ("seq", "at", "user", "roles", "clearance", "action",
                                  "batch_id", "result", "reason", "prev")}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, canon.encode(), hashlib.sha256).hexdigest()


def audit(db, key, subject, action, batch_id, result, reason=""):
    """Append one entry. The unique index on 'seq' stops two writers forking the chain."""
    from pymongo.errors import DuplicateKeyError
    for _ in range(5):
        last = db.audit_log.find_one(sort=[("seq", -1)])
        entry = {"seq": (last["seq"] + 1) if last else 1,
                 "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                 "user": subject.user, "roles": ",".join(subject.roles), "clearance": subject.clearance,
                 "action": action, "batch_id": batch_id or "", "result": result, "reason": reason,
                 "prev": last["mac"] if last else GENESIS}
        entry["mac"] = _entry_mac(key, entry)
        try:
            db.audit_log.insert_one(entry)
            return entry
        except DuplicateKeyError:
            continue                                   # someone appended first: retry on top
    raise RuntimeError("could not append to audit log")


def verify_chain(db, key):
    """Recompute every MAC and link. Returns (ok, entries_checked, message)."""
    prev, expected_seq, n = GENESIS, 1, 0
    for e in db.audit_log.find(sort=[("seq", 1)]):
        n += 1
        if e["seq"] != expected_seq:
            return False, n, f"entry missing or re-ordered before seq {e['seq']} (expected {expected_seq})"
        if e["prev"] != prev:
            return False, n, f"chain broken at seq {e['seq']}: 'prev' does not match the entry before"
        if not hmac.compare_digest(_entry_mac(key, e), e["mac"]):
            return False, n, f"entry seq {e['seq']} was modified after it was written"
        prev, expected_seq = e["mac"], expected_seq + 1
    return True, n, f"audit chain intact: {n} entries verified"


# ------------------------------------------------------------------ helpers
def deny(db, key, subject, action, batch_id, reason):
    audit(db, key, subject, action, batch_id, "DENY", reason)
    print(f"DENY: {subject} -> {action} {batch_id or ''}\n  reason: {reason}")
    return EXIT_DENY


def fetch_blob(blob_path, dest):
    """Download 'raw/...' from Blob Storage with the VM's managed identity."""
    import batchstore
    from azure.identity import ManagedIdentityCredential
    from azure.storage.blob import BlobServiceClient
    container, name = blob_path.split("/", 1)
    svc = BlobServiceClient(account_url=batchstore.STORAGE_URL, credential=ManagedIdentityCredential())
    with open(dest, "wb") as f:
        f.write(svc.get_blob_client(container, name).download_blob().readall())


def verify_stored_batch(doc):
    """Integrity check before approval: SHA-256 recorded at submission + maker's RSA-PSS signature."""
    import batchstore
    import paycrypto
    from cryptography.hazmat.primitives import serialization
    with tempfile.TemporaryDirectory() as tmp:
        local = os.path.join(tmp, "batch.csv")
        fetch_blob(doc["blob_path"], local)
        fetch_blob(doc["signature_path"], local + ".sig")
        if batchstore.sha256_file(local) != doc["file_sha256"]:
            return False, "stored file does not match the SHA-256 recorded at submission"
        pub_path = os.path.join(PUBLIC_KEY_DIR, f"{doc['submitted_by']}_public.pem")
        with open(pub_path, "rb") as f:
            pub = serialization.load_pem_public_key(f.read())
        if not paycrypto.verify_file(local, pub):
            return False, "RSA-PSS signature of the maker is NOT valid"
    return True, "SHA-256 and maker signature valid"


def upload_processed(name, data):
    """Upload bytes to the private 'processed' container with the VM's managed identity."""
    import batchstore
    from azure.identity import ManagedIdentityCredential
    from azure.storage.blob import BlobServiceClient
    svc = BlobServiceClient(account_url=batchstore.STORAGE_URL, credential=ManagedIdentityCredential())
    svc.get_blob_client("processed", name).upload_blob(data, overwrite=True)


# ------------------------------------------------------------------ WORM anchors (v1.5)
def _blob_service():
    import batchstore
    from azure.identity import ManagedIdentityCredential
    from azure.storage.blob import BlobServiceClient
    return BlobServiceClient(account_url=batchstore.STORAGE_URL, credential=ManagedIdentityCredential())


def upload_anchor(name, data):
    """Create a new blob in the WORM container. overwrite=False: an anchor is never replaced
    (and the immutability policy would refuse it anyway)."""
    _blob_service().get_blob_client(ANCHOR_CONTAINER, name).upload_blob(data, overwrite=False)


def list_anchors():
    cc = _blob_service().get_container_client(ANCHOR_CONTAINER)
    return sorted(b.name for b in cc.list_blobs(name_starts_with="anchor_"))


def fetch_anchor(name):
    return _blob_service().get_blob_client(ANCHOR_CONTAINER, name).download_blob().readall()


def ledger_entries(db):
    """The DP release ledger in a fixed order, reduced to the fields that matter for the budget
    and for report integrity."""
    rows = db.dp_releases.find({}, {"release_id": 1, "epsilon": 1, "sha256": 1})
    return sorted([r["release_id"], float(r["epsilon"]), r.get("sha256", "")] for r in rows)


def _digest(entries):
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def make_anchor(db, subject):
    head = db.audit_log.find_one(sort=[("seq", -1)])
    entries = ledger_entries(db)
    return {"anchor_version": 1, "workflow_version": VERSION,
            "created_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "created_by": subject.user,
            "audit_head": {"seq": head["seq"] if head else 0, "mac": head["mac"] if head else GENESIS},
            "dp_ledger": {"count": len(entries), "total_epsilon": round(sum(e[1] for e in entries), 6),
                          "sha256": _digest(entries), "entries": entries}}


def verify_anchors(db):
    """Compare the live chain and ledger with every anchor in the WORM container.
    Returns (ok, anchors_checked, message); ok is None when anchoring is not reachable."""
    try:
        names = list_anchors()
    except Exception as e:                                   # container missing, no network, ...
        return None, 0, f"anchors not checked ({type(e).__name__})"
    if not names:
        return None, 0, "no anchors written yet"
    live = {e[0]: e for e in ledger_entries(db)}
    for name in names:
        a = json.loads(fetch_anchor(name))
        seq, mac = a["audit_head"]["seq"], a["audit_head"]["mac"]
        if seq:
            e = db.audit_log.find_one({"seq": seq})
            if e is None:
                return False, len(names), f"{name}: anchored entry seq {seq} is missing (log truncated)"
            if e["mac"] != mac:
                return False, len(names), (f"{name}: entry seq {seq} differs from the anchored head "
                                           "(the chain was rebuilt after the anchor was written)")
        for rid, eps, sha in a["dp_ledger"]["entries"]:
            cur = live.get(rid)
            if cur is None:
                return False, len(names), f"{name}: DP release {rid} was deleted from the ledger"
            if cur != [rid, eps, sha]:
                return False, len(names), f"{name}: DP release {rid} was altered in the ledger"
    return True, len(names), f"{len(names)} WORM anchor(s) match (latest {names[-1]})"


def seal_release(db, doc):
    """Phase 9b: decrypt the stored batch (AES data key) and re-encrypt it with CP-ABE under the
    policy for its classification. Returns (ok, message)."""
    try:
        import abe_vault
        pk, group, abe = abe_vault.load_public()
    except (ImportError, FileNotFoundError) as e:
        return False, f"CP-ABE not set up ({type(e).__name__}); no sealed copy made"
    import paycrypto
    policy = abe_vault.policy_for(doc["classification"], abe_vault.load_abe_policy(POLICY_PATH))
    with tempfile.TemporaryDirectory() as tmp:
        enc, plain = os.path.join(tmp, "enc.csv"), os.path.join(tmp, "plain.csv")
        fetch_blob(doc["blob_path"], enc)
        paycrypto.decrypt_csv(enc, plain, paycrypto.load_data_key())
        with open(plain, "rb") as f:
            data = f.read()
    sealed = abe_vault.seal(data, policy, doc["batch_id"], pk, group, abe)
    name = f"approved/{doc['batch_id']}.csv.abe"
    upload_processed(name, sealed)
    db.batches.update_one({"batch_id": doc["batch_id"]},
                          {"$set": {"release_path": f"processed/{name}", "release_policy": policy,
                                    "release_sha256": hashlib.sha256(sealed).hexdigest()}})
    return True, f"sealed copy processed/{name} ({len(sealed):,} bytes), policy: {policy}"


# ------------------------------------------------------------------ commands
def cmd_whoami(db, key, s, a):
    print(s)
    print("  permissions:", ", ".join(sorted(s.permissions)) or "none")
    return 0


def cmd_submit(db, key, s, a):
    import batchstore
    if not s.can("submit"):
        return deny(db, key, s, "submit", "", "role has no 'submit' permission")
    import csv
    with open(a.file, newline="", encoding="utf-8") as f:
        batch_id = next(csv.DictReader(f))["batch_id"]
    rc = batchstore.submit(a.file, s.user)            # signed with THIS user's private key
    audit(db, key, s, "submit", batch_id, "ALLOW" if rc == 0 else "REJECTED",
          "" if rc == 0 else "replay or duplicate (see batchstore)")
    return rc


def cmd_list(db, key, s, a):
    if not (s.can("list_all") or s.can("list_own")):
        return deny(db, key, s, "list", "", "role has no list permission")
    query = {} if s.can("list_all") else {"submitted_by": s.user}
    shown = hidden = 0
    for b in db.batches.find(query).sort("submitted_at", 1):
        if not s.dominates(b["classification"]):
            hidden += 1                                   # no read up: not even the id is shown
            continue
        shown += 1
        print(f"{b['batch_id']:<16} {b['status']:<9} {b['submitted_by']:<9} "
              f"{b['line_count']:>5} lines  £{b['total_amount']:>14,.2f}  {b['classification']:<10} "
              f"{b.get('decided_by', '')}")
    print(f"-- {shown} shown" + (f", {hidden} above your clearance hidden (MLS no-read-up)" if hidden else ""))
    audit(db, key, s, "list", "", "ALLOW", f"{shown} shown, {hidden} hidden")
    return 0


def cmd_decide(db, key, s, a):
    action = a.cmd                                         # 'approve' or 'reject'
    if not s.can(action):
        return deny(db, key, s, action, a.batch_id, f"role has no '{action}' permission (RBAC)")
    doc = db.batches.find_one({"batch_id": a.batch_id})
    if doc is None:
        return deny(db, key, s, action, a.batch_id, "no such batch")
    if not s.dominates(doc["classification"]):
        return deny(db, key, s, action, a.batch_id,
                    f"batch is {doc['classification']}; clearance {s.clearance} does not dominate it (MLS)")
    if doc["submitted_by"] == s.user:
        return deny(db, key, s, action, a.batch_id, "maker-checker: you submitted this batch")
    if doc["status"] != "Submitted":
        return deny(db, key, s, action, a.batch_id, f"batch is already {doc['status']}")
    if action == "approve" and not doc.get("validation", {}).get("valid", True) and not a.override:
        issues = {k: n for k, n in doc["validation"]["errors"].items() if n}
        return deny(db, key, s, action, a.batch_id,
                    f"batch has validation issues {issues}; fix and resubmit, or approve with --override REASON")
    if action == "approve":
        ok, msg = verify_stored_batch(doc)
        print(("  integrity: " if ok else "  INTEGRITY FAILURE: ") + msg)
        if not ok:
            return deny(db, key, s, action, a.batch_id, msg)
    new_status = "Approved" if action == "approve" else "Rejected"
    now = dt.datetime.now(dt.timezone.utc)
    res = db.batches.update_one(
        {"batch_id": a.batch_id, "status": "Submitted", "submitted_by": {"$ne": s.user}},  # DB-level guard
        {"$set": {"status": new_status, "decided_by": s.user, "decided_at": now},
         "$push": {"history": {"action": new_status, "by": s.user, "at": now, "reason": a.reason or ""}}})
    if res.modified_count != 1:
        return deny(db, key, s, action, a.batch_id, "batch changed concurrently; nothing updated")
    note = a.reason or (f"OVERRIDE of validation issues: {a.override}" if a.override else "")
    e = audit(db, key, s, action, a.batch_id, "ALLOW", note)
    print(f"ALLOW: {s} -> {action} {a.batch_id}: status now {new_status} (audit seq {e['seq']})")
    if action == "approve":
        ok, msg = seal_release(db, doc)
        print(("  CP-ABE: " if ok else "  note: ") + msg)
        if ok:
            audit(db, key, s, "abe_seal", a.batch_id, "ALLOW", msg.split(", policy: ")[-1])
    return 0


def cmd_export(db, key, s, a):
    """Create the sealed copy for a batch approved before CP-ABE existed (or re-create it)."""
    if not s.can("approve"):
        return deny(db, key, s, "export", a.batch_id, "role has no 'approve' permission (RBAC)")
    doc = db.batches.find_one({"batch_id": a.batch_id})
    if doc is None:
        return deny(db, key, s, "export", a.batch_id, "no such batch")
    if not s.dominates(doc["classification"]):
        return deny(db, key, s, "export", a.batch_id,
                    f"batch is {doc['classification']}; clearance {s.clearance} does not dominate it (MLS)")
    if doc["status"] != "Approved":
        return deny(db, key, s, "export", a.batch_id, f"only Approved batches are released (status {doc['status']})")
    ok, msg = seal_release(db, doc)
    print(("CP-ABE: " if ok else "note: ") + msg)
    audit(db, key, s, "abe_seal", a.batch_id, "ALLOW" if ok else "ERROR", msg.split(", policy: ")[-1])
    return 0 if ok else 1


def cmd_open(db, key, s, a):
    """Anyone may TRY: the cryptography decides. No role check here on purpose, to show that the
    access rule lives in the ciphertext. The attempt is audited either way."""
    import abe_vault
    doc = db.batches.find_one({"batch_id": a.batch_id}) or {}
    path = doc.get("release_path") or f"processed/approved/{a.batch_id}.csv.abe"
    try:
        pk, group, abe = abe_vault.load_public()
        sk = abe_vault.load_user_key()
    except FileNotFoundError as e:
        return deny(db, key, s, "abe_open", a.batch_id, f"no ABE key or public parameters ({e.filename})")
    with tempfile.TemporaryDirectory() as tmp:
        local = os.path.join(tmp, "sealed")
        try:
            fetch_blob(path, local)
        except Exception as e:
            print(f"No sealed copy for {a.batch_id} ({type(e).__name__})")
            return 1
        with open(local, "rb") as f:
            blob = f.read()
    print(f"{a.batch_id}: policy  {abe_vault.peek_policy(blob)}")
    print(f"  your key's attributes: {', '.join(sk['attr_list'])}")
    try:
        data = abe_vault.open_sealed(blob, sk, pk, group, abe)
    except abe_vault.AccessDenied as e:
        return deny(db, key, s, "abe_open", a.batch_id, f"CP-ABE: {e}")
    lines = data.decode().splitlines()
    print(f"  DECRYPTED: {len(lines) - 1} payment lines, {len(data):,} bytes")
    if a.out:
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        print(f"  written to {a.out} (mode 600)")
    else:                                              # show a masked preview only
        import csv
        for r in list(csv.DictReader(lines))[:3]:
            print(f"    line {r['line_no']:>3}  {r['beneficiary_name'][:18]:<18} sort ****{r['sort_code'][-2:]} "
                  f"acc ****{r['account_number'][-4:]}  £{float(r['amount']):>10,.2f}")
    audit(db, key, s, "abe_open", a.batch_id, "ALLOW", "attributes satisfy policy")
    return 0


def cmd_audit(db, key, s, a):
    if not s.can("audit_view"):
        return deny(db, key, s, "audit", "", "role has no 'audit_view' permission")
    if a.verify:
        ok, n, msg = verify_chain(db, key)
        print(("OK: " if ok else "TAMPERING DETECTED: ") + msg)
        a_ok, _, a_msg = verify_anchors(db)
        print({True: "OK: ", False: "TAMPERING DETECTED: ", None: "NOTE: "}[a_ok] + a_msg)
        ok = ok and a_ok is not False
        audit(db, key, s, "audit_verify", "", "ALLOW", msg if a_ok is None else f"{msg}; {a_msg}")
        return 0 if ok else 4
    for e in reversed(list(db.audit_log.find(sort=[("seq", -1)], limit=a.last))):
        print(f"{e['seq']:>5} {e['at']} {e['user']:<10} {e['action']:<12} {e['batch_id']:<16} "
              f"{e['result']:<8} {e['reason']}  mac={e['mac'][:12]}… prev={e['prev'][:12]}…")
    audit(db, key, s, "audit_view", "", "ALLOW")
    return 0


def cmd_report(db, key, s, a):
    """Phase 7: the Auditor reads ONLY the noisy (differentially private) statistics, never the
    payment lines. The file in Blob Storage is checked against the SHA-256 recorded in the
    MongoDB release ledger when it was published, so a swapped or edited report is refused."""
    if not s.can("dp_report_view"):
        return deny(db, key, s, "report", "", "role has no 'dp_report_view' permission")
    name = a.release or "latest"
    with tempfile.TemporaryDirectory() as tmp:
        try:
            fetch_blob(f"processed/dp_reports/{name}.json", os.path.join(tmp, "m.json"))
            fetch_blob(f"processed/dp_reports/{name}.csv", os.path.join(tmp, "r.csv"))
        except Exception as e:
            print(f"No report '{name}' found ({type(e).__name__})")
            return 1
        with open(os.path.join(tmp, "m.json"), encoding="utf-8") as f:
            meta = json.load(f)
        with open(os.path.join(tmp, "r.csv"), "rb") as f:
            data = f.read()
    rid = meta.get("release_id", "?")
    entry = db.dp_releases.find_one({"release_id": rid})
    digest = hashlib.sha256(data).hexdigest()
    if entry is None or entry.get("sha256") != digest:
        why = "not in the release ledger" if entry is None else "SHA-256 differs from the ledger"
        audit(db, key, s, "dp_report", rid, "REJECTED", why)
        print(f"INTEGRITY FAILURE: report {rid} {why} - not shown")
        return 4
    spent = sum(r["epsilon"] for r in db.dp_releases.find({}, {"epsilon": 1}))
    print(f"{rid}  (epsilon {meta['epsilon']}, unit: {meta['privacy_unit']}, k={meta['k']}, "
          f"clip £{meta['clip_gbp']:,.0f}, {meta['suppression']} suppressed)")
    print(f"published by {meta['created_by']} at {meta['created_at']}; sha256 verified against ledger; "
          f"total epsilon spent so far: {spent}")
    for line in data.decode().splitlines():
        print("  " + line.replace(",", "  "))
    audit(db, key, s, "dp_report", rid, "ALLOW", f"epsilon {meta['epsilon']}")
    return 0


def cmd_anchor(db, key, s, a):
    """Write the current audit head and DP ledger digest to the WORM container."""
    if not s.can("anchor"):
        return deny(db, key, s, "anchor", "", "role has no 'anchor' permission")
    ok, n, msg = verify_chain(db, key)
    a_ok, _, a_msg = verify_anchors(db)          # a rebuilt chain verifies on its own, so the
    if ok and a_ok is False:                     # earlier anchors are checked as well
        ok, msg = False, a_msg
    if not ok:                                   # never anchor a log that is already broken
        print("TAMPERING DETECTED: " + msg + " - no anchor written")
        audit(db, key, s, "anchor", "", "REJECTED", msg)
        return 4
    anchor = make_anchor(db, s)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"anchor_{stamp}_seq{anchor['audit_head']['seq']:06d}.json"
    data = json.dumps(anchor, indent=1).encode()
    upload_anchor(name, data)
    led = anchor["dp_ledger"]
    print(f"Anchored {ANCHOR_CONTAINER}/{name}")
    print(f"  audit head seq {anchor['audit_head']['seq']}  mac {anchor['audit_head']['mac'][:16]}…")
    print(f"  DP ledger {led['count']} release(s), epsilon {led['total_epsilon']}, sha256 {led['sha256'][:16]}…")
    print(f"  anchor file sha256 {hashlib.sha256(data).hexdigest()}")
    audit(db, key, s, "anchor", "", "ALLOW", name)
    return 0


def cmd_init(db, key, s, a):
    import batchstore
    if not s.can("admin"):
        return deny(db, key, s, "init", "", "role has no 'admin' permission")
    # The app's MongoDB user only has readWrite (least privilege), so it may create collections
    # and indexes but may NOT change an existing collection's schema (collMod needs dbAdmin).
    if "batches" not in db.list_collection_names():
        batchstore.init_db()
    else:
        print("Collection 'batches' already exists (schema set in Phase 5 by the DB admin) - left unchanged")
    db.audit_log.create_index("seq", unique=True)
    print("Collection 'audit_log' ready: unique index on seq (no forks in the chain)")
    audit(db, key, s, "init", "", "ALLOW", "workflow initialised")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="bulkpay", description="Maker-checker workflow with RBAC, MLS and audit")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("whoami")
    sub.add_parser("init")
    sub.add_parser("list")
    sp = sub.add_parser("submit"); sp.add_argument("file")
    for c in ("approve", "reject"):
        x = sub.add_parser(c); x.add_argument("batch_id"); x.add_argument("--reason", default="")
        x.add_argument("--override", default="", help="approve despite validation issues (reason is audited)")
    au = sub.add_parser("audit"); au.add_argument("--verify", action="store_true")
    au.add_argument("--last", type=int, default=15)
    rp = sub.add_parser("report"); rp.add_argument("--release", default="")
    op = sub.add_parser("open"); op.add_argument("batch_id"); op.add_argument("--out", default="")
    ex = sub.add_parser("export"); ex.add_argument("batch_id")
    sub.add_parser("anchor")
    a = p.parse_args(argv)
    if a.cmd == "reject" and not a.reason:
        p.error("reject needs --reason")

    import batchstore
    user = current_user()
    s = Subject(user, user_groups(user), load_policy())
    db, key = batchstore.db(), audit_key()
    handler = {"whoami": cmd_whoami, "init": cmd_init, "list": cmd_list, "submit": cmd_submit,
               "approve": cmd_decide, "reject": cmd_decide, "audit": cmd_audit,
               "report": cmd_report, "open": cmd_open, "export": cmd_export, "anchor": cmd_anchor}[a.cmd]
    return handler(db, key, s, a)


if __name__ == "__main__":
    sys.exit(main())

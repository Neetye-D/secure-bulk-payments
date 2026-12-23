"""v1.5 WORM anchors: a key holder who rebuilds the audit chain, truncates it, or deletes a DP
release from the ledger is caught by 'audit --verify', and an anchor can never be replaced."""
import datetime as dt
import json
import os

import pytest

from harness import Env


def test_worm_anchor():
    e = Env()
    e.signing_key("maker06")
    b = e.batches()
    r0 = b["Routine"][0]
    R0 = e.batch_id(r0)
    assert e.run("azureuser", "init") == 0
    assert e.run("maker06", "submit", r0) == 0
    assert e.run("maker06", "approve", R0) == 3                 # a DENY entry to delete later
    assert e.run("checker01", "approve", R0) == 0
    e.db.dp_releases.insert_one({"release_id": "dp_month_type_20261214_193631", "epsilon": 1.0,
                                 "sha256": "ab" * 32, "at": dt.datetime.now(dt.timezone.utc)})

    assert e.run("auditor01", "audit", "--verify") == 0         # no anchors yet: chain only
    assert e.run("maker06", "anchor") == 3                      # makers cannot anchor
    assert e.run("checker01", "anchor") == 3                    # neither can checkers
    assert e.run("auditor01", "anchor") == 0
    names = e.workflow.list_anchors()
    assert len(names) == 1
    anchor = json.loads(e.workflow.fetch_anchor(names[0]))
    head = anchor["audit_head"]["seq"]
    assert anchor["dp_ledger"]["count"] == 1 and anchor["dp_ledger"]["total_epsilon"] == 1.0
    assert e.run("auditor01", "audit", "--verify") == 0         # chain and anchor agree

    with pytest.raises(PermissionError):                        # WORM: no replacing an anchor
        e.workflow.upload_anchor(names[0], b"{}")

    # 1. key holder deletes the DENY entry and re-signs every entry after it
    key = e.workflow.audit_key()                                # the real key, as root could get it
    before = list(e.db.audit_log.find(sort=[("seq", 1)]))
    drop = e.db.audit_log.find_one({"result": "DENY"})["seq"]
    assert drop < head
    kept = [dict(d) for d in before if d["seq"] != drop]
    prev = e.workflow.GENESIS
    for i, d in enumerate(kept, 1):
        d.pop("_id"); d["seq"], d["prev"] = i, prev
        d["mac"] = e.workflow._entry_mac(key, d); prev = d["mac"]
    e.db.audit_log.delete_many({}); e.db.audit_log.insert_many(kept)
    assert e.workflow.verify_chain(e.db, key)[0]                # the chain alone is fooled ...
    assert e.run("auditor01", "audit", "--verify") == 4         # ... the anchor is not
    assert e.run("auditor01", "anchor") == 4                    # and no new anchor over a forgery
    assert len(e.workflow.list_anchors()) == 1

    # 2. restore, then truncate the log below the anchored head
    e.db.audit_log.delete_many({}); e.db.audit_log.insert_many([dict(d) for d in before])
    assert e.workflow.verify_anchors(e.db)[0] is True
    e.db.audit_log.delete_many({"seq": {"$gte": head}})
    ok, _, msg = e.workflow.verify_anchors(e.db)
    assert ok is False and "missing" in msg
    e.db.audit_log.delete_many({}); e.db.audit_log.insert_many([dict(d) for d in before])

    # 3. delete the DP release (it would hand back epsilon 1.0)
    e.db.dp_releases.delete_one({"release_id": "dp_month_type_20261214_193631"})
    ok, _, msg = e.workflow.verify_anchors(e.db)
    assert ok is False and "deleted" in msg
    e.db.dp_releases.insert_one({"release_id": "dp_month_type_20261214_193631", "epsilon": 0.1,
                                 "sha256": "ab" * 32})          # put back with a smaller epsilon
    ok, _, msg = e.workflow.verify_anchors(e.db)
    assert ok is False and "altered" in msg


if __name__ == "__main__":
    test_worm_anchor()
    print("WORM ANCHOR TESTS PASSED")

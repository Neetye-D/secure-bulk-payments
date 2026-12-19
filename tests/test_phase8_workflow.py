"""Phase 8: RBAC, maker-checker, MLS no-read-up, integrity check before approval, tamper-evident audit log."""
from harness import Env


def test_phase8_workflow():
    e = Env()
    for u in ("maker06", "both07"):
        e.signing_key(u)
    b = e.batches()
    r0, r1, h0 = b["Routine"][0], b["Routine"][1], b["High-value"][0]
    R0, R1, H0 = e.batch_id(r0), e.batch_id(r1), e.batch_id(h0)
    assert e.run("azureuser", "init") == 0
    assert e.run("maker06", "submit", r0) == 0
    assert e.run("maker06", "submit", h0) == 0
    assert e.run("both07", "submit", r1) == 0
    assert e.run("maker06", "submit", r0) != 0                 # replay of the same batch rejected
    assert e.run("checker01", "list") == 0
    assert e.run("maker06", "approve", R0) == 3                # RBAC: makers cannot approve
    assert e.run("both07", "approve", R1) == 3                 # maker-checker: not your own batch
    assert e.run("checker01", "approve", H0) == 3              # MLS: Routine clearance, High-value batch
    assert e.run("azureuser", "approve", R0) == 3              # separation of duties: admin cannot approve
    assert e.run("checker01", "approve", R0) == 0
    assert e.run("checker02", "approve", H0) == 0
    assert e.run("checker02", "approve", H0) == 3              # already approved
    doc = e.db.batches.find_one({"batch_id": R1})              # someone alters the stored file
    with open(e.blob(doc["blob_path"]), "a") as f:
        f.write("B999,1,x\n")
    assert e.run("checker02", "approve", R1) == 3              # integrity failure detected
    assert e.run("checker01", "reject", R1, "--reason", "stored file failed integrity check") == 0
    bad = b["Routine"][2]                                       # one line with a wrong currency
    lines = open(bad).read().splitlines()
    lines[1] = lines[1].replace(",GBP,", ",EUR,")
    open(bad, "w").write("\n".join(lines) + "\n")
    B = e.batch_id(bad)
    assert e.run("maker06", "submit", bad) == 0                 # accepted, but flagged
    assert e.run("checker01", "approve", B) == 3               # refused: validation issues
    assert e.run("checker01", "approve", B, "--override", "currency confirmed with client") == 0
    assert "OVERRIDE" in e.db.audit_log.find_one({"batch_id": B, "result": "ALLOW", "action": "approve"})["reason"]
    assert e.run("maker06", "audit") == 3                      # makers cannot read the audit log
    assert e.run("auditor01", "audit", "--verify") == 0
    seq = e.db.audit_log.find_one({"result": "DENY"})["seq"]
    e.db.audit_log.update_one({"seq": seq}, {"$set": {"result": "ALLOW"}})   # insider edits a DENY
    assert e.run("auditor01", "audit", "--verify") == 4
    e.db.audit_log.update_one({"seq": seq}, {"$set": {"result": "DENY"}})
    assert e.run("auditor01", "audit", "--verify") == 0
    e.db.audit_log.delete_one({"seq": seq + 1})                               # insider deletes an entry
    assert e.run("auditor01", "audit", "--verify") == 4


if __name__ == "__main__":
    test_phase8_workflow()
    print("PHASE 8 TESTS PASSED")

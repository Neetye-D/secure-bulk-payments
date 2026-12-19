"""Phase 9b: CP-ABE sealing on approval, attribute-based opening, tamper/relabel detection,
collusion resistance and epoch revocation (needs Charm + PBC installed)."""
import json, os
from harness import Env, GROUPS


def test_abe_selftest():
    import abe_vault
    assert abe_vault.main(["selftest"]) == 0


def test_abe_in_workflow():
    e = Env()
    import abe_vault
    abe_vault.MASTER_PATH, abe_vault.PUBLIC_PATH = os.environ["ABE_MASTER"], os.environ["ABE_PUBLIC"]
    abe_vault.os.geteuid = lambda: 0
    abe_vault.linux_groups = lambda u: GROUPS[u]
    home = lambda u: type("E", (), {"pw_dir": f"{e.w}/home/{u}", "pw_uid": None, "pw_gid": None})()
    abe_vault.pwd = type("P", (), {"getpwnam": staticmethod(home)})
    assert abe_vault.main(["setup"]) == 0
    for u in GROUPS:
        assert abe_vault.main(["keygen", u]) == 0
    e.signing_key("maker06")
    b = e.batches()
    R, H = e.batch_id(b["Routine"][0]), e.batch_id(b["High-value"][0])
    assert e.run("azureuser", "init") == 0
    assert e.run("maker06", "submit", b["Routine"][0]) == 0
    assert e.run("maker06", "submit", b["High-value"][0]) == 0
    assert e.run("checker01", "approve", R) == 0               # sealed under the Routine policy
    assert e.run("checker02", "approve", H) == 0               # sealed under the High-value policy
    assert e.run("checker01", "open", R) == 0
    assert e.run("checker01", "open", H) == 3                  # no HIGHVALUE attribute
    assert e.run("auditor01", "open", H) == 0
    assert e.run("maker06", "open", R) == 3
    assert e.run("azureuser", "open", H) == 3                  # admin: VM identity + AES key not enough
    p = e.blob(f"processed/approved/{H}.csv.abe")
    env = json.load(open(p)); orig = json.dumps(env)
    env["policy"] = abe_vault.policy_for("Routine", abe_vault.load_abe_policy())
    json.dump(env, open(p, "w"))                               # weaker policy text written into the blob
    assert e.run("checker01", "open", H) == 3
    open(p, "w").write(orig)
    assert e.run("checker01", "export", H) == 3                # MLS on export
    assert e.run("auditor01", "audit", "--verify") == 0


if __name__ == "__main__":
    test_abe_selftest()
    test_abe_in_workflow()
    print("PHASE 9b TESTS PASSED")

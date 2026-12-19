"""Phase 7: only the Auditor may read a DP release; the file must match the ledger's SHA-256;
the privacy budget refuses a release that would exceed it. Also unit-tests the Laplace release."""
import hashlib, json, random, statistics, sys
from harness import Env


def publish_fake_release(e, rows="month,type,noisy_count\n2026-01,SALARY,93447\n"):
    meta = {"release_id": "dp_test_1", "created_at": "2026-12-14T19:36:31", "created_by": "azureuser",
            "epsilon": 1.0, "privacy_unit": "one payee in one calendar month", "k": 8, "clip_gbp": 10000,
            "suppression": "noisy count < 10", "sha256": hashlib.sha256(rows.encode()).hexdigest()}
    for name in ("dp_test_1", "latest"):
        e._put(f"processed/dp_reports/{name}.csv", rows.encode())
        e._put(f"processed/dp_reports/{name}.json", json.dumps(meta).encode())
    e.db.dp_releases.insert_one(dict(meta))
    return meta


def test_report_access_and_integrity():
    e = Env()
    publish_fake_release(e)
    assert e.run("azureuser", "init") == 0
    assert e.run("auditor01", "report") == 0
    assert e.run("checker02", "report") == 3                   # RBAC
    assert e.run("maker06", "report") == 3
    assert e.run("azureuser", "report") == 3                   # admin publishes, does not read
    p = e.blob("processed/dp_reports/latest.csv")
    orig = open(p).read()
    open(p, "w").write(orig.replace("93447", "1"))             # edited report in storage
    assert e.run("auditor01", "report") == 4
    open(p, "w").write(orig)
    assert e.run("auditor01", "audit", "--verify") == 0


def test_budget_and_laplace():
    e = Env()
    import dp_report
    dp_report.ledger = lambda: e.db.dp_releases
    e.db.dp_releases.insert_one({"release_id": "x", "epsilon": 1.0})
    sys.argv = ["dp_report", "--epsilon", "2.5", "--budget", "3.0", "--logs", f"{e.w}/logs"]
    assert dp_report.main() == 2                               # refused before Spark starts
    rng = random.Random(1)
    draws = [dp_report.laplace(16.0, rng) for _ in range(20000)]
    assert abs(statistics.mean(draws)) < 0.5                   # centred on zero
    assert abs(statistics.mean(abs(d) for d in draws) - 16.0) < 0.6   # E|X| = scale
    assert dp_report.scales(1.0, 8, 10000) == (16.0, 160000.0)
    rows = dp_report.release({("2026-01", "SALARY"): (3, 900.0)}, [("2026-01", "SALARY"), ("2026-01", "REFUND")],
                             50.0, 8, 10000, 10)
    assert all(r[2] == "suppressed" for r in rows)             # small true counts -> suppressed
    assert len(dp_report.domain("day_type_maker", *map(__import__("datetime").date.fromisoformat,
                                                       ("2026-01-01", "2026-01-02")))) == 2 * 4 * 25


if __name__ == "__main__":
    test_report_access_and_integrity()
    test_budget_and_laplace()
    print("PHASE 7 TESTS PASSED")

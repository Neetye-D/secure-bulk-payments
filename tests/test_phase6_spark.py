"""Phase 6: run the Spark pipeline locally on a small encrypted synthetic history and check that
every injected issue type is found with precision and recall 1.0 (needs PySpark + Java 17)."""
import glob, json, os, subprocess, sys
from harness import Env, SRC


def test_spark_pipeline_small():
    e = Env()
    raw, enc = f"{e.w}/hist", f"{e.w}/hist_enc"
    subprocess.run([sys.executable, os.path.join(SRC, "generate_payments.py"), "--batches", "600",
                    "--lines-per-batch", "40", "--out", raw, "--seed", "4067", "--days", "60",
                    "--error-rate", "0.02", "--dup-rate", "0.002", "--replay-rate", "0.03"],
                   check=True, capture_output=True)
    os.makedirs(enc)
    for f in sorted(glob.glob(f"{raw}/payments_part_*.csv")):
        e.paycrypto.encrypt_csv(f, f"{enc}/{os.path.basename(f)}", b"k" * 32)
    os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
    os.environ.setdefault("PYSPARK_DRIVER_PYTHON", sys.executable)
    import spark_pipeline
    sys.argv = ["spark_pipeline", "--input", enc, "--output", f"{e.w}/out",
                "--labels", f"{raw}/labels.csv", "--logs", f"{e.w}/logs"]
    spark_pipeline.main()
    report = json.load(open(glob.glob(f"{e.w}/logs/spark_run_*.json")[0]))
    for m in report["metrics"]:
        print(m)
        assert m["precision"] == 1.0 and m["recall"] == 1.0, m
    assert report["replays"] > 0 and report["tampered"] == 0


if __name__ == "__main__":
    test_spark_pipeline_small()
    print("PHASE 6 TESTS PASSED")

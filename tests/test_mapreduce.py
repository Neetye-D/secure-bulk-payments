"""Hadoop Streaming scripts tested without Hadoop: the classic `cat | mapper | sort | reducer`
pipe does what Hadoop's shuffle does (group by key). Both chained jobs must score P/R 1.0."""
import glob, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "src")
MR = os.path.join(SRC, "mapreduce")


def run_job(inputs, mapper, reducer, out_dir):
    os.makedirs(out_dir)
    data = b"".join(open(p, "rb").read() for p in inputs)
    mapped = subprocess.run([sys.executable, os.path.join(MR, mapper)], input=data,
                            capture_output=True, check=True).stdout
    shuffled = b"".join(sorted(mapped.splitlines(keepends=True), key=lambda l: l.split(b"\t", 1)[0]))
    reduced = subprocess.run([sys.executable, os.path.join(MR, reducer)], input=shuffled,
                             capture_output=True, check=True).stdout
    open(os.path.join(out_dir, "part-00000"), "wb").write(reduced)


def test_mapreduce_scores_perfectly():
    w = tempfile.mkdtemp()
    # 400 batches over 20 days, so every injected replay falls inside the 30-day window
    # (a replay outside it is a known, documented miss - see adversarial case A7)
    subprocess.run([sys.executable, os.path.join(SRC, "generate_payments.py"), "--batches", "400",
                    "--lines-per-batch", "50", "--replay-rate", "0.05", "--seed", "77", "--days", "20",
                    "--out", f"{w}/hist"], check=True, capture_output=True)
    run_job(sorted(glob.glob(f"{w}/hist/payments_part_*.csv")), "mr1_mapper.py", "mr1_reducer.py", f"{w}/o1")
    run_job([f"{w}/o1/part-00000"], "mr2_mapper.py", "mr2_reducer.py", f"{w}/o2")
    sys.path.insert(0, MR)
    import score_mr
    found, replays = score_mr.found_issues(f"{w}/o1", f"{w}/o2")
    truth = score_mr.truth_set(f"{w}/hist/labels.csv")
    assert replays > 0
    assert found == truth, (len(found - truth), len(truth - found))


if __name__ == "__main__":
    test_mapreduce_scores_perfectly()
    print("MAPREDUCE TESTS PASSED")

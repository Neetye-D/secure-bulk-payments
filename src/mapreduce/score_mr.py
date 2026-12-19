#!/usr/bin/env python3
"""
score_mr.py - score the MapReduce detections against the generator's ground truth.

Uses exactly the same truth rules as spark_pipeline.score(): copies inherit the issues of
what they copy (a duplicate line keeps its source line's issues; a replayed batch keeps all
the issues of the original batch). Prints precision / recall per issue type and saves a
JSON summary (with the run times passed in) to logs/.

Usage:
  python score_mr.py --job1 out1/ --job2 out2/ --labels data/history/labels.csv \
                     --job1-seconds 95.2 --job2-seconds 20.1 --lines 2000976
"""
import argparse
import csv
import datetime as dt
import glob
import json
import os
import re
from collections import Counter


def read_parts(folder):
    for path in sorted(glob.glob(os.path.join(folder, "part-*"))):
        with open(path, encoding="utf-8") as f:
            for raw in f:
                yield raw.rstrip("\n").split("\t")


def found_issues(job1, job2):
    found = set()
    for p in read_parts(job1):
        if p[0] == "I":
            found.add((p[1], int(p[2]), p[3]))
    replays = 0
    for p in read_parts(job2):
        if p[0] == "R":
            replays += 1
            for n in p[4].split(","):
                found.add((p[1], int(n), "REPLAYED_BATCH"))
    return found, replays


def truth_set(labels_path):
    with open(labels_path, newline="", encoding="utf-8") as f:
        lab = [(r["batch_id"], int(r["line_no"]), r["issue"], r["detail"]) for r in csv.DictReader(f)]
    by_line = {}
    for b, n, issue, _ in lab:
        by_line.setdefault((b, n), set()).add(issue)
    truth = {(b, n, i) for b, n, i, _ in lab}
    # duplicate lines inherit their source line's issues
    for b, n, issue, detail in lab:
        if issue == "DUPLICATE_LINE":
            src = int(re.search(r"copy of line (\d+)", detail).group(1))
            for i in by_line.get((b, src), ()):
                if i not in ("DUPLICATE_LINE", "REPLAYED_BATCH"):
                    truth.add((b, n, i))
    # replayed batches inherit every issue of the original batch (incl. inherited dup issues)
    lines_by_batch = {}
    for b, n, i in truth:
        lines_by_batch.setdefault(b, []).append((n, i))
    for b, n, issue, detail in lab:
        if issue == "REPLAYED_BATCH":
            src = re.search(r"replay of (\S+)", detail).group(1)
            for sn, i in lines_by_batch.get(src, ()):
                if sn == n and i != "REPLAYED_BATCH":
                    truth.add((b, n, i))
    return truth


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--job1", required=True)
    p.add_argument("--job2", required=True)
    p.add_argument("--labels", required=True)
    p.add_argument("--job1-seconds", type=float)
    p.add_argument("--job2-seconds", type=float)
    p.add_argument("--lines", type=int)
    p.add_argument("--logs", default="logs")
    p.add_argument("--engine", default="hadoop-streaming", help="label for the JSON log")
    a = p.parse_args()

    found, replays = found_issues(a.job1, a.job2)
    truth = truth_set(a.labels)
    tp = Counter(i for (_, _, i) in found & truth)
    nf, nt = Counter(i for *_, i in found), Counter(i for *_, i in truth)
    rows = []
    print(f"{'issue':22} {'truth':>7} {'found':>7} {'tp':>7} {'precision':>9} {'recall':>7}")
    for issue in sorted(set(nf) | set(nt)):
        prec = round(tp[issue] / max(nf[issue], 1), 4)
        rec = round(tp[issue] / max(nt[issue], 1), 4)
        rows.append({"issue": issue, "truth": nt[issue], "detected": nf[issue], "tp": tp[issue],
                     "precision": prec, "recall": rec})
        print(f"{issue:22} {nt[issue]:7d} {nf[issue]:7d} {tp[issue]:7d} {prec:9.4f} {rec:7.4f}")
    print(f"replayed batches found: {replays}")
    if a.job1_seconds is not None and a.job2_seconds is not None:
        print(f"{a.engine} time: job1 {a.job1_seconds:.1f} s + job2 {a.job2_seconds:.1f} s"
              f" = {a.job1_seconds + a.job2_seconds:.1f} s")

    os.makedirs(a.logs, exist_ok=True)
    out = os.path.join(a.logs, f"compare_{a.engine}_{dt.datetime.now():%Y%m%d_%H%M%S}.json")
    with open(out, "w") as f:
        json.dump({"engine": a.engine, "lines": a.lines, "replayed_batches": replays,
                   "job1_seconds": a.job1_seconds, "job2_seconds": a.job2_seconds,
                   "scores": rows}, f, indent=2)
    print("saved", out)


if __name__ == "__main__":
    main()

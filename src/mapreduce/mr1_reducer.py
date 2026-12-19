#!/usr/bin/env python3
"""
mr1_reducer.py - Hadoop Streaming job 1, REDUCE step.

Hadoop sorts the mapper output by key, so all lines of one batch arrive together.
For each batch this reducer:
  * re-emits the per-line validation issues found by the mapper,
  * finds DUPLICATE_LINE: same payee, amount and cleaned reference as an earlier line,
  * computes the batch fingerprint: SHA-256 of the sorted canonical lines (the same
    canonical form as batchstore.py / spark_pipeline.py, but without the HMAC key).

Output records (tab separated, first field says the record type):
  I  batch_id  line_no  issue
  B  fingerprint  arrival_seq  batch_id  submitted_at  maker  line_count  total  line_nos
"""
import hashlib
import sys


def flush(batch_id, lines):
    if batch_id is None:
        return
    lines.sort(key=lambda l: int(l[0]))                    # line order, like orderBy(line_no)
    seen, canon, total = set(), [], 0.0
    first_at, maker = min(l[2] for l in lines), lines[0][1]
    for line_no, maker_, at, sort_code, acc, amount_str, ref, flags in lines:
        for issue in flags.split(","):
            if issue != "-":
                print(f"I\t{batch_id}\t{line_no}\t{issue}")
        key = (sort_code, acc, amount_str, ref)
        if key in seen:
            print(f"I\t{batch_id}\t{line_no}\tDUPLICATE_LINE")
        seen.add(key)
        canon.append(f"{sort_code}|{acc}|{amount_str.strip()}|{ref}")
        try:
            total += float(amount_str)
        except ValueError:
            pass
    fingerprint = hashlib.sha256("\n".join(sorted(canon)).encode()).hexdigest()
    seq = batch_id.rsplit("-", 1)[-1]
    nos = ",".join(l[0] for l in lines)
    print(f"B\t{fingerprint}\t{seq}\t{batch_id}\t{first_at}\t{maker}\t{len(lines)}\t{total:.2f}\t{nos}")


current, buf = None, []
for raw in sys.stdin:
    parts = raw.rstrip("\n").split("\t")
    if len(parts) != 9:
        continue
    if parts[0] != current:
        flush(current, buf)
        current, buf = parts[0], []
    buf.append(parts[1:])
flush(current, buf)

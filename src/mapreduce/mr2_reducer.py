#!/usr/bin/env python3
"""
mr2_reducer.py - Hadoop Streaming job 2, REDUCE step: replay detection.

All batches sharing one fingerprint arrive together. They are put in ARRIVAL order (the
sequence number at the end of the batch id, not the timestamp: lesson from Phase 6 run 1).
The first is the original; any later one submitted within WINDOW_DAYS of it is a replay.

Output:  R  batch_id  replay_of  gap_days  line_nos
"""
import datetime as dt
import os
import sys

WINDOW_DAYS = float(os.environ.get("REPLAY_WINDOW_DAYS", "30"))


def flush(group):
    if len(group) < 2:
        return
    group.sort(key=lambda b: int(b[1]))
    first_id, first_at = group[0][2], dt.datetime.fromisoformat(group[0][3])
    for _fp, _seq, batch_id, at, _maker, _n, _total, nos in group[1:]:
        gap = abs((dt.datetime.fromisoformat(at) - first_at).total_seconds()) / 86400.0
        if gap <= WINDOW_DAYS:
            print(f"R\t{batch_id}\t{first_id}\t{gap:.2f}\t{nos}")


current, group = None, []
for raw in sys.stdin:
    parts = raw.rstrip("\n").split("\t")
    if len(parts) != 8:
        continue
    if parts[0] != current:
        flush(group)
        current, group = parts[0], []
    group.append(parts)
flush(group)

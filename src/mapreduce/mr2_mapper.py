#!/usr/bin/env python3
"""
mr2_mapper.py - Hadoop Streaming job 2, MAP step.

Input is the output of job 1. Only the B (batch summary) records are needed here; they are
re-keyed by fingerprint so that all batches with identical payment content meet in one
reducer call. I records are dropped (they stay in job 1's output folder).
"""
import sys

for raw in sys.stdin:
    parts = raw.rstrip("\n").split("\t")
    if parts[0] == "B" and len(parts) == 9:
        print("\t".join(parts[1:]))          # fingerprint becomes the key

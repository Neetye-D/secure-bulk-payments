#!/usr/bin/env python3
"""
mr1_mapper.py - Hadoop Streaming job 1, MAP step (Phase 6b: MapReduce comparison).

Reads plaintext payment CSV lines from HDFS on stdin, checks each line with the same
rules as spark_pipeline.py, and writes one record per line keyed by batch_id, so that
Hadoop's shuffle brings every line of a batch to the same reducer call.

Output (tab separated):  batch_id  line_no  maker  submitted_at  sort  acc  amount  ref  flags
"""
import csv
import re
import sys

ISO_CURRENCY = "GBP"
SORT_RE = re.compile(r"^\d{6}$")
ACC_RE = re.compile(r"^\d{8}$")
WS_RE = re.compile(r"\s+")


def clean(value):
    """Tabs would break the streaming format, so turn any whitespace run into one space."""
    return WS_RE.sub(" ", value)


for row in csv.reader(sys.stdin):
    if len(row) != 14 or row[0] == "batch_id":          # header of each part file, or a broken row
        continue
    (batch_id, line_no, maker, submitted_at, _payer, name, sort_code, acc,
     amount_str, currency, ref, _value_date, _ptype, _cls) = row
    sort_code, acc = sort_code.strip(), acc.strip()
    ref_clean = WS_RE.sub(" ", ref.strip()).upper()
    name_clean = WS_RE.sub(" ", name.strip())
    try:
        amount = float(amount_str.strip())
    except ValueError:
        amount = None

    flags = []
    if not SORT_RE.match(sort_code):
        flags.append("BAD_SORT_CODE")
    if not ACC_RE.match(acc):
        flags.append("BAD_ACCOUNT")
    if amount is None or amount <= 0:
        flags.append("NON_POSITIVE_AMOUNT")
    if currency != ISO_CURRENCY:
        flags.append("BAD_CURRENCY")
    if ref != ref_clean or name != name_clean or name == name.upper():
        flags.append("FORMAT_NOISE")

    print("\t".join([batch_id, line_no, maker, submitted_at, clean(sort_code), clean(acc),
                     clean(amount_str), ref_clean, ",".join(flags) or "-"]))

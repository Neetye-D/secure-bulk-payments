#!/usr/bin/env python3
"""
adversarial_tests.py - attacks the generator never injects, run through the Phase 6 Spark
pipeline (CST4067).

Why
  Phase 6 scored precision/recall 1.0, but the same person wrote the injected errors and the
  detection rules (lessons-log entry 18). This script builds a small clean history and then
  plants hand-made attacks, each with the result we EXPECT, including cases we expect the
  pipeline to MISS. The point is to measure the limits honestly, not to get another 1.0.

Cases
  A1  one ciphertext byte flipped (storage tampering)            -> TAMPERED_CIPHERTEXT
  A2  sort-code ciphertexts swapped between two lines            -> TAMPERED_CIPHERTEXT (AAD binds line)
  A3  exact replay 10 days later, new batch id                   -> REPLAYED_BATCH
  A4  replay with its lines shuffled                             -> REPLAYED_BATCH (order-independent)
  A5  replay submitted by a DIFFERENT maker                      -> REPLAYED_BATCH
  A6  near-replay: one amount changed by 1p                      -> NEAR_REPLAY (fuzzy rule, since v3;
                                                                     the exact fingerprint alone missed it)
  A7  replay 31 days later (outside the 30-day window)           -> MISSED (by design)
  A8  High-value batch labelled Routine (MLS downgrade)          -> label mismatch
  A9  sort code written as 12-34-56                              -> BAD_SORT_CODE (strict; arguably a false positive)
  A10 currency written as 'Gbp'                                  -> BAD_CURRENCY (strict ISO 4217)
  A11 amount written as '1,234.50'                               -> NON_POSITIVE_AMOUNT (unparseable)
  A12 near-replay with one line removed                          -> MISSED (payee set differs; known limit)
  A13 near-replay with every amount +2%                          -> MISSED (outside the 1% tolerance)

Usage (on the VM, venv active; local files only, nothing is uploaded)
  python src/adversarial_tests.py
"""
import argparse
import base64
import csv
import datetime as dt
import json
import os
import random
import subprocess
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pyspark.sql import functions as F

import paycrypto
import spark_pipeline as sp

HERE = os.path.dirname(os.path.abspath(__file__))


def generate_clean(out, seed):
    subprocess.run([sys.executable, os.path.join(HERE, "generate_payments.py"), "--batches", "300",
                    "--lines-per-batch", "40", "--out", out, "--seed", str(seed), "--start", "2026-03-01",
                    "--days", "60", "--error-rate", "0", "--dup-rate", "0", "--replay-rate", "0"],
                   check=True, capture_output=True)
    rows = []
    for name in sorted(os.listdir(out)):
        if name.startswith("payments_part_"):
            with open(os.path.join(out, name), newline="", encoding="utf-8") as f:
                rows += list(csv.DictReader(f))
    return rows


def plant(rows, rng):
    """Return (rows, cases). Each case: id, description, batch_id, line_no or None, expected."""
    by_batch = {}
    for r in rows:
        by_batch.setdefault(r["batch_id"], []).append(r)
    ids = sorted(by_batch)
    seq = max(int(b.split("-")[1]) for b in ids)
    routine = [b for b in ids if by_batch[b][0]["classification"] == "Routine"]
    picks = iter(rng.sample(routine[:150], 14))           # sources from the first half of the period
    cases, new_rows = [], []

    def replay(src, days, maker=None, shuffle=False, tweak=False, drop_line=False, scale=None):
        nonlocal seq
        seq += 1
        when = dt.datetime.fromisoformat(by_batch[src][0]["submitted_at"]) + dt.timedelta(days=days)
        bid = f"B{when:%Y%m}-{seq:06d}"
        lines = [dict(l, batch_id=bid, submitted_at=when.isoformat(timespec="seconds")) for l in by_batch[src]]
        if maker:
            for l in lines:
                l["submitted_by"] = maker
        if shuffle:
            amounts = [(l["sort_code"], l["account_number"], l["amount"], l["payment_ref"], l["beneficiary_name"])
                       for l in lines]
            rng.shuffle(amounts)
            for l, (s, a, m, p, n) in zip(lines, amounts):
                l.update(sort_code=s, account_number=a, amount=m, payment_ref=p, beneficiary_name=n)
        if tweak:
            lines[0]["amount"] = f"{float(lines[0]['amount']) + 0.01:.2f}"
        if drop_line:
            lines = lines[1:]
        if scale:
            for l in lines:
                l["amount"] = f"{float(l['amount']) * scale:.2f}"
        new_rows.extend(lines)
        return bid

    cases.append(("A3", "exact replay 10 days later", replay(next(picks), 10), None, "REPLAYED_BATCH"))
    cases.append(("A4", "replay with lines shuffled", replay(next(picks), 12, shuffle=True), None, "REPLAYED_BATCH"))
    cases.append(("A5", "replay by a different maker", replay(next(picks), 8, maker="maker24"), None, "REPLAYED_BATCH"))
    cases.append(("A6", "near-replay, one amount +1p", replay(next(picks), 9, tweak=True), None, "NEAR_REPLAY"))
    cases.append(("A7", "replay after 31 days", replay(next(picks), 31), None, "MISSED"))
    cases.append(("A12", "near-replay, one line removed", replay(next(picks), 11, drop_line=True), None, "MISSED"))
    cases.append(("A13", "near-replay, every amount +2%", replay(next(picks), 13, scale=1.02), None, "MISSED"))

    b = next(picks); line = by_batch[b][0]                 # A8: MLS downgrade
    line["amount"] = "25000.00"
    cases.append(("A8", "High-value batch labelled Routine", b, None, "LABEL_MISMATCH"))
    b = next(picks); line = by_batch[b][1]
    line["sort_code"] = f"{line['sort_code'][:2]}-{line['sort_code'][2:4]}-{line['sort_code'][4:]}"
    cases.append(("A9", "sort code as 12-34-56", b, line["line_no"], "BAD_SORT_CODE"))
    b = next(picks); line = by_batch[b][2]; line["currency"] = "Gbp"
    cases.append(("A10", "currency 'Gbp'", b, line["line_no"], "BAD_CURRENCY"))
    b = next(picks); line = by_batch[b][3]; line["amount"] = "1,234.50"
    cases.append(("A11", "amount '1,234.50'", b, line["line_no"], "NON_POSITIVE_AMOUNT"))
    tamper = (next(picks), next(picks))                    # A1, A2 applied after encryption
    cases.append(("A1", "one ciphertext byte flipped", tamper[0], by_batch[tamper[0]][4]["line_no"], "TAMPERED_CIPHERTEXT"))
    cases.append(("A2", "ciphertexts swapped between lines", tamper[1], by_batch[tamper[1]][5]["line_no"], "TAMPERED_CIPHERTEXT"))
    return rows + new_rows, cases, tamper


def encrypt_rows(rows, key, path, tamper, by_line):
    aes = AESGCM(key)
    fields = [f + "_enc" if f in paycrypto.SENSITIVE else f for f in rows[0].keys()]
    enc = []
    for r in rows:
        o = {k: v for k, v in r.items() if k not in paycrypto.SENSITIVE}
        for f in paycrypto.SENSITIVE:
            o[f + "_enc"] = paycrypto.encrypt_value(aes, r, f)
        enc.append(o)
    # A1: flip one bit inside the ciphertext of line 5 of the first tamper batch
    t1 = [o for o in enc if o["batch_id"] == tamper[0]][4]
    raw = bytearray(base64.b64decode(t1["sort_code_enc"])); raw[14] ^= 1
    t1["sort_code_enc"] = base64.b64encode(bytes(raw)).decode()
    # A2: swap the sort-code ciphertexts of lines 6 and 7 of the second tamper batch
    t2 = [o for o in enc if o["batch_id"] == tamper[1]]
    t2[5]["sort_code_enc"], t2[6]["sort_code_enc"] = t2[6]["sort_code_enc"], t2[5]["sort_code_enc"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(enc)


def main():
    ap = argparse.ArgumentParser(description="Adversarial tests for the Phase 6 pipeline")
    ap.add_argument("--work", default="data/adversarial")
    ap.add_argument("--logs", default="logs")
    ap.add_argument("--seed", type=int, default=2718)
    a = ap.parse_args()
    t0 = time.perf_counter()
    rng = random.Random(a.seed)
    rows = generate_clean(os.path.join(a.work, "clean"), a.seed)
    rows, cases, tamper = plant(rows, rng)
    key = paycrypto.load_data_key()
    enc_dir = os.path.join(a.work, "enc")
    encrypt_rows(rows, key, os.path.join(enc_dir, "payments_part_00001.csv"), tamper, None)

    os.makedirs(os.path.join(a.logs, "spark-events"), exist_ok=True)
    spark = sp.build_spark(False, os.path.join(a.logs, "spark-events"))
    spark.sparkContext.setLogLevel("WARN")
    df, summary, issues = sp.process(spark, enc_dir, key, 30)
    issue_rows = issues.collect()
    batches = {r["batch_id"]: r.asDict() for r in summary.collect()}
    found = {}
    for r in issue_rows:
        found.setdefault(r["batch_id"], set()).add((r["line_no"], r["issue"]))

    results = []
    for cid, desc, bid, line, expected in sorted(cases, key=lambda c: int(c[0][1:])):
        b = batches.get(bid, {})
        if expected in ("REPLAYED_BATCH", "NEAR_REPLAY", "MISSED"):
            observed = ("REPLAYED_BATCH" if b.get("is_replay") else
                        "NEAR_REPLAY" if b.get("is_near_replay") else "MISSED")
            detail = (f"replay_of={b.get('replay_of')}, near_replay_of={b.get('near_replay_of')}, "
                      f"gap={b.get('gap_days')} d")
        elif expected == "LABEL_MISMATCH":
            observed = "LABEL_MISMATCH" if b.get("label_ok") is False else "label ok"
            detail = f"label={b.get('classification')}, computed={b.get('computed_class')}"
        else:
            hits = {i for (ln, i) in found.get(bid, set()) if str(ln) == str(line)}
            observed = expected if expected in hits else (",".join(sorted(hits)) or "nothing")
            detail = f"line {line}: {sorted(hits)}"
        results.append({"case": cid, "attack": desc, "batch": bid, "expected": expected,
                        "observed": observed, "as_expected": observed == expected, "detail": detail})
    spark.stop()

    print(f"\n=== Adversarial tests: {len(rows):,} lines, {len(batches)} batches, Phase 6 rules ===")
    print(f"{'case':<5} {'attack':<36} {'expected':<20} {'observed':<20} ok")
    for r in results:
        print(f"{r['case']:<5} {r['attack']:<36} {r['expected']:<20} {r['observed']:<20} "
              f"{'yes' if r['as_expected'] else 'NO'}   ({r['detail']})")
    ok = sum(r["as_expected"] for r in results)
    misses = sum(r["expected"] == "MISSED" for r in results)
    print(f"{ok}/{len(results)} behaved as predicted (including the {misses} predicted misses); "
          f"{time.perf_counter() - t0:.1f} s")
    out = os.path.join(a.logs, f"adversarial_{dt.datetime.now():%Y%m%d_%H%M%S}.json")
    with open(out, "w") as f:
        json.dump({"seed": a.seed, "lines": len(rows), "results": results}, f, indent=2)
    print(f"saved {out}")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())

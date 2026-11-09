#!/usr/bin/env python3
"""
generate_payments.py - synthetic bulk-payment data generator (CST4067 project).

Produces realistic UK bulk-payment batches (payroll, supplier, expenses, refunds)
for a payment bureau. No real personal data is used: all names come from Faker
and all sort codes / account numbers are random.

Two kinds of output:
  * history mode (default): many batches written into large CSV part files,
    used later by Hadoop/Spark (duplicate detection, totals, analytics).
  * --file-per-batch: one CSV per batch, used by the submit workflow
    (encrypt, sign, upload one batch at a time).

Known problems are injected on purpose so that validation and duplicate
detection can be MEASURED later. The ground truth is written to a separate
labels.csv file and is never mixed into the payment data itself.

Usage examples:
  python generate_payments.py --batches 10 --lines-per-batch 100 --out ../data/sample
  python generate_payments.py --batches 20000 --lines-per-batch 100 --out ../data/history
  python generate_payments.py --batches 3 --lines-per-batch 250 --file-per-batch --out ../data/batches
"""
import argparse
import csv
import datetime as dt
import json
import os
import random
import time
from collections import deque

from faker import Faker

HEADER = ["batch_id", "line_no", "submitted_by", "submitted_at", "payer_account",
          "beneficiary_name", "sort_code", "account_number", "amount", "currency",
          "payment_ref", "value_date", "payment_type", "classification"]

# payment type -> (probability, min amount, max amount) in GBP
PAYMENT_TYPES = {
    "SALARY":   (0.60, 900.00, 6500.00),
    "SUPPLIER": (0.25, 50.00, 6000.00),
    "EXPENSES": (0.10, 10.00, 1500.00),
    "REFUND":   (0.05, 5.00, 900.00),
}
HIGH_VALUE_LINE = 20_000.00     # any single line at/above this -> High-value batch
HIGH_VALUE_BATCH = 500_000.00   # batch total at/above this     -> High-value batch
LARGE_INVOICE_RATE = 0.01       # chance that a supplier line is a large invoice (20k-150k)
MAKERS = [f"maker{i:02d}" for i in range(1, 26)]   # users who submit batches


def digits(rng, n):
    """Random string of n digits (leading zeros allowed, as in real sort codes)."""
    return "".join(rng.choice("0123456789") for _ in range(n))


def add_business_days(day, n):
    """Value date = submission date + n working days (skip weekends)."""
    while n > 0:
        day += dt.timedelta(days=1)
        if day.weekday() < 5:
            n -= 1
    return day


class Generator:
    def __init__(self, args):
        self.a = args
        self.rng = random.Random(args.seed)          # fixed seed -> reproducible data
        self.fake = Faker("en_GB")
        Faker.seed(args.seed)
        self.labels = []                              # ground truth of injected issues
        self.recent = deque(maxlen=200)               # recent batches, for replay injection
        self.counts = {"batches": 0, "lines": 0, "replayed_batches": 0, "issues": {}}
        self._build_reference_data()

    # ---------------------------------------------------------------- reference data
    def _build_reference_data(self):
        """Beneficiaries and payers are re-used across batches, as in real life
        (the same employees are paid every month). This makes duplicate detection
        meaningful: a genuine monthly salary must not be flagged, a repeat must."""
        rng = self.rng
        self.beneficiaries = [
            {"name": self.fake.name(), "sort_code": digits(rng, 6), "account": digits(rng, 8)}
            for _ in range(self.a.beneficiaries)
        ]
        self.payers = []
        for _ in range(self.a.payers):
            size = max(self.a.lines_per_batch, rng.randint(150, 600))
            people = rng.sample(range(len(self.beneficiaries)), min(size, len(self.beneficiaries)))
            # each payee has a stable base amount per payment type (e.g. a monthly salary)
            base = {i: rng.uniform(0.2, 1.0) for i in people}
            # payers differ in size: a bigger employer pays higher salaries / invoices
            self.payers.append({"account": digits(rng, 8), "people": people, "base": base,
                                "scale": rng.uniform(0.6, 1.4)})

    # ---------------------------------------------------------------- one batch
    def _amount(self, ptype, factor, scale):
        if ptype == "SUPPLIER" and self.rng.random() < LARGE_INVOICE_RATE:
            return round(self.rng.uniform(20_000, 150_000), 2)          # occasional large invoice
        _, lo, hi = PAYMENT_TYPES[ptype]
        value = (lo + (hi - lo) * factor) * scale * self.rng.uniform(0.95, 1.05)
        return round(value, 2)

    def _new_batch(self, seq, when):
        rng = self.rng
        ptype = rng.choices(list(PAYMENT_TYPES), weights=[v[0] for v in PAYMENT_TYPES.values()])[0]
        payer = rng.choice(self.payers)
        maker = rng.choice(MAKERS)
        batch_id = f"B{when:%Y%m}-{seq:06d}"
        value_date = add_business_days(when.date(), rng.randint(1, 3))
        period = f"{when:%b%y}".upper()                       # e.g. NOV26
        chosen = rng.sample(payer["people"], self.a.lines_per_batch)

        lines = []
        for n, idx in enumerate(chosen, start=1):
            b = self.beneficiaries[idx]
            ref_prefix = {"SALARY": "SAL", "SUPPLIER": "INV", "EXPENSES": "EXP", "REFUND": "RFD"}[ptype]
            ref = f"{ref_prefix} {period} {idx:06d}" if ptype == "SALARY" else f"{ref_prefix}{digits(rng, 7)}"
            lines.append({
                "batch_id": batch_id, "line_no": n, "submitted_by": maker,
                "submitted_at": when.isoformat(timespec="seconds"), "payer_account": payer["account"],
                "beneficiary_name": b["name"], "sort_code": b["sort_code"], "account_number": b["account"],
                "amount": self._amount(ptype, payer["base"][idx], payer["scale"]), "currency": "GBP",
                "payment_ref": ref, "value_date": value_date.isoformat(), "payment_type": ptype,
            })
        self._inject_line_issues(lines)
        self._classify(lines)
        return lines

    def _classify(self, lines):
        """MLS-style label used later for access control: Routine or High-value."""
        amounts = [l["amount"] for l in lines if isinstance(l["amount"], float)]
        high = sum(amounts) >= HIGH_VALUE_BATCH or any(a >= HIGH_VALUE_LINE for a in amounts)
        for l in lines:
            l["classification"] = "High-value" if high else "Routine"

    # ---------------------------------------------------------------- injected issues
    def _label(self, line, issue, detail=""):
        self.labels.append({"batch_id": line["batch_id"], "line_no": line["line_no"],
                            "issue": issue, "detail": detail})
        self.counts["issues"][issue] = self.counts["issues"].get(issue, 0) + 1

    def _inject_line_issues(self, lines):
        rng, rate = self.rng, self.a.error_rate
        for line in lines:
            if rng.random() >= rate:
                continue
            issue = rng.choice(["BAD_SORT_CODE", "BAD_ACCOUNT", "NON_POSITIVE_AMOUNT",
                                "BAD_CURRENCY", "FORMAT_NOISE"])
            if issue == "BAD_SORT_CODE":
                line["sort_code"] = line["sort_code"][:5]                    # 5 digits
            elif issue == "BAD_ACCOUNT":
                line["account_number"] = line["account_number"][:7] + "X"   # not numeric
            elif issue == "NON_POSITIVE_AMOUNT":
                line["amount"] = rng.choice([0.0, -round(line["amount"], 2)])
            elif issue == "BAD_CURRENCY":
                line["currency"] = rng.choice(["USD", "EUR", "gbp "])
            elif issue == "FORMAT_NOISE":                                     # valid after cleaning
                line["beneficiary_name"] = "  " + line["beneficiary_name"].upper() + " "
                line["payment_ref"] = line["payment_ref"].lower() + "  "
            self._label(line, issue)
        # exact duplicate line inside the same batch (a common keying error)
        if rng.random() < self.a.dup_rate * len(lines):
            src = rng.choice(lines)
            dup = dict(src, line_no=len(lines) + 1)
            lines.append(dup)
            self._label(dup, "DUPLICATE_LINE", f"copy of line {src['line_no']}")

    def _replay(self, seq, when):
        """A whole earlier batch submitted again under a new batch id (replay attack
        or double submission). Same beneficiaries, amounts and references."""
        src = self.rng.choice(self.recent)
        new_id = f"B{when:%Y%m}-{seq:06d}"
        lines = []
        for l in src:
            c = dict(l, batch_id=new_id, submitted_at=when.isoformat(timespec="seconds"))
            lines.append(c)
            self._label(c, "REPLAYED_BATCH", f"replay of {l['batch_id']}")
        self.counts["replayed_batches"] += 1
        return lines

    # ---------------------------------------------------------------- output
    def run(self):
        a, rng = self.a, self.rng
        os.makedirs(a.out, exist_ok=True)
        start = dt.datetime.fromisoformat(a.start)
        span = dt.timedelta(days=a.days).total_seconds()
        # submission times spread over the period, in order
        times = sorted(start + dt.timedelta(seconds=rng.uniform(0, span)) for _ in range(a.batches))
        times = [t.replace(hour=rng.randint(8, 17), microsecond=0) for t in times]

        writer, fh, part, rows_in_part = None, None, 0, 0

        def open_part(name):
            f = open(os.path.join(a.out, name), "w", newline="", encoding="utf-8")
            w = csv.DictWriter(f, fieldnames=HEADER)
            w.writeheader()
            return f, w

        for seq, when in enumerate(times, start=1):
            if self.recent and rng.random() < a.replay_rate:
                lines = self._replay(seq, when)
            else:
                lines = self._new_batch(seq, when)
                self.recent.append(lines)

            if a.file_per_batch:
                fh, writer = open_part(f"batch_{lines[0]['batch_id']}.csv")
            elif writer is None or rows_in_part >= a.rows_per_file:   # whole batches only
                if fh:
                    fh.close()
                part += 1
                rows_in_part = 0
                fh, writer = open_part(f"payments_part_{part:05d}.csv")

            for l in lines:
                row = dict(l)
                if isinstance(row["amount"], float):
                    row["amount"] = f"{row['amount']:.2f}"
                writer.writerow(row)
            rows_in_part += len(lines)
            self.counts["batches"] += 1
            self.counts["lines"] += len(lines)
            if a.file_per_batch:
                fh.close()
                fh, writer = None, None
        if fh:
            fh.close()

        with open(os.path.join(a.out, "labels.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["batch_id", "line_no", "issue", "detail"])
            w.writeheader()
            w.writerows(self.labels)
        manifest = {"generated_at": dt.datetime.now().isoformat(timespec="seconds"),
                    "parameters": vars(a), **self.counts}
        with open(os.path.join(a.out, "manifest.json"), "w") as f:
            json.dump(manifest, f, indent=2)
        return manifest


def main():
    p = argparse.ArgumentParser(description="Synthetic bulk-payment data generator")
    p.add_argument("--batches", type=int, default=10)
    p.add_argument("--lines-per-batch", type=int, default=100)
    p.add_argument("--out", default="../data/sample")
    p.add_argument("--file-per-batch", action="store_true", help="one CSV per batch")
    p.add_argument("--rows-per-file", type=int, default=100_000, help="rows per part file")
    p.add_argument("--payers", type=int, default=200, help="client organisations")
    p.add_argument("--beneficiaries", type=int, default=50_000, help="distinct payees")
    p.add_argument("--start", default="2025-11-01", help="first submission date")
    p.add_argument("--days", type=int, default=365, help="period covered")
    p.add_argument("--error-rate", type=float, default=0.005, help="share of lines with an injected error")
    p.add_argument("--dup-rate", type=float, default=0.0005, help="per-line chance of a duplicated line")
    p.add_argument("--replay-rate", type=float, default=0.002, help="share of batches that are replays")
    p.add_argument("--seed", type=int, default=4067)
    args = p.parse_args()

    t0 = time.time()
    m = Generator(args).run()
    print(f"Batches: {m['batches']:,}  Lines: {m['lines']:,}  Replayed batches: {m['replayed_batches']}")
    print("Injected issues:", ", ".join(f"{k}={v}" for k, v in sorted(m["issues"].items())) or "none")
    print(f"Output: {os.path.abspath(args.out)}  ({time.time() - t0:.1f}s)")


if __name__ == "__main__":
    main()

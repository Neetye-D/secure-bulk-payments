#!/usr/bin/env python3
"""
dp_report.py - Phase 7: differentially private (DP) statistics on the payment history (CST4067).

Why this exists
  Auditors and managers want aggregate statistics (how many salary payments, how much money
  per month), but they must not be able to learn anything about one individual payee. Plain
  totals are not safe: two totals that differ by one person ("all salaries" vs "all salaries
  except Ms Hall's") reveal that person's salary exactly (a DIFFERENCING attack). The Laplace
  mechanism adds random noise calibrated so that any single payee's payments change the
  released numbers by at most a bounded, deniable amount.

What it does
  1. READ     the encrypted history from ADLS ('raw'), as in Phase 6, and decrypt sort code and
              account number in memory - only to identify the payee (never written out).
  2. CLEAN    keep valid lines only (Phase 6 rules) and, if the Phase 6 output exists, drop the
              batches and lines Phase 6 flagged as replays or duplicates (no double counting).
  3. BOUND    the privacy unit is one PAYEE in one CALENDAR MONTH. Each payee keeps at most
              k lines per month (chosen at random) and each amount is clipped at C pounds.
              That caps what one payee can change:  counts by k,  sums by k*C  (L1 sensitivity).
  4. AGGREGATE with Spark: true counts and sums per day x payment type x maker (the finest
              level); coarser tables are roll-ups of it, done on the driver.
  5. RELEASE  one table (default: month x payment type) with Laplace noise, scale = sensitivity
              / epsilon, using the operating system's secure random generator. Half of epsilon
              is spent on counts, half on sums. Cells whose NOISY count is below 10 are
              suppressed. The cell list is fixed in advance (all months x all types), so an
              empty cell is released (with noise) instead of revealing itself by being absent.
  6. BUDGET   every release is recorded in MongoDB (dp_releases). Releases add up (sequential
              composition), so a new release is refused if the total epsilon would exceed
              --budget.
  7. EVALUATE the accuracy/privacy trade-off for epsilon 0.1 / 0.5 / 1.0 at three granularities
              (month x type, day x type, day x type x maker) over many noise draws, the bias
              caused by bounding/clipping, and a simulated differencing attack on one payee.
              (Internal analysis on synthetic data to choose epsilon - it is not released.)
  8. PUBLISH  the released table + metadata to the private 'processed' container
              (dp_reports/), where the Auditor role reads it with 'bulkpay report'.

Usage (on the VM, in ~/cst4067-project with the venv active; run as the admin)
  python src/dp_report.py                         # full run: evaluate + release at epsilon 1.0
  python src/dp_report.py --no-release            # evaluation only (spends no budget)
  python src/dp_report.py --input data/history_enc --local-out data/dp   # local test
"""
import argparse
import collections
import datetime as dt
import getpass
import hashlib
import json
import math
import os
import random
import statistics
import time

from pyspark.sql import Window
from pyspark.sql import functions as F
from pyspark import StorageLevel

import spark_pipeline as sp                     # Phase 6: Spark session, decrypt UDF, paths

TYPES = ["SALARY", "SUPPLIER", "EXPENSES", "REFUND"]          # public: the bureau's product list
MAKERS = [f"maker{i:02d}" for i in range(1, 26)]               # public: the bureau's staff list
GRANULARITIES = {"month_type": ("month", "type"),
                 "day_type": ("day", "type"),
                 "day_type_maker": ("day", "type", "maker")}
SECURE = random.SystemRandom()                  # os.urandom-backed: unpredictable noise


# ------------------------------------------------------------------ the Laplace mechanism
def laplace(scale, rng=SECURE):
    """One draw from Laplace(0, scale): difference of two exponential draws."""
    return scale * (rng.expovariate(1.0) - rng.expovariate(1.0))


def scales(epsilon, k, clip):
    """Noise scale b = sensitivity / epsilon, with epsilon split evenly between counts and sums."""
    eps_half = epsilon / 2
    return k / eps_half, k * clip / eps_half


def domain(gran, start, end):
    """Every cell of a table, fixed in advance from public information (dates, types, makers)."""
    months, days, d = [], [], start
    while d <= end:
        days.append(d.isoformat())
        if d.strftime("%Y-%m") not in months:
            months.append(d.strftime("%Y-%m"))
        d += dt.timedelta(days=1)
    values = {"month": months, "day": days, "type": TYPES, "maker": MAKERS}
    cells = [()]
    for dim in GRANULARITIES[gran]:
        cells = [c + (v,) for c in cells for v in values[dim]]
    return cells


def roll_up(finest, gran):
    """Sum the day x type x maker table up to a coarser table (counts and sums)."""
    dims = GRANULARITIES[gran]
    out = collections.defaultdict(lambda: [0, 0.0])
    for (day, ptype, maker), (n, s) in finest.items():
        parts = {"month": day[:7], "day": day, "type": ptype, "maker": maker}
        cell = out[tuple(parts[d] for d in dims)]
        cell[0] += n
        cell[1] += s
    return out


def release(table, cells, epsilon, k, clip, min_count):
    """The DP release: noise every cell of the fixed domain, then suppress small NOISY counts."""
    b_count, b_sum = scales(epsilon, k, clip)
    rows = []
    for cell in cells:
        n, s = table.get(cell, (0, 0.0))
        noisy_n = n + laplace(b_count)
        noisy_s = s + laplace(b_sum)
        if noisy_n < min_count:                              # decided on the noisy value only
            rows.append(list(cell) + ["suppressed", "", ""])
        else:                                                # rounding/mean = post-processing
            n_out, s_out = round(noisy_n), max(0.0, round(noisy_s, 2))
            rows.append(list(cell) + [n_out, f"{s_out:.2f}", f"{s_out / n_out:.2f}"])
    return rows


# ------------------------------------------------------------------ evaluation (not released)
def evaluate(true_b, true_raw, cells, eps_list, k, clip, min_count, trials, seed):
    rng = random.Random(seed)                                # reproducible experiment
    big = [c for c in cells if true_b.get(c, (0, 0))[0] >= min_count]
    small = [c for c in cells if true_b.get(c, (0, 0))[0] < min_count]
    bias_n = [(true_raw[c][0] - true_b[c][0]) / true_raw[c][0] for c in big]
    bias_s = [(true_raw[c][1] - true_b[c][1]) / true_raw[c][1] for c in big]
    out = []
    for eps in eps_list:
        b_count, b_sum = scales(eps, k, clip)
        err_n, err_s, wrong_supp, wrong_rel, supp = [], [], 0, 0, 0
        for _ in range(trials):
            for c in cells:
                n, s = true_b.get(c, (0, 0.0))
                nn = n + laplace(b_count, rng)
                if nn < min_count:
                    supp += 1
                    wrong_supp += n >= min_count
                    continue
                wrong_rel += n < min_count
                if n >= min_count:
                    err_n.append(abs(nn - n) / n)
                    err_s.append(abs(laplace(b_sum, rng)) / s if s else 0.0)
        out.append({
            "epsilon": eps, "cells": len(cells), "cells_true_ge_min": len(big),
            "noise_scale_count": round(b_count, 2), "noise_scale_sum": round(b_sum, 2),
            "median_rel_err_count_pct": round(100 * statistics.median(err_n), 3) if err_n else None,
            "median_rel_err_sum_pct": round(100 * statistics.median(err_s), 3) if err_s else None,
            "suppressed_pct": round(100 * supp / (trials * len(cells)), 2),
            "wrongly_suppressed_pct": round(100 * wrong_supp / (trials * len(big)), 2) if big else None,
            "wrongly_released_pct": round(100 * wrong_rel / (trials * len(small)), 2) if small else None,
            "bounding_bias_count_pct": round(100 * statistics.median(bias_n), 2) if bias_n else None,
            "bounding_bias_sum_pct": round(100 * statistics.median(bias_s), 2) if bias_s else None,
        })
    return out


def differencing_attack(target_sum, eps_list, k, clip, trials, seed):
    """Attacker sees the table with and without one payee and subtracts the two sums.
    Without DP the difference IS the payee's total. With DP it is buried in noise."""
    rng = random.Random(seed + 1)
    res = {"payee_month_total": round(target_sum, 2), "no_dp_estimate": round(target_sum, 2)}
    for eps in eps_list:
        _, b_sum = scales(eps, k, clip)
        hits = sum(abs((laplace(b_sum, rng) - laplace(b_sum, rng))) <= 0.10 * target_sum
                   for _ in range(trials))
        res[f"eps_{eps}_attacker_within_10pct"] = f"{100 * hits / trials:.1f}%"
    return res


# ------------------------------------------------------------------ Spark part
def load_clean(spark, input_path, phase6_path, key, start, end):
    raw = (spark.read.option("header", True).option("inferSchema", False)
           .csv(input_path.rstrip("/") + "/payments_part_*.csv"))
    dec = sp.make_decrypt_udf(key)
    df = (raw.withColumn("d", dec("batch_id", "line_no", "sort_code_enc", "account_number_enc"))
          .select("batch_id", F.col("line_no").cast("int").alias("line_no"),
                  F.col("submitted_by").alias("maker"),
                  F.to_date(F.to_timestamp("submitted_at")).alias("day_d"),
                  F.col("payment_type").alias("type"), "currency",
                  F.trim("amount").cast("double").alias("amount"),
                  F.trim("d.sort_code").alias("sc"), F.trim("d.account_number").alias("acc"),
                  F.col("d.ok").alias("ok")))
    valid = (F.col("ok") & F.col("sc").rlike(r"^\d{6}$") & F.col("acc").rlike(r"^\d{8}$")
             & (F.col("amount") > 0) & (F.col("currency") == "GBP")
             & F.col("type").isin(TYPES) & F.col("maker").isin(MAKERS)
             & F.col("day_d").between(F.lit(start.isoformat()).cast("date"), F.lit(end.isoformat()).cast("date")))
    df = df.where(F.coalesce(valid, F.lit(False)))
    excluded = {"replayed_batches": None, "duplicate_lines": None}
    if phase6_path:
        try:                                    # reuse Phase 6 findings instead of recomputing them
            rep = (spark.read.parquet(phase6_path.rstrip("/") + "/batch_summary")
                   .where("is_replay").select("batch_id"))
            dup = (spark.read.parquet(phase6_path.rstrip("/") + "/line_issues")
                   .where("issue = 'DUPLICATE_LINE'").select("batch_id", "line_no"))
            excluded = {"replayed_batches": rep.count(), "duplicate_lines": dup.count()}
            df = (df.join(F.broadcast(rep), "batch_id", "left_anti")
                    .join(F.broadcast(dup), ["batch_id", "line_no"], "left_anti"))
        except Exception as e:                                   # Phase 6 output not found
            print(f"NOTE: Phase 6 output not read ({type(e).__name__}); replays/duplicates kept")
    # payee id = SHA-256 of the decrypted sort code + account; used for bounding only, never output
    return (df.withColumn("payee", F.sha2(F.concat_ws("|", "sc", "acc"), 256))
              .withColumn("day", F.date_format("day_d", "yyyy-MM-dd"))
              .withColumn("month", F.date_format("day_d", "yyyy-MM"))
              .select("payee", "month", "day", "type", "maker", "amount")), excluded


def bound(df, k, clip):
    """Contribution bounding: <= k random lines per payee per month, each amount <= clip."""
    w = Window.partitionBy("payee", "month").orderBy(F.rand())
    return (df.withColumn("rn", F.row_number().over(w)).where(F.col("rn") <= k)
              .withColumn("amount", F.least(F.col("amount"), F.lit(float(clip)))).drop("rn"))


def finest_table(df):
    rows = (df.groupBy("day", "type", "maker")
              .agg(F.count("*").alias("n"), F.sum("amount").alias("s")).collect())
    return {(r["day"], r["type"], r["maker"]): (r["n"], r["s"]) for r in rows}


# ------------------------------------------------------------------ publishing
def publish(rows, header, meta, local_out):
    csv_text = ",".join(header) + "\n" + "\n".join(",".join(str(v) for v in r) for r in rows) + "\n"
    meta["sha256"] = hashlib.sha256(csv_text.encode()).hexdigest()
    meta_text = json.dumps(meta, indent=2)
    rid = meta["release_id"]
    if local_out:
        os.makedirs(local_out, exist_ok=True)
        for name, text in ((f"{rid}.csv", csv_text), (f"{rid}.json", meta_text),
                           ("latest.csv", csv_text), ("latest.json", meta_text)):
            with open(os.path.join(local_out, name), "w") as f:
                f.write(text)
        return f"{local_out}/{rid}.csv"
    import batchstore
    from azure.identity import ManagedIdentityCredential
    from azure.storage.blob import BlobServiceClient
    svc = BlobServiceClient(account_url=batchstore.STORAGE_URL, credential=ManagedIdentityCredential())
    for name, text in ((f"dp_reports/{rid}.csv", csv_text), (f"dp_reports/{rid}.json", meta_text),
                       ("dp_reports/latest.csv", csv_text), ("dp_reports/latest.json", meta_text)):
        svc.get_blob_client("processed", name).upload_blob(text.encode(), overwrite=True)
    return f"processed/dp_reports/{rid}.csv"


def ledger():
    import batchstore
    return batchstore.db().dp_releases


def print_table(rows, cols):
    widths = [max(len(str(c)), *(len(str(r.get(c, ""))) for r in rows)) for c in cols]
    print("  ".join(str(c).ljust(w) for c, w in zip(cols, widths)))
    for r in rows:
        print("  ".join(str(r.get(c, "")).ljust(w) for c, w in zip(cols, widths)))


def main():
    p = argparse.ArgumentParser(description="Phase 7 - differentially private reporting")
    p.add_argument("--input", default=sp.DEFAULT_IN)
    p.add_argument("--phase6", default=sp.DEFAULT_OUT, help="Phase 6 output (to drop replays/duplicates); '' = skip")
    p.add_argument("--from", dest="start", default="2025-11-01")
    p.add_argument("--to", dest="end", default="2026-10-31")
    p.add_argument("--epsilon", type=float, default=1.0, help="budget spent by this release")
    p.add_argument("--granularity", choices=list(GRANULARITIES), default="month_type")
    p.add_argument("--k", type=int, default=8, help="max lines per payee per month")
    p.add_argument("--clip", type=float, default=10_000, help="max amount per line (GBP)")
    p.add_argument("--min-count", type=int, default=10, help="suppress cells with noisy count below this")
    p.add_argument("--budget", type=float, default=3.0, help="total epsilon allowed over all releases")
    p.add_argument("--eval-eps", default="0.1,0.5,1.0")
    p.add_argument("--trials", type=int, default=100)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--no-release", action="store_true", help="evaluation only; spends no budget")
    p.add_argument("--local-out", default="", help="write the release here instead of ADLS + MongoDB")
    p.add_argument("--logs", default="logs")
    p.add_argument("--pause", action="store_true", help="wait for Enter before stopping (Spark UI)")
    a = p.parse_args()

    import paycrypto
    start, end = dt.date.fromisoformat(a.start), dt.date.fromisoformat(a.end)
    eps_list = [float(x) for x in a.eval_eps.split(",")]
    os.makedirs(os.path.join(a.logs, "spark-events"), exist_ok=True)
    cloud = a.input.startswith("abfss://")
    t, t0 = {}, time.perf_counter()

    # budget check first: refuse before doing any work on the data
    if not a.no_release:
        spent = 0.0 if a.local_out else sum(r["epsilon"] for r in ledger().find({}, {"epsilon": 1}))
        if spent + a.epsilon > a.budget + 1e-9:
            print(f"REFUSED: budget {a.budget} would be exceeded (spent {spent}, asked {a.epsilon})")
            return 2

    spark = sp.build_spark(cloud, os.path.join(a.logs, "spark-events"))
    spark.sparkContext.setLogLevel("WARN")
    spark.sparkContext.setJobGroup("dp", "Phase 7 DP report")
    key = paycrypto.load_data_key()
    t["startup_s"] = time.perf_counter() - t0

    t1 = time.perf_counter()
    clean, excluded = load_clean(spark, a.input, a.phase6, key, start, end)
    clean = clean.persist(StorageLevel.MEMORY_AND_DISK)
    n_clean = clean.count()
    per_pm = clean.groupBy("payee", "month").count()
    contrib = {r["count"]: r["c"] for r in per_pm.groupBy("count").agg(F.count("*").alias("c")).collect()}
    t["read_decrypt_clean_s"] = time.perf_counter() - t1

    t2 = time.perf_counter()
    raw_fine = finest_table(clean)
    bounded = bound(clean, a.k, a.clip).persist(StorageLevel.MEMORY_AND_DISK)
    b_fine = finest_table(bounded)
    n_bounded = sum(v[0] for v in b_fine.values())
    # one payee-month for the differencing-attack demo (largest SALARY contributor after bounding)
    target = (bounded.where("type = 'SALARY'").groupBy("payee", "month")
              .agg(F.sum("amount").alias("s")).orderBy(F.desc("s"), "payee").first())
    t["bound_aggregate_s"] = time.perf_counter() - t2

    t3 = time.perf_counter()
    accuracy = []
    for gran in GRANULARITIES:
        cells = domain(gran, start, end)
        tb, tr = roll_up(b_fine, gran), roll_up(raw_fine, gran)
        trials = a.trials if gran != "day_type_maker" else max(10, a.trials // 5)
        for row in evaluate(tb, tr, cells, eps_list, a.k, a.clip, a.min_count, trials, a.seed):
            accuracy.append({"granularity": gran, "trials": trials, **row})
    attack = differencing_attack(target["s"], eps_list, a.k, a.clip, 10_000, a.seed)
    t["evaluate_s"] = time.perf_counter() - t3

    stamp = dt.datetime.now()
    result = {"run_at": stamp.isoformat(timespec="seconds"), "input": a.input,
              "lines_clean": n_clean, "lines_after_bounding": n_bounded,
              "lines_dropped_by_bounding_pct": round(100 * (n_clean - n_bounded) / n_clean, 2),
              "excluded_using_phase6": excluded, "k": a.k, "clip_gbp": a.clip,
              "min_count": a.min_count, "payee_months": sum(contrib.values()),
              "payee_months_over_k_pct": round(100 * sum(c for n, c in contrib.items() if n > a.k)
                                               / sum(contrib.values()), 2),
              "accuracy": accuracy, "differencing_attack": attack}

    print(f"\n=== Phase 7 DP report: {n_clean:,} clean lines, {result['payee_months']:,} payee-months ===")
    print(f"bounding k={a.k} lines/payee/month, clip £{a.clip:,.0f}: kept {n_bounded:,} lines "
          f"({result['lines_dropped_by_bounding_pct']}% dropped)")
    print(f"excluded using Phase 6 results: {excluded['replayed_batches']} replayed batches, "
          f"{excluded['duplicate_lines']} duplicate lines")
    print("\nAccuracy / privacy trade-off (lower epsilon = more privacy, more noise):")
    print_table(accuracy, ["granularity", "epsilon", "cells", "noise_scale_count", "median_rel_err_count_pct",
                           "median_rel_err_sum_pct", "suppressed_pct", "wrongly_suppressed_pct",
                           "wrongly_released_pct", "bounding_bias_count_pct", "bounding_bias_sum_pct"])
    print("\nDifferencing attack on one payee-month (SALARY, after bounding):")
    for k_, v in attack.items():
        print(f"  {k_}: {v}")

    if not a.no_release:
        t4 = time.perf_counter()
        cells = domain(a.granularity, start, end)
        rows = release(roll_up(b_fine, a.granularity), cells, a.epsilon, a.k, a.clip, a.min_count)
        header = list(GRANULARITIES[a.granularity]) + ["noisy_count", "noisy_sum_gbp", "noisy_mean_gbp"]
        b_count, b_sum = scales(a.epsilon, a.k, a.clip)
        meta = {"release_id": f"dp_{a.granularity}_{stamp:%Y%m%d_%H%M%S}", "created_at": result["run_at"],
                "created_by": getpass.getuser(), "granularity": a.granularity,
                "period": f"{a.start}..{a.end}", "epsilon": a.epsilon,
                "epsilon_split": "half counts, half sums", "privacy_unit": "one payee in one calendar month",
                "mechanism": "Laplace, OS secure random", "k": a.k, "clip_gbp": a.clip,
                "noise_scale_count": b_count, "noise_scale_sum": b_sum,
                "suppression": f"noisy count < {a.min_count}", "cells": len(rows),
                "suppressed": sum(r[-3] == "suppressed" for r in rows)}
        where = publish(rows, header, meta, a.local_out)
        if not a.local_out:
            ledger().insert_one({**meta, "blob": where, "at": dt.datetime.now(dt.timezone.utc)})
        result["release"] = {**meta, "location": where}
        t["release_s"] = time.perf_counter() - t4
        print(f"\nReleased {meta['release_id']} (epsilon {a.epsilon}) -> {where}  sha256 {meta['sha256'][:16]}…")
        print("  " + ", ".join(header))
        for r in rows[:8]:
            print("  " + ", ".join(str(v) for v in r))
        print(f"  … {len(rows)} cells, {meta['suppressed']} suppressed")

    t["total_s"] = time.perf_counter() - t0
    result["timings_s"] = {k_: round(v, 2) for k_, v in t.items()}
    print("Timings (s): " + ", ".join(f"{k_}={v:.1f}" for k_, v in t.items()))
    out = os.path.join(a.logs, f"dp_run_{stamp:%Y%m%d_%H%M%S}.json")
    with open(out, "w") as f:
        json.dump(result, f, indent=2, default=str)
    print(f"Run report saved: {out}")
    if a.pause:
        input("Spark UI: http://localhost:4040 - press Enter to finish")
    spark.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

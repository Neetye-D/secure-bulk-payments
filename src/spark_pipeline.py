#!/usr/bin/env python3
"""
spark_pipeline.py - Phase 6: big-data processing of the payment history with PySpark (CST4067).

What it does (one run over the whole history, e.g. 2,000,976 lines / 20,000 batches)
  1. READ    encrypted part files straight from the private ADLS Gen2 container 'raw'
             (abfss:// over HTTPS) using the VM's managed identity - no keys or passwords.
  2. DECRYPT sort code and account number in memory with AES-256-GCM (Phase 4 key from
             Key Vault). A ciphertext that was altered or moved fails its GCM tag check and
             is reported as TAMPERED_CIPHERTEXT instead of crashing the job.
  3. VALIDATE every line (same rules as batchstore.py) and detect format noise.
  4. DETECT  duplicate lines inside a batch and REPLAYED batches across the history:
             a replay has the same HMAC fingerprint (same formula as batchstore.py) as an
             earlier batch submitted within --replay-window-days.
             NEAR-REPLAYS (fuzzy): a later batch that pays the same payees with the same
             references as an earlier one, inside the window, with a different exact fingerprint
             but a total within --near-tolerance-pct (default 1%), e.g. one amount changed by 1p.
  5. CHECK   the MLS label: the 'classification' of each batch is recomputed from its
             amounts; a mismatch would reveal a downgraded (mislabelled) batch.
  6. QUERY   Spark SQL analytics (per maker, per month and payment type).
  7. WRITE   minimised results (no names, sort codes or account numbers) as Parquet to the
             private 'processed' container.
  8. SCORE   detections against the generator's ground truth (labels.csv, kept on the VM)
             and save precision / recall and run times to logs/.

Security settings used for Spark itself
  * spark.io.encryption.enabled   - shuffle and spill files that Spark writes to the local
                                    disk are AES-encrypted, so decrypted values never rest
                                    on disk in plaintext.
  * spark.authenticate + spark.network.crypto.enabled - Spark's internal connections are
                                    authenticated and encrypted (matters on a real cluster).
  * Spark UI bound to localhost  - reached only through an SSH tunnel.

Usage (on the VM, inside ~/cst4067-project with the venv active)
  python src/spark_pipeline.py                                   # full run, cloud in/out
  python src/spark_pipeline.py --input data/history_enc --output data/processed   # local
"""
import argparse
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import time

from pyspark.sql import SparkSession, Window
from pyspark.sql import functions as F
from pyspark.sql import types as T
from pyspark import StorageLevel

ACCOUNT = os.environ.get("STORAGE_ACCOUNT", "cst4067m00849148")
DFS_HOST = f"{ACCOUNT}.dfs.core.windows.net"
DEFAULT_IN = f"abfss://raw@{DFS_HOST}/history"
DEFAULT_OUT = f"abfss://processed@{DFS_HOST}/history_run"
HADOOP_AZURE = "org.apache.hadoop:hadoop-azure:3.3.4"     # matches PySpark 3.5's Hadoop client
HIGH_VALUE_LINE, HIGH_VALUE_BATCH = 20_000.00, 500_000.00    # same rule as the generator

ISSUES = ["BAD_SORT_CODE", "BAD_ACCOUNT", "NON_POSITIVE_AMOUNT", "BAD_CURRENCY",
          "FORMAT_NOISE", "DUPLICATE_LINE", "REPLAYED_BATCH", "NEAR_REPLAY", "TAMPERED_CIPHERTEXT"]


# ------------------------------------------------------------------ managed identity details
def msi_ids():
    """Ask the Azure Instance Metadata Service (only reachable from inside the VM) for a token.
    The answer tells us the identity's client id, and the token's 'tid' claim the tenant id,
    so neither has to be written into the code or the public repository."""
    import requests
    r = requests.get("http://169.254.169.254/metadata/identity/oauth2/token",
                     params={"api-version": "2018-02-01", "resource": "https://storage.azure.com/"},
                     headers={"Metadata": "true"}, timeout=5)
    r.raise_for_status()
    body = r.json()
    payload = body["access_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return body["client_id"], claims["tid"]


def build_spark(cloud, event_dir, master=None):
    # No hard-coded master: spark-submit --master (or --master here) picks the cluster;
    # plain `python spark_pipeline.py` falls back to local[*] (2 cores on the course VM).
    b = SparkSession.builder.appName("bulkpay-history")
    if master:
        b = b.master(master)
    b = (b
         .config("spark.driver.memory", "1500m")
         .config("spark.sql.shuffle.partitions", "8")            # small VM: few, larger tasks
         .config("spark.ui.host", "127.0.0.1")                  # UI only via SSH tunnel
         .config("spark.io.encryption.enabled", "true")
         .config("spark.authenticate", "true")
         .config("spark.network.crypto.enabled", "true")
         .config("spark.eventLog.enabled", "true")
         .config("spark.eventLog.dir", "file://" + os.path.abspath(event_dir)))
    if cloud:
        client_id, tenant = msi_ids()
        h = "spark.hadoop.fs.azure.account"
        b = (b.config("spark.jars.packages", HADOOP_AZURE)
             .config(f"{h}.auth.type.{DFS_HOST}", "OAuth")
             .config(f"{h}.oauth.provider.type.{DFS_HOST}",
                     "org.apache.hadoop.fs.azurebfs.oauth2.MsiTokenProvider")
             .config(f"{h}.oauth2.msi.tenant.{DFS_HOST}", tenant))
        # Single machine: pin the VM's own identity. On a standalone cluster the client id is
        # set to "" instead: hadoop-azure insists the key exists, but sends no client_id to the
        # metadata service when it is empty, so every executor gets a token for its OWN node's
        # managed identity (each worker VM has its own, with storage access only).
        cluster = (master or "").startswith("spark://")
        b = b.config(f"{h}.oauth2.client.id.{DFS_HOST}", "" if cluster else client_id)
    return b.getOrCreate()


# ------------------------------------------------------------------ per-line UDFs
def make_decrypt_udf(key):
    schema = T.StructType([T.StructField("sort_code", T.StringType()),
                           T.StructField("account_number", T.StringType()),
                           T.StructField("ok", T.BooleanType())])
    cache = {}

    def dec(batch_id, line_no, sc_enc, acc_enc):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        aes = cache.setdefault("aes", AESGCM(key))          # one cipher object per worker
        out = []
        for field, value in (("sort_code", sc_enc), ("account_number", acc_enc)):
            try:
                blob = base64.b64decode(value)
                aad = f"{batch_id}|{line_no}|{field}".encode()   # same AAD as paycrypto.py
                out.append(aes.decrypt(blob[:12], blob[12:], aad).decode())
            except Exception:                                # InvalidTag or bad base64
                return (None, None, False)
        return (out[0], out[1], True)

    return F.udf(dec, schema)


def make_hmac_udf(key):
    def fp(canon_lines):
        text = "\n".join(sorted(canon_lines))               # order-independent, as batchstore.py
        return hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
    return F.udf(fp, T.StringType())


# ------------------------------------------------------------------ the pipeline
def process(spark, input_path, key, window_days, near_tol_pct=1.0):
    raw = (spark.read.option("header", True).option("inferSchema", False)
           .csv(input_path.rstrip("/") + "/payments_part_*.csv"))

    # 2. decrypt in memory; keep only what later steps need
    dec = make_decrypt_udf(key)
    df = (raw.withColumn("d", dec("batch_id", "line_no", "sort_code_enc", "account_number_enc"))
          .select("batch_id", F.col("line_no").cast("int").alias("line_no"), "submitted_by",
                  F.to_timestamp("submitted_at").alias("submitted_at"), "payment_type",
                  "classification", "beneficiary_name", "payment_ref", "currency",
                  F.col("amount").alias("amount_str"),
                  F.trim("d.sort_code").alias("sort_code"),
                  F.trim("d.account_number").alias("account_number"),
                  F.col("d.ok").alias("decrypt_ok")))

    # 3. cleaning + validation (rules mirror batchstore.validate_rows; currency is strict ISO 4217)
    ref_clean = F.upper(F.regexp_replace(F.trim("payment_ref"), r"\s+", " "))
    name_clean = F.regexp_replace(F.trim("beneficiary_name"), r"\s+", " ")
    amount = F.trim("amount_str").cast("double")
    df = (df.withColumn("amount", amount)
          .withColumn("payment_ref_clean", ref_clean)
          .withColumn("bad_sort", ~F.coalesce(F.col("sort_code").rlike(r"^\d{6}$"), F.lit(False)))
          .withColumn("bad_acc", ~F.coalesce(F.col("account_number").rlike(r"^\d{8}$"), F.lit(False)))
          .withColumn("bad_amt", F.col("amount").isNull() | (F.col("amount") <= 0))
          .withColumn("bad_cur", F.col("currency") != F.lit("GBP"))
          .withColumn("noise", (F.col("payment_ref") != ref_clean) |
                      (F.col("beneficiary_name") != name_clean) |
                      (F.col("beneficiary_name") == F.upper("beneficiary_name")))
          .drop("beneficiary_name"))                         # names are not needed after this

    # 4a. duplicate line inside a batch: same payee, amount and cleaned reference
    dup_w = Window.partitionBy("batch_id", "sort_code", "account_number", "amount_str",
                               "payment_ref_clean").orderBy("line_no")
    df = df.withColumn("dup", F.row_number().over(dup_w) > 1)
    df = df.persist(StorageLevel.MEMORY_AND_DISK)           # spills are encrypted (io.encryption)

    # 4b. batch fingerprint (same canonical form as batchstore.fingerprint) and replay check
    canon = F.concat_ws("|", "sort_code", "account_number", F.trim("amount_str"), "payment_ref_clean")
    # structure = the same lines WITHOUT amounts: who is paid and with which reference
    structure = F.concat_ws("|", "sort_code", "account_number", "payment_ref_clean")
    batches = (df.groupBy("batch_id", "submitted_by", "payment_type", "classification")
               .agg(F.min("submitted_at").alias("submitted_at"),
                    F.count("*").alias("lines"),
                    F.round(F.sum("amount"), 2).alias("total_amount"),
                    F.max("amount").alias("max_line"),
                    F.collect_list(canon).alias("canon"),
                    F.collect_list(structure).alias("structure")))
    hmac_udf = make_hmac_udf(key)
    batches = (batches.withColumn("fingerprint", hmac_udf("canon"))
               .withColumn("structure_fp", hmac_udf("structure"))
               .drop("canon", "structure"))
    # Arrival order = the bureau's sequence number at the end of the batch id. Submission
    # timestamps are NOT reliable for ordering (run 1: 2 of 36 replays were attributed to the
    # wrong batch because a replay carried an earlier time of day than its original).
    batches = batches.withColumn("arrival_seq",
                                 F.regexp_extract("batch_id", r"-(\d+)$", 1).cast("long"))
    fp_w = Window.partitionBy("fingerprint").orderBy("arrival_seq")
    batches = (batches.withColumn("first_batch", F.first("batch_id").over(fp_w))
               .withColumn("first_at", F.first("submitted_at").over(fp_w))
               .withColumn("gap_days", F.abs(F.unix_timestamp("submitted_at") -
                                             F.unix_timestamp("first_at")) / 86400.0)
               .withColumn("is_replay", (F.col("batch_id") != F.col("first_batch")) &
                           (F.col("gap_days") <= window_days))
               .withColumn("replay_of", F.when(F.col("is_replay"), F.col("first_batch")))
               .drop("first_at"))
    # 4c. fuzzy near-replay: same payees and references (structure fingerprint) as an EARLIER
    #     batch, inside the window, not an exact copy, but a total within near_tol_pct percent.
    #     Blocking on the structure fingerprint keeps this a cheap window over small groups
    #     instead of comparing every pair of the 20,000 batches.
    st_w = Window.partitionBy("structure_fp").orderBy("arrival_seq")
    batches = (batches.withColumn("st_first", F.first("batch_id").over(st_w))
               .withColumn("st_first_fp", F.first("fingerprint").over(st_w))
               .withColumn("st_first_at", F.first("submitted_at").over(st_w))
               .withColumn("st_first_total", F.first("total_amount").over(st_w))
               .withColumn("st_gap", F.abs(F.unix_timestamp("submitted_at") -
                                           F.unix_timestamp("st_first_at")) / 86400.0)
               .withColumn("is_near_replay",
                           F.lit(near_tol_pct > 0) &
                           (F.col("batch_id") != F.col("st_first")) & ~F.col("is_replay") &
                           (F.col("fingerprint") != F.col("st_first_fp")) &
                           (F.col("st_gap") <= window_days) &
                           (F.abs(F.col("total_amount") - F.col("st_first_total")) <=
                            F.abs(F.col("st_first_total")) * near_tol_pct / 100.0))
               .withColumn("near_replay_of", F.when(F.col("is_near_replay"), F.col("st_first")))
               # 5. MLS label check: recompute Routine / High-value from the amounts
               .withColumn("computed_class",
                           F.when((F.col("total_amount") >= HIGH_VALUE_BATCH) |
                                  (F.col("max_line") >= HIGH_VALUE_LINE), "High-value")
                           .otherwise("Routine"))
               .withColumn("label_ok", F.col("computed_class") == F.col("classification"))
               .drop("first_batch", "arrival_seq", "st_first", "st_first_fp", "st_first_at",
                     "st_first_total", "st_gap", "structure_fp"))
    batches = batches.persist(StorageLevel.MEMORY_AND_DISK)

    # line-level issue list (minimised: ids and issue type only)
    checks = [("bad_sort", "BAD_SORT_CODE"), ("bad_acc", "BAD_ACCOUNT"), ("bad_amt", "NON_POSITIVE_AMOUNT"),
              ("bad_cur", "BAD_CURRENCY"), ("noise", "FORMAT_NOISE"), ("dup", "DUPLICATE_LINE")]
    parts = [df.where(F.col(c)).select("batch_id", "line_no", F.lit(name).alias("issue")) for c, name in checks]
    parts.append(df.where(~F.col("decrypt_ok"))
                 .select("batch_id", "line_no", F.lit("TAMPERED_CIPHERTEXT").alias("issue")))
    parts.append(df.join(batches.where("is_replay").select("batch_id"), "batch_id")
                 .select("batch_id", "line_no", F.lit("REPLAYED_BATCH").alias("issue")))
    parts.append(df.join(batches.where("is_near_replay").select("batch_id"), "batch_id")
                 .select("batch_id", "line_no", F.lit("NEAR_REPLAY").alias("issue")))
    issues = parts[0]
    for p in parts[1:]:
        issues = issues.unionByName(p)
    issues = issues.persist(StorageLevel.MEMORY_AND_DISK)

    # per-batch issue counts joined onto the batch summary
    per_batch = issues.where("issue NOT IN ('FORMAT_NOISE','REPLAYED_BATCH','NEAR_REPLAY')") \
                      .groupBy("batch_id").agg(F.countDistinct("line_no").alias("issue_lines"))
    summary = (batches.join(per_batch, "batch_id", "left").fillna({"issue_lines": 0})
               .select("batch_id", "submitted_by", "submitted_at", "payment_type", "classification",
                       "computed_class", "label_ok", "lines", "total_amount", "issue_lines",
                       "is_replay", "replay_of", F.round("gap_days", 2).alias("gap_days"),
                       "is_near_replay", "near_replay_of", "fingerprint"))
    return df, summary, issues


def analytics(spark, summary):
    """6. Spark SQL over the minimised batch summary (no personal data involved)."""
    summary.createOrReplaceTempView("batch_summary")
    q = {
        "per_maker": """
            SELECT submitted_by AS maker, COUNT(*) AS batches,
                   ROUND(SUM(total_amount), 2) AS value_gbp,
                   SUM(CASE WHEN classification = 'High-value' THEN 1 ELSE 0 END) AS high_value_batches,
                   SUM(CASE WHEN is_replay THEN 1 ELSE 0 END) AS replays_submitted,
                   SUM(CASE WHEN is_near_replay THEN 1 ELSE 0 END) AS near_replays_submitted,
                   ROUND(100.0 * SUM(issue_lines) / SUM(lines), 3) AS issue_rate_pct
            FROM batch_summary GROUP BY submitted_by ORDER BY replays_submitted DESC, value_gbp DESC""",
        "per_month_type": """
            SELECT date_format(submitted_at, 'yyyy-MM') AS month, payment_type,
                   COUNT(*) AS batches, ROUND(SUM(total_amount), 2) AS value_gbp
            FROM batch_summary GROUP BY 1, 2 ORDER BY 1, 2""",
        "replays": """
            SELECT batch_id, replay_of, submitted_by, gap_days, total_amount
            FROM batch_summary WHERE is_replay ORDER BY submitted_at""",
    }
    return {name: spark.sql(sql) for name, sql in q.items()}


def score(spark, issues, labels_path):
    """8. Compare detections with the ground truth. Copies inherit the issues of what they copy:
    a DUPLICATE_LINE is a copy of another line (so it keeps e.g. that line's bad sort code), and
    a REPLAYED_BATCH is a copy of an earlier batch (so it keeps all of that batch's line issues).
    The generator only labels the copy itself, so these inherited labels are added here."""
    # read on the driver: the ground truth stays on the main VM and is never copied to workers
    import csv
    with open(labels_path, newline="") as f:
        rows = [(r["batch_id"], int(r["line_no"]), r["issue"], r.get("detail") or "")
                for r in csv.DictReader(f)]
    lab = spark.createDataFrame(rows, "batch_id string, line_no int, issue string, detail string")
    dups = lab.where("issue = 'DUPLICATE_LINE'") \
              .select("batch_id", "line_no",
                      F.regexp_extract("detail", r"copy of line (\d+)", 1).cast("int").alias("src_line"))
    dup_inh = dups.join(lab.where("issue NOT IN ('DUPLICATE_LINE','REPLAYED_BATCH')")
                        .select("batch_id", F.col("line_no").alias("src_line"), "issue"),
                        ["batch_id", "src_line"]).select("batch_id", "line_no", "issue")
    lab = lab.select("batch_id", "line_no", "issue", "detail") \
             .unionByName(dup_inh.withColumn("detail", F.lit("inherited from copied line")))
    rep = lab.where("issue = 'REPLAYED_BATCH'") \
             .select("batch_id", "line_no", F.regexp_extract("detail", r"replay of (\S+)", 1).alias("src"))
    inherited = rep.join(lab.where("issue != 'REPLAYED_BATCH'")
                         .select(F.col("batch_id").alias("src"), "line_no", "issue"), ["src", "line_no"]) \
                   .select("batch_id", "line_no", "issue")
    truth = lab.select("batch_id", "line_no", "issue").unionByName(inherited).distinct()
    found = issues.select("batch_id", "line_no", "issue").distinct()
    tp = found.join(truth, ["batch_id", "line_no", "issue"]).groupBy("issue").count() \
              .withColumnRenamed("count", "tp")
    nf = found.groupBy("issue").count().withColumnRenamed("count", "detected")
    nt = truth.groupBy("issue").count().withColumnRenamed("count", "truth")
    m = (nt.join(nf, "issue", "full").join(tp, "issue", "left").fillna(0)
         .withColumn("precision", F.round(F.col("tp") / F.greatest(F.col("detected"), F.lit(1)), 4))
         .withColumn("recall", F.round(F.col("tp") / F.greatest(F.col("truth"), F.lit(1)), 4))
         .orderBy("issue"))
    return m


def main():
    p = argparse.ArgumentParser(description="Phase 6 - Spark processing of the payment history")
    p.add_argument("--input", default=DEFAULT_IN, help="folder with encrypted part files")
    p.add_argument("--output", default=DEFAULT_OUT, help="where minimised results are written")
    p.add_argument("--labels", default="data/history/labels.csv", help="ground truth (local only)")
    p.add_argument("--replay-window-days", type=float, default=30)
    p.add_argument("--near-tolerance-pct", type=float, default=1.0,
                   help="near-replay: max difference of batch totals, in percent (0 turns it off)")
    p.add_argument("--logs", default="logs")
    p.add_argument("--pause", action="store_true", help="wait for Enter before stopping (Spark UI)")
    p.add_argument("--master", default=None,
                   help="Spark master URL, e.g. spark://host:7077 (default: spark-submit's, else local[*])")
    a = p.parse_args()

    import paycrypto                                   # Phase 4 module: key from Key Vault
    event_dir = os.path.join(a.logs, "spark-events")
    os.makedirs(event_dir, exist_ok=True)
    cloud = a.input.startswith("abfss://") or a.output.startswith("abfss://")
    t = {}
    t0 = time.perf_counter()
    spark = build_spark(cloud, event_dir, a.master)
    spark.sparkContext.setLogLevel("WARN")
    key = paycrypto.load_data_key()
    t["startup_s"] = time.perf_counter() - t0

    t1 = time.perf_counter()
    df, summary, issues = process(spark, a.input, key, a.replay_window_days, a.near_tolerance_pct)
    n_lines = df.count()                               # forces read + decrypt + validation
    t["read_decrypt_validate_s"] = time.perf_counter() - t1

    t2 = time.perf_counter()
    summary.write.mode("overwrite").parquet(a.output + "/batch_summary")
    issues.write.mode("overwrite").parquet(a.output + "/line_issues")
    reports = analytics(spark, summary)
    for name, rdf in reports.items():
        rdf.coalesce(1).write.mode("overwrite").option("header", True).csv(a.output + f"/analytics/{name}")
    t["detect_query_write_s"] = time.perf_counter() - t2

    s = summary.agg(F.count("*").alias("batches"), F.sum(F.col("is_replay").cast("int")).alias("replays"),
                    F.sum(F.col("is_near_replay").cast("int")).alias("near_replays"),
                    F.sum((~F.col("label_ok")).cast("int")).alias("label_mismatches"),
                    F.sum("issue_lines").alias("issue_lines")).first().asDict()
    tampered = issues.where("issue = 'TAMPERED_CIPHERTEXT'").count()
    t3 = time.perf_counter()
    metrics = score(spark, issues, a.labels) if os.path.exists(a.labels) else None
    metric_rows = [r.asDict() for r in metrics.collect()] if metrics is not None else []
    t["scoring_s"] = time.perf_counter() - t3
    t["total_s"] = time.perf_counter() - t0

    print(f"\n=== Phase 6 run: {n_lines:,} lines, {s['batches']:,} batches ===")
    print(f"replayed batches: {s['replays']}  | near-replays: {s['near_replays']}  | lines with errors: {s['issue_lines']}  | "
          f"MLS label mismatches: {s['label_mismatches']}  | tampered ciphertexts: {tampered}")
    print("\nTop makers by replays submitted (Spark SQL):")
    reports["per_maker"].show(5, truncate=False)
    if metrics is not None:
        print("Detection quality against labels.csv:")
        metrics.show(truncate=False)
    print("Timings (s): " + ", ".join(f"{k}={v:.1f}" for k, v in t.items()))

    report = {"run_at": dt.datetime.now().isoformat(timespec="seconds"), "input": a.input,
              "output": a.output, "lines": n_lines, **s, "tampered": tampered,
              "metrics": metric_rows, "timings_s": {k: round(v, 2) for k, v in t.items()},
              "spark": spark.version, "replay_window_days": a.replay_window_days,
              "near_tolerance_pct": a.near_tolerance_pct}
    out = os.path.join(a.logs, f"spark_run_{dt.datetime.now():%Y%m%d_%H%M%S}.json")
    with open(out, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"Run report saved: {out}")
    if a.pause:
        input("Spark UI: http://localhost:4040 - press Enter to finish")
    spark.stop()


if __name__ == "__main__":
    main()

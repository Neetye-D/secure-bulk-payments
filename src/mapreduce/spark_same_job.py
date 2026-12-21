#!/usr/bin/env python3
"""
spark_same_job.py - the SAME detection job as the two Hadoop Streaming jobs, in PySpark,
so that the run-time comparison is fair (same plaintext input, same rules, same machine,
same output format, scored by the same score_mr.py).

It is deliberately NOT the full Phase 6 pipeline: no ADLS read, no decryption, no Parquet
output, no MLS check. Those extra steps are what spark_pipeline.py adds on top.

Usage:
  python spark_same_job.py --input hdfs://localhost:9000/bulkpay/input \
         --out1 hdfs://localhost:9000/bulkpay/spark_out1 --out2 hdfs://localhost:9000/bulkpay/spark_out2
"""
import argparse
import os
import time

from pyspark.sql import SparkSession, Window, functions as F


def uri(path):
    """hdfs://... is used as given; a plain path means a local folder."""
    return path if "://" in path else "file://" + os.path.abspath(path)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True, help="folder with payments_part_*.csv (plaintext)")
    p.add_argument("--out1", required=True)
    p.add_argument("--out2", required=True)
    p.add_argument("--window-days", type=float, default=30)
    p.add_argument("--master", default="local[2]",
                   help="Spark master; local[2] matches the 2 map slots given to Hadoop")
    a = p.parse_args()

    # same resources as spark_pipeline.py and as the 2 map slots given to Hadoop
    spark = (SparkSession.builder.appName("same-job-as-mapreduce").master(a.master)
             .config("spark.driver.memory", "1500m")
             .config("spark.sql.shuffle.partitions", "8")
             .config("spark.ui.host", "127.0.0.1")
             .getOrCreate())
    spark.sparkContext.setLogLevel("WARN")
    t0 = time.time()

    df = (spark.read.option("header", True).csv(uri(a.input) + "/payments_part_*.csv")
          .withColumn("line_no", F.col("line_no").cast("int"))
          .withColumn("sort_code", F.trim("sort_code"))
          .withColumn("account_number", F.trim("account_number")))
    ref_clean = F.upper(F.regexp_replace(F.trim("payment_ref"), r"\s+", " "))
    name_clean = F.regexp_replace(F.trim("beneficiary_name"), r"\s+", " ")
    amount = F.trim("amount").cast("double")
    df = (df.withColumn("ref_clean", ref_clean)
          .withColumn("BAD_SORT_CODE", ~F.coalesce(F.col("sort_code").rlike(r"^\d{6}$"), F.lit(False)))
          .withColumn("BAD_ACCOUNT", ~F.coalesce(F.col("account_number").rlike(r"^\d{8}$"), F.lit(False)))
          .withColumn("NON_POSITIVE_AMOUNT", amount.isNull() | (amount <= 0))
          .withColumn("BAD_CURRENCY", F.col("currency") != F.lit("GBP"))
          .withColumn("FORMAT_NOISE", (F.col("payment_ref") != F.col("ref_clean")) |
                      (F.col("beneficiary_name") != name_clean) |
                      (F.col("beneficiary_name") == F.upper("beneficiary_name"))))
    dup_w = Window.partitionBy("batch_id", "sort_code", "account_number", "amount", "ref_clean") \
                  .orderBy("line_no")
    df = df.withColumn("DUPLICATE_LINE", F.row_number().over(dup_w) > 1).cache()

    checks = ["BAD_SORT_CODE", "BAD_ACCOUNT", "NON_POSITIVE_AMOUNT", "BAD_CURRENCY",
              "FORMAT_NOISE", "DUPLICATE_LINE"]
    issues = None
    for c in checks:
        part = df.where(F.col(c)).select("batch_id", "line_no", F.lit(c).alias("issue"))
        issues = part if issues is None else issues.unionByName(part)
    (issues.select(F.concat_ws("\t", F.lit("I"), "batch_id", "line_no", "issue"))
     .coalesce(1).write.mode("overwrite").text(uri(a.out1)))

    canon = F.concat_ws("|", "sort_code", "account_number", F.trim("amount"), "ref_clean")
    batches = (df.groupBy("batch_id")
               .agg(F.min("submitted_at").alias("submitted_at"),
                    F.sha2(F.concat_ws("\n", F.sort_array(F.collect_list(canon))), 256).alias("fp"),
                    F.concat_ws(",", F.sort_array(F.collect_list("line_no")).cast("array<string>")).alias("nos"))
               .withColumn("seq", F.regexp_extract("batch_id", r"-(\d+)$", 1).cast("long")))
    w = Window.partitionBy("fp").orderBy("seq")
    replays = (batches.withColumn("first_id", F.first("batch_id").over(w))
               .withColumn("first_at", F.first("submitted_at").over(w))
               .withColumn("gap", F.abs(F.unix_timestamp(F.to_timestamp("submitted_at")) -
                                        F.unix_timestamp(F.to_timestamp("first_at"))) / 86400.0)
               .where((F.col("batch_id") != F.col("first_id")) & (F.col("gap") <= a.window_days)))
    (replays.select(F.concat_ws("\t", F.lit("R"), "batch_id", "first_id",
                                F.format_number("gap", 2), "nos"))
     .coalesce(1).write.mode("overwrite").text(uri(a.out2)))

    lines = df.count()
    elapsed = time.time() - t0
    print(f"Spark same job: {lines} lines in {elapsed:.1f} s (Spark {spark.version})")
    spark.stop()


if __name__ == "__main__":
    main()

# Secure bulk-payment processing on Microsoft Azure (CST4067)

[![tests](https://github.com/Neetye-D/secure-bulk-payments/actions/workflows/tests.yml/badge.svg)](https://github.com/Neetye-D/secure-bulk-payments/actions/workflows/tests.yml)

A bureau receives bulk-payment files (salaries, supplier payments, expenses, refunds) from client
organisations, checks them, gets them approved under a maker-checker rule and releases them for
payment. This repository holds the application code for a secure, cloud-hosted version of that
service, built on Microsoft Azure with MongoDB and Apache Spark.

All data is **synthetic**: it is made by `src/generate_payments.py`, which also writes a ground-truth
file (`labels.csv`) so that detection quality can be measured. No real personal or banking data is used.

## Architecture

| Component | Azure / software | Role |
|---|---|---|
| Compute | Ubuntu 24.04 VM (B2als_v2) with a **system-assigned managed identity** | runs every component; no passwords or keys stored in code |
| Storage | ADLS Gen2 account, private containers `raw` and `processed` | encrypted batch files and history (`raw`), minimised results, DP reports and sealed releases (`processed`) |
| Keys | Azure Key Vault (RBAC) | AES-256 data key, MongoDB application password |
| Database | MongoDB 8.2 on localhost, app user with `readWrite` only | batch records, hash-chained audit log, DP release ledger |
| Big data | PySpark 3.5.7 on OpenJDK 17, `hadoop-azure` (ABFS over HTTPS) | history-wide validation, duplicate and replay detection, analytics, DP aggregation |
| Network | NSG allows SSH from the owner's ISP range only; Spark UI bound to 127.0.0.1 (SSH tunnel) | no public application ports |

## Security controls by phase

| Phase | File(s) | What it adds |
|---|---|---|
| 3 | `src/generate_payments.py` | synthetic generator (UK sort codes/accounts, 25 makers, 7 injected issue types, replays) with ground truth |
| 4 | `src/paycrypto.py` | AES-256-GCM field encryption (sort code, account) with per-field associated data; RSA-3072-PSS signatures per maker; data key from Key Vault |
| 5 | `src/batchstore.py` | validation, keyed HMAC-SHA256 batch fingerprint, replay blocked by a unique index, MongoDB schema validation, signed upload to Blob Storage |
| 6 | `src/spark_pipeline.py` | Spark reads the encrypted history from ADLS with the managed identity, decrypts only in memory, validates, finds duplicate lines and replayed batches (HMAC fingerprint + arrival order), re-checks the MLS label, flags near-replays (same payees by a keyed structure fingerprint without amounts, total within 1 % and 30 days), runs Spark SQL analytics, writes minimised Parquet and scores itself against `labels.csv`; Spark I/O encryption, authentication and network crypto enabled |
| 6b | `src/mapreduce/`, `deploy/hadoop/` | the same detection job (validation, duplicate lines, replays) as two chained Hadoop Streaming jobs on single-node HDFS (Hadoop 3.5.0), an identical PySpark job for a fair timing comparison, and one scorer for both; shows HDFS "simple" authentication letting any local user claim another identity |
| 8 | `src/workflow.py`, `deploy/policy.json`, `deploy/bulkpay` | `bulkpay` command: identity = Linux account, roles = Linux groups (Maker/Checker/Auditor/Admin), maker-checker enforced in code and in the MongoDB update filter, Bell-LaPadula "no read up" for High-value batches, SHA-256 + signature check before approval, approval refused while validation issues remain (unless an audited `--override`), HMAC hash-chained audit log (`audit --verify`); `bulkpay anchor` (v1.5) copies the chain head and the DP ledger into a WORM (immutable) Blob container, and `audit --verify` checks the log against every anchor |
| 7 | `src/dp_report.py`, `bulkpay report` | differentially private statistics: payee-month contribution bounding (k = 8 lines, £10,000 clip), Laplace mechanism with OS secure randomness, suppression of noisy counts < 10, fixed cell domain, ε evaluation (0.1 / 0.5 / 1.0), differencing-attack demo, privacy-budget ledger; only the Auditor can read a release, verified against its SHA-256 |
| 9b | `src/abe_vault.py`, `bulkpay open` / `export` | ciphertext-policy attribute-based encryption (FAME, Charm library, BN254 curve): on approval a release copy is sealed under a policy built from the batch's classification, e.g. `((CHECKER or AUDITOR) and HIGHVALUE) and E202612`; users hold personal attribute keys; epoch attribute for revocation |
| 9d | `proverif/` | ProVerif (Week 8) model of the batch protocol: secrecy of payments and origin authentication proven against an attacker who controls storage and owns a maker account; two weakened variants show which binding matters |

Phase 7 was built after Phase 8 so that DP reports could be released through the Auditor role.

## Results (full history: 2,000,976 lines, 20,000 batches)

* **Phase 6** (Spark, run on the VM from ADLS): all 7 issue types detected with precision and recall 1.0
  (36 replayed batches, 9,117 error lines), 113.6 s end to end.
* **Phase 8**: RBAC, maker-checker, MLS and admin separation-of-duties denials; replay rejected;
  insider edit of the audit log detected.
* **Phase 7** (on the VM): month × payment-type release at ε = 1.0 with 0.04 % median count error,
  48 cells, none suppressed; differencing attack reduced from exact recovery to 2.2 % within ±10 %; 110.8 s.
* **Phase 9b** (on the VM): self-test 11/11 (access, denial, tampering, relabelling, collusion,
  revocation); sealing 31–104 ms and opening ≈133 ms for policies of 2–16 attributes. In the demo a
  Routine checker, a maker and the admin (who holds the VM identity and the AES data key) were all
  refused by the cryptography; checker02 and the auditor could open High-value releases.

* **Phase 6b** (on the VM, same plaintext history in HDFS, 2 cores each): Hadoop Streaming (two chained
  jobs) and the identical PySpark job both scored precision and recall 1.0 on all 7 issue types; MapReduce
  took 31.2 s (26.2 + 5.0) and Spark 51.7 s. For this single-pass job MapReduce was faster; Spark is used
  for the main pipeline for in-memory decryption from ADLS, encryption and far less code. With HDFS
  "simple" authentication a local user claiming to be the owner read files protected by `chmod 700`.

* **Two-node Spark cluster** (two Azure VMs, Spark standalone, 4 cores): the unchanged pipeline scored
  precision and recall 1.0 on all 7 issue types in 102.9 s (114.3 s on one VM); executors on both VMs
  shared the work (506 / 469 tasks). Spark's shared-secret authentication, AES network encryption and
  encrypted shuffle files were on, and a driver with the wrong secret was refused by the master. The
  worker VM has its own managed identity with storage access only (no Key Vault role).

* **WORM anchoring** (on the VM, `anchors` container with a 30-day time-based immutability policy): root
  deleted an audit entry and re-signed the chain with the real key; the HMAC check still passed, but the
  anchor detected the rebuild and refused to anchor the forged chain. Deleting the DP release from the
  ledger was detected as well. Overwriting or deleting the anchor was refused (HTTP 409
  `BlobImmutableDueToPolicy`), both by root with the VM identity and by the subscription Owner in the portal.

* **ProVerif** (2.05, on the VM): as built, `not attacker(payload)` and "approved ⇒ submitted by that maker"
  are both **true**; with the batch id removed from the signature (variant B) both still hold because the
  AES-GCM associated data binds it; with neither binding (variant C) ProVerif finds the attack, re-attaching
  Alice's signed ciphertext to another batch id. The replay query is false in every variant: ProVerif has no
  database, so the unique-index defence is tested on the VM instead.

* **Robustness**: on a held-out history (different seed and error rates, rules unchanged) all 7 issue
  types again scored 1.0; `src/adversarial_tests.py` plants 13 attacks the generator never makes
  (tampered/swapped ciphertexts, shuffled and cross-maker replays, MLS downgrade, format variants) and
  all 13 behave as predicted on the VM.

* **Near-replay detection** (on the VM): a replay with one amount changed by 1p, first missed by the exact
  fingerprint, is now flagged as `NEAR_REPLAY` and linked to the batch it copied. Three misses are
  predicted and confirmed: one line removed, every amount +2 % (outside the 1 % tolerance) and a replay
  after 31 days. On the full history no batch was flagged as a near-replay, while precision and recall
  stayed 1.0 for all 7 types (124.0 s). The generator makes no legitimate recurring batches, so the flag
  is a warning for the checker, not an automatic rejection.

Problems met, imperfect results and their fixes were logged as they happened; the full log is
Appendix C of the project report, and limitations are discussed in its Section 6.2.

## Repository layout

```
src/        application code (one module per phase, see table above)
deploy/     policy.json (roles, clearances, ABE policies) and the bulkpay launcher
tests/      offline tests: MongoDB -> mongomock, Blob Storage -> local folder, test key
```

`data/`, `keys/`, `logs/`, `.venv/`, `*.pem` and `*.key` are deliberately git-ignored.

## Running it

On the VM, inside the project folder with the virtual environment active:

```bash
python src/generate_payments.py --batches 20000 --lines-per-batch 100 --out data/history
python src/spark_pipeline.py                 # Phase 6: reads abfss://raw/history, writes processed/
python src/dp_report.py                      # Phase 7: evaluation + one DP release at epsilon 1.0
```

The Spark master is not hard-coded. Run directly with `python`, Spark uses `local[*]` (both cores of the
VM); on a cluster, pass it at launch, e.g. `spark-submit --master spark://<host>:7077 src/spark_pipeline.py`
or `python src/spark_pipeline.py --master spark://<host>:7077`. The pipeline writes its results as
partitioned Parquet and never collects line-level data to the driver. On a `spark://` master each executor
uses its own VM's managed identity for ADLS, so every worker needs one with Storage Blob Data Contributor.
Cluster security (shared secret, network and I/O encryption, fixed ports) is set in `spark-defaults.conf`,
not in the code, so the secret is never committed.

Phase 6b (Hadoop MapReduce vs Spark on the same plaintext copy in HDFS; see `src/mapreduce/*.py` docstrings):

```bash
hadoop jar $HADOOP_HOME/share/hadoop/tools/lib/hadoop-streaming-3.5.0.jar -files mr1_mapper.py,mr1_reducer.py \
  -mapper "python3 mr1_mapper.py" -reducer "python3 mr1_reducer.py" -input /bulkpay/input -output /bulkpay/out1
hadoop jar $HADOOP_HOME/share/hadoop/tools/lib/hadoop-streaming-3.5.0.jar -files mr2_mapper.py,mr2_reducer.py \
  -mapper "python3 mr2_mapper.py" -reducer "python3 mr2_reducer.py" -input /bulkpay/out1 -output /bulkpay/out2
python src/mapreduce/spark_same_job.py --input hdfs://localhost:9000/bulkpay/input \
  --out1 hdfs://localhost:9000/bulkpay/spark_out1 --out2 hdfs://localhost:9000/bulkpay/spark_out2
python src/mapreduce/score_mr.py --job1 out1 --job2 out2 --labels data/history/labels.csv
```

The workflow is installed for all users in `/opt/bulkpay` (owned by root, group `bp-app`) and used as
`sudo -u <user> -H bulkpay <command>`; see the docstring at the top of `src/workflow.py`.

### Phase 9b set-up (Charm)

Ubuntu 24.04 has no PBC package, so the pairing library is built from its author's repository at a pinned commit:

```bash
sudo apt-get install -y build-essential flex bison libgmp-dev libssl-dev python3-dev autoconf automake libtool autoconf-archive
git clone https://github.com/blynn/pbc && cd pbc && git checkout ec88de0779616282620e00b18608610342888269
./setup && ./configure && make && sudo make install && sudo ldconfig
pip install charm-crypto-framework==0.62
sudo python src/abe_vault.py setup              # attribute authority: master key in /root (600)
sudo python src/abe_vault.py keygen <user>      # attributes taken from the user's Linux groups
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests          # or run any tests/test_*.py file directly
```

`test_mapreduce.py` checks the Hadoop Streaming scripts with a `mapper | sort | reducer` pipe (no Hadoop needed);
`test_phase6_spark.py` needs Java 17; `test_phase9b_abe.py` needs Charm and PBC. No Azure resources are used.
GitHub Actions (`.github/workflows/tests.yml`) runs the same suite on every push, with Java 17 and PBC built at the pinned commit.

## Where each part comes from

| Component | Starting point | Designed, decided or changed by me |
|---|---|---|
| VM, storage, Key Vault, identity (Phases 1-2) | Week 7 and Week 10 labs | ISP-range NSG, hardening file that overrides Azure's cloud-init SSH setting, grant-use-revoke for the Key Vault write role, scoped roles |
| `generate_payments.py` | own design; code drafted with Claude | scenario, 7 issue types, ground-truth file, MLS classification rule, held-out seed |
| `paycrypto.py` | Weeks 1-3 crypto labs; `cryptography` library | per-field AES-GCM with batch/line/field as associated data, RSA-PSS per maker, key only in Key Vault |
| `batchstore.py` | Week 5 MongoDB lab | HMAC fingerprint that ignores line order and batch id, unique index against replays, schema validator, readWrite-only app user, MongoDB 8.2 instead of 8.0 |
| `spark_pipeline.py` | Week 12 Spark lab | ADLS access through the managed identity, decryption only in memory, Spark encryption settings, self-scoring; replay-ordering bug and label gap found and fixed; near-replay rule added after an adversarial test showed the gap |
| `mapreduce/` | Week 11 Hadoop/MapReduce labs | two chained streaming jobs, fair 2-core comparison, Hadoop 3.5.0 for Java 17, no password-less SSH, WebHDFS identity-spoof test |
| `workflow.py` | Week 9 RBAC/MLS starter code | removes its three stated limitations (OS identity, root-owned policy, hash-chained audit log); maker-checker also in the database filter; validation gate after my demo found a gap; WORM anchors so even the key holder cannot rewrite the log unnoticed |
| `dp_report.py` | Week 9 privacy lecture; Dwork and Roth (2014) | unit of privacy, bounds k and C, suppression on the noisy count, fixed cell domain, budget ledger, differencing-attack demo |
| `abe_vault.py` | Charm library (FAME scheme) | hybrid AES-GCM design, policies from classification, epoch revocation, workflow integration, PBC built from a pinned commit |
| `adversarial_tests.py`, `tests/` | own design | 13 attacks the generator never makes, with predicted outcomes written before the run |

Claude (Anthropic) drafted most of the code under my direction; see "Authorship" below and Appendix A of the report.

### Commit history

Phases 3-5 were committed one by one in November. Phases 6 to 9 were developed and run on the VM
between 13 and 19 December, with each step recorded in dated screenshots and in the development log (report Appendix C),
and were pushed together on 19 December (commit `c599d14`). Every later change is a separate commit.

## Use of generative AI

Generative AI was used as an assistant within the module's permitted (AMBER) scope; the design
decisions, deployment on Azure and all test runs are the author's own, as declared in the report.

## Authorship

I designed this project for CST4067 and carried out every step myself on my
Azure subscription: creating the resources, running every command on the VM, testing each
phase and capturing the evidence (report Appendix B, Figures B1–B74). I chose the scenario, the security
requirements, the phase plan and the trade-offs described in the report (for example,
Spark over HDFS for the main pipeline and CP-ABE only on released files).

Most of the code was written with the help of Claude (Anthropic) under my direction. I asked for
each component, had every line explained to me, ran it, and checked the results against
the ground truth and the module labs. Problems found during testing (such as the replay
ordering bug and the validation gap) were analysed and fixed in the same way. GenAI use is
declared in the report, in line with the module's AMBER category.

"""Offline test harness: MongoDB is replaced by mongomock, Azure Blob Storage by a local folder,
and the Key Vault data key by a fixed test key. No Azure resources are touched.
Run any test with:  python tests/test_phase8_workflow.py   (or: python -m pytest tests)"""
import contextlib, csv, glob, io, os, shutil, subprocess, sys, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(REPO, "src")
POLICY = os.path.join(REPO, "deploy", "policy.json")
if SRC not in sys.path:
    sys.path.insert(0, SRC)
os.environ.setdefault("BULKPAY_POLICY", POLICY)          # before any src module is imported
GROUPS = {"azureuser": {"bp-admin"}, "maker06": {"bp-maker"}, "checker01": {"bp-checker"},
          "checker02": {"bp-checker", "bp-clear-high"}, "auditor01": {"bp-auditor", "bp-clear-high"},
          "both07": {"bp-maker", "bp-checker", "bp-clear-high"}}


class Env:
    def __init__(self):
        self.w = tempfile.mkdtemp(prefix="bulkpay_test_")
        for d in ("blobs/raw", "blobs/processed", "keys", "home", "abe"):
            os.makedirs(os.path.join(self.w, d))
        os.environ.update(BULKPAY_POLICY=POLICY, KEY_DIR=f"{self.w}/keys",
                          ABE_PUBLIC=f"{self.w}/abe/public.key", ABE_MASTER=f"{self.w}/abe/master.key")
        if SRC not in sys.path:
            sys.path.insert(0, SRC)
        import mongomock, paycrypto, batchstore, workflow
        self.paycrypto, self.batchstore, self.workflow = paycrypto, batchstore, workflow
        paycrypto.KEY_DIR = f"{self.w}/keys"
        paycrypto.load_data_key = lambda: b"k" * 32
        self.db = mongomock.MongoClient().bulkpay
        batchstore.db = lambda: self.db
        batchstore.init_db = lambda: self.db.batches.create_index("batch_id", unique=True)
        batchstore.upload = lambda local, name: self._put(f"raw/{name}", open(local, "rb").read())
        workflow.upload_processed = lambda name, data: self._put(f"processed/{name}", data)
        workflow.fetch_blob = lambda bp, dest: shutil.copy(f"{self.w}/blobs/{bp}", dest)
        workflow.PUBLIC_KEY_DIR = f"{self.w}/keys"
        os.makedirs(f"{self.w}/blobs/anchors")                 # WORM container: create only
        workflow.upload_anchor = self._put_once
        workflow.list_anchors = lambda: sorted(os.listdir(f"{self.w}/blobs/anchors"))
        workflow.fetch_anchor = lambda n: open(f"{self.w}/blobs/anchors/{n}", "rb").read()

    def _put_once(self, name, data):
        """Behaves like a container with a time-based immutability policy: a new blob can be
        created, an existing one can never be replaced."""
        path = f"{self.w}/blobs/anchors/{name}"
        if os.path.exists(path):
            raise PermissionError(f"409 BlobImmutableDueToPolicy: {name}")
        with open(path, "wb") as f:
            f.write(data)

    def _put(self, name, data):
        path = f"{self.w}/blobs/{name}"
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)

    def blob(self, name):
        return f"{self.w}/blobs/{name}"

    def run(self, user, *args):
        self.workflow.current_user = lambda: user
        self.workflow.user_groups = lambda u: GROUPS[u]
        os.environ["ABE_KEY"] = f"{self.w}/home/{user}/.bulkpay/abe_user.key"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = self.workflow.main(list(args))
        print(f"$ {user}: bulkpay {' '.join(args)}  -> rc={rc}")
        for line in out.getvalue().splitlines():
            print("   " + line)
        return rc

    def signing_key(self, user):
        with contextlib.redirect_stdout(io.StringIO()):
            self.paycrypto.gen_signing_key(user)

    def batches(self, n=40):
        """Generate small synthetic batches (one CSV each) and return {classification: [paths]}."""
        out = f"{self.w}/batches"
        subprocess.run([sys.executable, os.path.join(SRC, "generate_payments.py"), "--batches", str(n),
                        "--lines-per-batch", "30", "--file-per-batch", "--out", out, "--seed", "1412",
                        "--error-rate", "0", "--dup-rate", "0", "--replay-rate", "0",
                        "--start", "2026-12-01", "--days", "10"], check=True, capture_output=True)
        by = {"Routine": [], "High-value": []}
        for f in sorted(glob.glob(f"{out}/batch_*.csv")):
            with open(f, newline="") as fh:
                by[next(csv.DictReader(fh))["classification"]].append(f)
        return by

    @staticmethod
    def batch_id(path):
        with open(path, newline="") as fh:
            return next(csv.DictReader(fh))["batch_id"]

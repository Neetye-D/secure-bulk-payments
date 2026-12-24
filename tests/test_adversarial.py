"""Adversarial cases through the Phase 6 rules: every case must behave as predicted, including the
near-replay caught by the fuzzy rule and the three predicted misses (replay outside the window,
near-replay with a line removed, near-replay outside the 1% tolerance). Needs PySpark + Java 17."""
import os, sys
from harness import Env


def test_adversarial_cases():
    e = Env()
    os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
    import adversarial_tests
    sys.argv = ["adversarial_tests", "--work", f"{e.w}/adv", "--logs", f"{e.w}/logs"]
    assert adversarial_tests.main() == 0


if __name__ == "__main__":
    test_adversarial_cases()
    print("ADVERSARIAL TESTS PASSED")

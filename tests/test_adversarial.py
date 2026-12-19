"""Adversarial cases through the unchanged Phase 6 rules: every case must behave as predicted,
including the two predicted misses (near-replay, replay outside the window). Needs PySpark + Java 17."""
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

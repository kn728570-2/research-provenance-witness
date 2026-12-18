#!/usr/bin/env python3
"""Run every witness test. Any failure stops the workflow before the
ledger token is ever placed in a step's environment."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
failed = []
for test in sorted(HERE.glob("test_*.py")):
    done = subprocess.run([sys.executable, str(test)], cwd=HERE)
    if done.returncode != 0:
        failed.append(test.name)
if failed:
    raise SystemExit("WITNESS_TESTS_FAILED: " + ", ".join(failed))
print("PASS_ALL_WITNESS_TESTS")

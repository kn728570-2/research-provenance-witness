#!/usr/bin/env python3
"""Workflow safety and blindness rules, checked without third-party YAML.

- dispatch is the only trigger, and its only input is the event ID;
- no expected commit or manifest identity can be supplied;
- no ${{ }} expression appears inside any shell script;
- the ledger secret is referenced once, in the observe step's env;
- every action is pinned to a full commit SHA, without kept credentials;
- a hostile event ID passed through env is never evaluated by the shell.
"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "witness.yml").read_text()
OBSERVER = (ROOT / "scripts" / "witness_observe.py").read_text()
FORBIDDEN_NAMES = ("expected_sha", "target_sha", "commit_sha",
                   "expected_commit", "target_commit", "expected_manifest",
                   "manifest_sha", "baseline_sha")


def run_blocks(text):
    lines = text.splitlines()
    blocks = []
    for i, line in enumerate(lines):
        match = re.match(r"^(\s*)run:\s*(.*)$", line)
        if not match:
            continue
        indent, rest = len(match.group(1)), match.group(2)
        if rest not in ("|", ">"):
            blocks.append(rest)
            continue
        body = []
        for nxt in lines[i + 1:]:
            if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                break
            body.append(nxt)
        blocks.append("\n".join(body))
    return blocks


class WorkflowPolicy(unittest.TestCase):
    def test_trigger_and_inputs(self):
        on_block = WORKFLOW.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertIn("workflow_dispatch:", on_block)
        for trigger in ("pull_request", "pull_request_target", "push",
                        "issue_comment", "workflow_run", "schedule",
                        "repository_dispatch"):
            self.assertIsNone(re.search(rf"^\s+{trigger}:", on_block, re.M),
                              trigger)
        inputs = re.findall(r"^      ([a-z_]+):$", on_block, re.M)
        self.assertEqual(inputs, ["publication_event_id"])
        self.assertIn("\npermissions: {}\n", WORKFLOW)

    def test_blind_interface(self):
        for name in FORBIDDEN_NAMES:
            pattern = rf"(?i)(--|\b){re.escape(name)}\b"
            self.assertIsNone(re.search(pattern, WORKFLOW), name)
            self.assertIsNone(re.search(pattern, OBSERVER), name)
        args = re.findall(r'add_argument\("(--[a-z-]+)"', OBSERVER)
        self.assertEqual(sorted(args), ["--out-dir",
                                        "--publication-event-id",
                                        "--repository"])

    def test_no_expressions_in_shell(self):
        blocks = run_blocks(WORKFLOW)
        self.assertEqual(len(blocks), 5)
        for block in blocks:
            self.assertNotIn("${{", block)
        for line in WORKFLOW.splitlines():
            if "${{ inputs." in line:
                self.assertEqual(line.strip(), "WITNESS_PUBLICATION_EVENT_ID:"
                                 " ${{ inputs.publication_event_id }}")

    def test_secret_scope(self):
        uses = re.findall(r"secrets\.[A-Z_]+", WORKFLOW)
        self.assertEqual(uses, ["secrets.LEDGER_READ_TOKEN"])
        observe = WORKFLOW.split("- name: Independently observe evidence "
                                 "ledger", 1)[1].split("- name:", 1)[0]
        self.assertIn("WITNESS_LEDGER_TOKEN: ${{ secrets.LEDGER_READ_TOKEN }}",
                      observe)
        self.assertIn("environment: witness", WORKFLOW)

    def test_actions_pinned(self):
        uses = re.findall(r"^\s+uses:\s*(\S+)(.*)$", WORKFLOW, re.M)
        self.assertGreaterEqual(len(uses), 5)
        for ref, comment in uses:
            self.assertRegex(ref, r"^[a-z-]+/[a-z-]+@[0-9a-f]{40}$")
            self.assertRegex(comment, r"# v\d")
        self.assertEqual(WORKFLOW.count("persist-credentials: false"),
                         WORKFLOW.count("actions/checkout@"))

    def test_attest_and_job_limits(self):
        self.assertIn("create-storage-record: false", WORKFLOW)
        self.assertNotIn("artifact-metadata", WORKFLOW.replace(
            "artifact-metadata: write,", "").split("permissions:", 1)[1]
            .replace("# The storage record needs artifact-metadata: write, "
                     "which this", ""))
        self.assertEqual(WORKFLOW.count("timeout-minutes:"), 2)

    @unittest.skipIf(os.name == "nt", "POSIX shell test")
    def test_hostile_event_id_is_data(self):
        observe = [b for b in run_blocks(WORKFLOW)
                   if "witness_observe.py" in b][0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "INJECTED"
            capture = root / "args.txt"
            fake = root / "python3"
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CAPTURE"\n')
            fake.chmod(0o755)
            event = f'x"; touch {marker}; echo "$(touch {marker})'
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}",
                   "CAPTURE": str(capture),
                   "LEDGER_REPOSITORY": "kn728570-2/research-evidence-ledger",
                   "WITNESS_PUBLICATION_EVENT_ID": event,
                   "WITNESS_LEDGER_TOKEN": "SYNTHETIC"}
            subprocess.run(["bash", "-e", "-c", observe], env=env, cwd=root,
                           check=True)
            self.assertFalse(marker.exists())
            self.assertEqual(capture.read_text().splitlines(), [
                "scripts/witness_observe.py", "--repository",
                "kn728570-2/research-evidence-ledger",
                "--publication-event-id", event])


if __name__ == "__main__":
    unittest.main()

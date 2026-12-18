#!/usr/bin/env python3
import json
import tempfile
import unittest
from pathlib import Path

from helpers import COMMIT, TOKEN, FakeGitHub, genesis, ref_body
import witness_observe as wo

ENV = {"WITNESS_LEDGER_TOKEN": TOKEN, "GITHUB_ACTIONS": "true",
       "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ID": "1"}


class Observe(unittest.TestCase):
    def run_witness(self, github, env=ENV, event="2026-12-18.1"):
        out = Path(tempfile.mkdtemp())
        summary = wo.run(["--repository", wo.LEDGER_REPOSITORY,
                          "--publication-event-id", event,
                          "--out-dir", str(out)], env=env, opener=github)
        return out, summary

    def test_derives_commit_then_reads_manifest_there(self):
        github = FakeGitHub(genesis())
        out, summary = self.run_witness(github)
        self.assertEqual(summary["observed_ledger_commit"], COMMIT)
        self.assertTrue(github.requests[1].full_url.endswith(f"?ref={COMMIT}"))
        receipt = json.loads((out / "witness-receipt.json").read_text())
        self.assertFalse(
            receipt["request_identity"]["commit_identity_input_supplied"])
        self.assertEqual((out / "EVIDENCE_MANIFEST.json").read_bytes(),
                         genesis())

    def test_token_and_raw_ref_never_written(self):
        out, _ = self.run_witness(FakeGitHub(genesis()))
        names = sorted(p.name for p in out.iterdir())
        self.assertEqual(names, ["EVIDENCE_MANIFEST.json",
                                 "witness-receipt.json"])
        for path in out.iterdir():
            text = path.read_text()
            self.assertNotIn(TOKEN, text)
            self.assertNotIn('"node_id"', text)

    def test_redirects_are_refused(self):
        import urllib.error
        import urllib.request
        handler = wo._NoRedirect()
        req = urllib.request.Request("https://api.github.com/x",
                                     headers={"Authorization": "Bearer t"})
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(req, None, 302, "Found", {},
                                     "https://evil.example/")

    def test_fail_closed(self):
        with self.assertRaises(Exception):
            self.run_witness(FakeGitHub(b'{"items": []}\n'))
        with self.assertRaises(Exception):
            self.run_witness(FakeGitHub(genesis(), ref_body(commit="zz")))
        with self.assertRaises(Exception):
            self.run_witness(FakeGitHub(genesis(),
                                        ref_body(ref="refs/heads/other")))
        with self.assertRaises(ValueError):
            self.run_witness(FakeGitHub(genesis()), event="x; rm -rf /")
        with self.assertRaises(SystemExit):
            self.run_witness(FakeGitHub(genesis()),
                             env={**ENV, "GITHUB_REF": "refs/heads/dev"})
        with self.assertRaises(SystemExit):
            self.run_witness(FakeGitHub(genesis()),
                             env={k: v for k, v in ENV.items()
                                  if k != "WITNESS_LEDGER_TOKEN"})


if __name__ == "__main__":
    unittest.main()

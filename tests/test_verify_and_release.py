#!/usr/bin/env python3
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from helpers import COMMIT, genesis, manifest_policy as mp, ref_body
import publish_release
import verify
import witness_observe as wo


def add_item(prev_raw: bytes, data: bytes, salt: bytes) -> bytes:
    prev = json.loads(prev_raw)
    item_id = f"EV-{len(prev['items']) + 1:06d}"
    items = prev["items"] + [{
        "id": item_id,
        "salted_sha256": mp.item_digest(item_id, salt, data)}]
    return mp.serialize({**prev, "sequence": prev["sequence"] + 1,
                         "previous_manifest_sha256":
                             hashlib.sha256(prev_raw).hexdigest(),
                         "items": items})


class ReviewerChecks(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.data = b"synthetic evidence file\n"
        self.salt = os.urandom(32)
        self.m0 = genesis()
        self.m1 = add_item(self.m0, self.data, self.salt)
        self.m2 = add_item(self.m1, b"second\n", os.urandom(32))
        for name, raw in (("m0", self.m0), ("m1", self.m1), ("m2", self.m2)):
            (self.dir / name).write_bytes(raw)
        (self.dir / "file").write_bytes(self.data)

    def fails(self, argv):
        with self.assertRaises(SystemExit):
            verify.main(argv)

    def test_item_and_chain(self):
        p = str(self.dir)
        verify.main(["item", "--manifest", f"{p}/m2", "--id", "EV-000001",
                     "--salt", self.salt.hex(), "--file", f"{p}/file"])
        self.fails(["item", "--manifest", f"{p}/m2", "--id", "EV-000001",
                    "--salt", os.urandom(32).hex(), "--file", f"{p}/file"])
        self.fails(["item", "--manifest", f"{p}/m2", "--id", "EV-000001",
                    "--salt", "not-hex", "--file", f"{p}/file"])
        self.fails(["item", "--manifest", f"{p}/m2", "--id", "EV-000002",
                    "--salt", self.salt.hex(), "--file", f"{p}/file"])
        verify.main(["chain", f"{p}/m0", f"{p}/m1", f"{p}/m2"])
        self.fails(["chain", f"{p}/m0", f"{p}/m2"])
        rewritten = json.loads(self.m2)
        rewritten["items"][0]["salted_sha256"] = "0" * 64
        (self.dir / "bad").write_bytes(mp.serialize(rewritten))
        self.fails(["chain", f"{p}/m1", f"{p}/bad"])

    def test_receipt_and_release_bundle(self):
        receipt = wo.build_receipt("2026-12-18.1", ref_body(), {}, self.m1,
                                   {"GITHUB_RUN_ID": "7"})
        out = self.dir / "out"
        out.mkdir()
        raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":"))
               + "\n").encode()
        (out / "witness-receipt.json").write_bytes(raw)
        (out / "EVIDENCE_MANIFEST.json").write_bytes(self.m1)
        (out / "witness-receipt.sigstore-bundle.json").write_text("{}")
        digest = hashlib.sha256(raw).hexdigest()
        for name in ("witness-attestation-transparency.json",
                     "witness-time-anchor.json"):
            (out / name).write_text(json.dumps({"receipt_sha256": digest}))
        verify.main(["receipt", "--receipt", str(out / "witness-receipt.json"),
                     "--manifest", str(out / "EVIDENCE_MANIFEST.json")])
        calls = []
        publish_release.main(
            ["--out-dir", str(out), "--publication-event-id", "2026-12-18.1"],
            env={"GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "2",
                 "GITHUB_REPOSITORY": "o/r",
                 "GITHUB_SHA": "f" * 40},
            runner=lambda args, check: calls.append(args))
        self.assertEqual(calls[0][:4], ["gh", "release", "create",
                                        "witness-2026-12-18.1-run7-a2"])
        self.assertIn(COMMIT, calls[0][-1])
        with self.assertRaises(SystemExit):
            publish_release.check_bundle(out, "another-event")
        (out / "EVIDENCE_MANIFEST.json").write_bytes(self.m2)
        with self.assertRaises(SystemExit):
            publish_release.check_bundle(out, "2026-12-18.1")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
import hashlib
import json
import unittest

from helpers import ROOT, genesis, manifest_policy as mp

# Both repositories carry a copy of manifest_policy.py and both tests pin the
# same digest. Change the file in both repos, then update this value in both.
POLICY_SHA256 = "3a05217f6f8176c8e12698fc21fa762cc6293c97b9439db216feb248ab05d5a0"


def policy_digest(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")
                          ).hexdigest()


ITEM = {"id": "EV-000001", "salted_sha256": "a" * 64}


def build(**changes):
    manifest = json.loads(genesis())
    manifest.update(changes)
    return manifest


class ManifestPolicy(unittest.TestCase):
    def ok(self, manifest):
        return mp.validate(mp.serialize(manifest))

    def bad(self, raw, reason):
        with self.assertRaises(mp.ManifestError) as caught:
            mp.validate(raw)
        self.assertIn(reason, str(caught.exception))

    def test_genesis_and_items(self):
        self.assertEqual(mp.validate(genesis())["items"], [])
        self.ok(build(sequence=1, previous_manifest_sha256="c" * 64,
                      items=[ITEM, {**ITEM, "id": "EV-000002",
                                    "salted_sha256": "d" * 64}]))

    def test_descriptive_fields_rejected(self):
        self.bad(mp.serialize(build(description="lab boot log")),
                 "TOP_LEVEL_FIELDS")
        self.bad(mp.serialize(build(sequence=1,
                 previous_manifest_sha256="c" * 64,
                 items=[{**ITEM, "path": "secret/finding.md"}])),
                 "ITEM_FIELDS")
        self.bad(mp.serialize(build(sequence=1,
                 previous_manifest_sha256="c" * 64,
                 items=[{**ITEM, "id": "EV-finding"}])), "ITEM_ID_ORDER")

    def test_policy_copy_matches_pinned_digest(self):
        self.assertEqual(policy_digest(ROOT / "scripts" /
                                       "manifest_policy.py"), POLICY_SHA256)

    def test_size_and_source_commit_no_longer_allowed(self):
        for extra in ({"size_bytes": 10}, {"source_commit": "b" * 40}):
            self.bad(mp.serialize(build(sequence=1,
                     previous_manifest_sha256="c" * 64,
                     items=[{**ITEM, **extra}])), "ITEM_FIELDS")

    def test_item_digest_is_domain_separated(self):
        salt = bytes(range(32))
        want = hashlib.sha256(b"EVIDENCE_LEDGER_V1\x00EV-000001\x00" + salt
                              + b"data").hexdigest()
        self.assertEqual(mp.item_digest("EV-000001", salt, b"data"), want)
        self.assertNotEqual(mp.item_digest("EV-000002", salt, b"data"), want)
        with self.assertRaises(mp.ManifestError):
            mp.item_digest("EV-000001", salt[:31], b"data")
        self.assertEqual(mp.SCHEMA_VERSION, "EVIDENCE_MANIFEST_V2")

    def test_layout_and_structure(self):
        self.bad(genesis().replace(b"\n", b"\n "), "NOT_CANONICAL_BYTES")
        self.bad(b'{"items": [], "items": []}', "DUPLICATE_KEY")
        self.bad("{}".encode() + "\u00e9".encode(), "NOT_ASCII")
        self.bad(mp.serialize(build(previous_manifest_sha256="c" * 64)),
                 "GENESIS_HAS_PREVIOUS")
        self.bad(mp.serialize(build(sequence=2)), "PREVIOUS_DIGEST")
        dup = build(sequence=1, previous_manifest_sha256="c" * 64,
                    items=[ITEM, {**ITEM, "id": "EV-000002"}])
        self.bad(mp.serialize(dup), "DUPLICATE_DIGEST")
        self.bad(mp.serialize(build(sequence=True)), "SEQUENCE")


if __name__ == "__main__":
    unittest.main()

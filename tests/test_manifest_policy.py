#!/usr/bin/env python3
import json
import unittest

from helpers import genesis, manifest_policy as mp

ITEM = {"id": "EV-000001", "salted_sha256": "a" * 64, "size_bytes": 10,
        "source_commit": "b" * 40}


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
                                    "salted_sha256": "d" * 64,
                                    "source_commit": None}]))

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

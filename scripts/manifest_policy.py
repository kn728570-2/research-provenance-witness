#!/usr/bin/env python3
"""Allow-list policy for EVIDENCE_MANIFEST.json.

The ledger may hold only opaque item IDs, salted SHA-256 digests, sizes and
source commit IDs. Any other field, any non-canonical byte layout, duplicate
keys or duplicate items make the manifest invalid, so nothing descriptive can
be smuggled into a published manifest.
"""
from __future__ import annotations

import json
import re
import sys

SCHEMA_VERSION = "EVIDENCE_MANIFEST_V1"
HASH_CONSTRUCTION = "sha256(salt || file_bytes); salt is 32 random bytes"
TOP_KEYS = {"schema_version", "sequence", "previous_manifest_sha256",
            "hash_construction", "items"}
ITEM_KEYS = {"id", "salted_sha256", "size_bytes", "source_commit"}
ITEM_ID = re.compile(r"^EV-[0-9]{6}$")
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
HEX_OBJECT_ID = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
MAX_BYTES = 5 * 1024 * 1024
MAX_ITEMS = 50000


class ManifestError(ValueError):
    pass


def need(ok: bool, reason: str):
    if not ok:
        raise ManifestError("MANIFEST_POLICY_" + reason)


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    need(len(keys) == len(set(keys)), "DUPLICATE_KEY")
    return dict(pairs)


def serialize(manifest: dict) -> bytes:
    """The only accepted byte layout for a manifest."""
    return (json.dumps(manifest, sort_keys=True, indent=2,
                       ensure_ascii=True) + "\n").encode("ascii")


def validate(raw: bytes) -> dict:
    need(isinstance(raw, (bytes, bytearray)), "NOT_BYTES")
    need(0 < len(raw) <= MAX_BYTES, "SIZE")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise ManifestError("MANIFEST_POLICY_NOT_ASCII") from None
    try:
        manifest = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError:
        raise ManifestError("MANIFEST_POLICY_NOT_JSON") from None
    need(isinstance(manifest, dict), "NOT_OBJECT")
    need(set(manifest) == TOP_KEYS, "TOP_LEVEL_FIELDS")
    need(manifest["schema_version"] == SCHEMA_VERSION, "SCHEMA_VERSION")
    need(manifest["hash_construction"] == HASH_CONSTRUCTION,
         "HASH_CONSTRUCTION")
    seq = manifest["sequence"]
    need(type(seq) is int and seq >= 0, "SEQUENCE")
    prev = manifest["previous_manifest_sha256"]
    if seq == 0:
        need(prev is None, "GENESIS_HAS_PREVIOUS")
    else:
        need(isinstance(prev, str) and HEX_SHA256.fullmatch(prev) is not None,
             "PREVIOUS_DIGEST")
    items = manifest["items"]
    need(isinstance(items, list) and len(items) <= MAX_ITEMS, "ITEMS")
    seen_ids, seen_hashes = set(), set()
    for index, item in enumerate(items, start=1):
        need(isinstance(item, dict) and set(item) == ITEM_KEYS, "ITEM_FIELDS")
        need(isinstance(item["id"], str)
             and item["id"] == f"EV-{index:06d}", "ITEM_ID_ORDER")
        need(isinstance(item["salted_sha256"], str)
             and HEX_SHA256.fullmatch(item["salted_sha256"]) is not None,
             "ITEM_DIGEST")
        size = item["size_bytes"]
        need(type(size) is int and size >= 0, "ITEM_SIZE")
        commit = item["source_commit"]
        need(commit is None or (isinstance(commit, str)
             and HEX_OBJECT_ID.fullmatch(commit) is not None),
             "ITEM_SOURCE_COMMIT")
        need(item["id"] not in seen_ids, "DUPLICATE_ID")
        need(item["salted_sha256"] not in seen_hashes, "DUPLICATE_DIGEST")
        seen_ids.add(item["id"])
        seen_hashes.add(item["salted_sha256"])
    need(serialize(manifest) == bytes(raw), "NOT_CANONICAL_BYTES")
    return manifest


if __name__ == "__main__":
    for path in sys.argv[1:]:
        with open(path, "rb") as handle:
            data = validate(handle.read())
        print(json.dumps({"result": "PASS", "path": path,
                          "sequence": data["sequence"],
                          "items": len(data["items"])}))

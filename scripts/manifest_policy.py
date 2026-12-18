#!/usr/bin/env python3
"""Allow-list policy for EVIDENCE_MANIFEST.json.

The ledger may hold only opaque item IDs and salted SHA-256 digests, plus the
manifest-level sequence number and chain digest. Sizes, source commits, paths
and labels stay in the owner's private salts file. Any other field, any non-canonical byte layout, duplicate
keys or duplicate items make the manifest invalid, so nothing descriptive can
be smuggled into a published manifest.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys

SCHEMA_VERSION = "EVIDENCE_MANIFEST_V2"
HASH_CONSTRUCTION = (
    'sha256("EVIDENCE_LEDGER_V1" 0x00 || id_ascii 0x00 || salt || file_bytes);'
    ' id is "EV-" plus six digits; salt is 32 random bytes')
DOMAIN = b"EVIDENCE_LEDGER_V1\x00"
TOP_KEYS = {"schema_version", "sequence", "previous_manifest_sha256",
            "hash_construction", "items"}
ITEM_KEYS = {"id", "salted_sha256"}
ITEM_ID = re.compile(r"^EV-[0-9]{6}$")
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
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


def item_digest(item_id: str, salt: bytes, data: bytes) -> str:
    """Salted, domain-separated digest of one evidence file.

    Bytes hashed, in order: the ASCII text EVIDENCE_LEDGER_V1, a zero byte,
    the item ID as ASCII (for example EV-000001), a zero byte, the 32-byte
    salt, then the file's bytes.
    """
    need(ITEM_ID.fullmatch(item_id) is not None, "ITEM_ID_FORMAT")
    need(isinstance(salt, bytes) and len(salt) == 32, "SALT_LENGTH")
    return hashlib.sha256(DOMAIN + item_id.encode("ascii") + b"\x00"
                          + salt + data).hexdigest()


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

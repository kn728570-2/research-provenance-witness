"""Small shared helpers for the research provenance witness."""
from __future__ import annotations

import hashlib
import json
import re

LEDGER_REPOSITORY = "kn728570-2/research-evidence-ledger"
LEDGER_BRANCH = "main"
MANIFEST_PATH = "EVIDENCE_MANIFEST.json"
EVENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HEX_OBJECT_ID = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_bytes(value) -> bytes:
    """Compact canonical JSON used for receipts and hashed records."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


def check_event_id(value: str) -> str:
    if not isinstance(value, str) or not EVENT_ID.fullmatch(value):
        raise ValueError(
            "INVALID_PUBLICATION_EVENT_ID: use 1-64 letters, digits, "
            "dot, underscore or hyphen, starting with a letter or digit")
    return value

"""Fixtures shared by the witness tests. Synthetic values only."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import manifest_policy  # noqa: E402
from witnesslib import LEDGER_REPOSITORY  # noqa: E402

COMMIT = "0123456789abcdef0123456789abcdef01234567"
TOKEN = "SYNTHETIC_LEDGER_TOKEN_never_real_7f3a"


def genesis() -> bytes:
    return manifest_policy.serialize({
        "schema_version": manifest_policy.SCHEMA_VERSION,
        "sequence": 0,
        "previous_manifest_sha256": None,
        "hash_construction": manifest_policy.HASH_CONSTRUCTION,
        "items": [],
    })


def ref_body(commit=COMMIT, ref="refs/heads/main") -> bytes:
    return json.dumps({"ref": ref, "node_id": "X", "url": "https://x",
                       "object": {"sha": commit, "type": "commit",
                                  "url": "https://x"}}).encode()


class FakeResponse(io.BytesIO):
    def __init__(self, body, headers=None):
        super().__init__(body)
        self.headers = headers or {"ETag": '"abc"'}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeGitHub:
    """Records every request; serves a ref and a manifest."""

    def __init__(self, manifest: bytes, ref: bytes | None = None):
        self.manifest = manifest
        self.ref = ref if ref is not None else ref_body()
        self.requests = []

    def __call__(self, request, timeout=None):
        self.requests.append(request)
        url = request.full_url
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") == f"Bearer {TOKEN}"
        if url.endswith(f"/repos/{LEDGER_REPOSITORY}/git/ref/heads/main"):
            return FakeResponse(self.ref)
        if f"/repos/{LEDGER_REPOSITORY}/contents/EVIDENCE_MANIFEST.json?ref=" \
                in url:
            return FakeResponse(self.manifest)
        raise AssertionError(f"unexpected request {url}")

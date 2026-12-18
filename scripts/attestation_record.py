#!/usr/bin/env python3
"""Bind public Sigstore transparency evidence to one immutable receipt.

Ported unchanged in logic from the v1.0 witness; only names are updated.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_record(receipt: Path, bundle_path: Path, attestation_id: str,
                 attestation_url: str) -> dict:
    receipt_sha = digest(receipt)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    statement = json.loads(
        base64.b64decode(bundle["dsseEnvelope"]["payload"]).decode("utf-8"))
    subjects = statement.get("subject", [])
    if not any(s.get("digest", {}).get("sha256") == receipt_sha
               for s in subjects):
        raise SystemExit("ATTESTATION_SUBJECT_MISMATCH")
    tlog_entries = bundle.get("verificationMaterial", {}).get(
        "tlogEntries", [])
    if not tlog_entries:
        raise SystemExit("PUBLIC_TRANSPARENCY_ENTRY_MISSING")
    return {
        "schema_version": "WITNESS_ATTESTATION_TRANSPARENCY_V1_1",
        "receipt_sha256": receipt_sha,
        "attestation_id": attestation_id,
        "attestation_url": attestation_url,
        "sigstore_bundle_sha256": digest(bundle_path),
        "attested_subject_digest_match": True,
        "public_transparency_entries": [{
            "log_index": e.get("logIndex"),
            "integrated_time": e.get("integratedTime"),
            "log_id_key_id": e.get("logId", {}).get("keyId"),
            "kind_version": e.get("kindVersion"),
        } for e in tlog_entries],
        "resulting_classification": "PUBLIC_SIGSTORE_TRANSPARENCY_ANCHORED",
        "strong_external_time_anchor": False,
        "strong_external_time_anchor_reason": (
            "GitHub Actions, OIDC, Sigstore and Rekor time are not an "
            "independent RFC 3161 token; see witness-time-anchor.json"),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--receipt", required=True)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--attestation-id", required=True)
    parser.add_argument("--attestation-url", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    record = build_record(Path(args.receipt), Path(args.bundle),
                          args.attestation_id, args.attestation_url)
    Path(args.output).write_text(
        json.dumps(record, sort_keys=True, indent=2) + "\n",
        encoding="utf-8")
    print(json.dumps({"result": "PASS",
                      "classification": record["resulting_classification"],
                      "receipt_sha256": record["receipt_sha256"]},
                     sort_keys=True))


if __name__ == "__main__":
    main()

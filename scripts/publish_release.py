#!/usr/bin/env python3
"""Publish one run's evidence as a GitHub release in the witness repo.

Workflow artifacts expire; releases do not. Before publishing, this checks
that the files belong together: the receipt names this event, the manifest
is the one the receipt hashed, and the attestation sidecar covers this exact
receipt. Arguments go to gh as a list, never through a shell.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path

import manifest_policy
from witnesslib import MANIFEST_PATH, check_event_id, sha256_bytes

REQUIRED = ("witness-receipt.json", MANIFEST_PATH,
            "witness-receipt.sigstore-bundle.json",
            "witness-attestation-transparency.json",
            "witness-time-anchor.json")
OPTIONAL = ("witness-receipt.tsq", "witness-receipt.tsr")


def check_bundle(out: Path, event_id: str) -> list[Path]:
    check_event_id(event_id)
    for name in REQUIRED:
        if not (out / name).is_file():
            raise SystemExit(f"RELEASE_FILE_MISSING: {name}")
    receipt_raw = (out / "witness-receipt.json").read_bytes()
    receipt = json.loads(receipt_raw)
    if receipt["request_identity"]["publication_event_id"] != event_id:
        raise SystemExit("RELEASE_EVENT_MISMATCH")
    manifest_raw = (out / MANIFEST_PATH).read_bytes()
    manifest_policy.validate(manifest_raw)
    if sha256_bytes(manifest_raw) != \
            receipt["ledger_observation"]["manifest_sha256"]:
        raise SystemExit("RELEASE_MANIFEST_MISMATCH")
    receipt_sha = sha256_bytes(receipt_raw)
    for name in ("witness-attestation-transparency.json",
                 "witness-time-anchor.json"):
        sidecar = json.loads((out / name).read_text(encoding="utf-8"))
        if sidecar["receipt_sha256"] != receipt_sha:
            raise SystemExit(f"RELEASE_SIDECAR_MISMATCH: {name}")
    files = [out / n for n in REQUIRED]
    files += [out / n for n in OPTIONAL if (out / n).is_file()]
    return files


def main(argv=None, env=None, runner=subprocess.run):
    env = os.environ if env is None else env
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--publication-event-id", required=True)
    args = parser.parse_args(argv)
    files = check_bundle(Path(args.out_dir), args.publication_event_id)
    receipt = json.loads((Path(args.out_dir) / "witness-receipt.json")
                         .read_text(encoding="utf-8"))
    obs = receipt["ledger_observation"]
    run_id = env["GITHUB_RUN_ID"]
    attempt = env.get("GITHUB_RUN_ATTEMPT", "1")
    tag = f"witness-{args.publication_event_id}-run{run_id}-a{attempt}"
    notes = (
        f"Ledger commit {obs['observed_ledger_commit']}, manifest "
        f"sequence {obs['manifest_sequence']} with "
        f"{obs['manifest_item_count']} items, manifest SHA-256 "
        f"{obs['manifest_sha256']}.\n\n"
        "Proves provenance and chain of custody of the listed digests, "
        "not the validity of the underlying data. See VERIFY.md.")
    runner(["gh", "release", "create", tag, *map(str, files),
            "--repo", env["GITHUB_REPOSITORY"], "--target",
            env["GITHUB_SHA"], "--title", tag, "--notes", notes],
           check=True)
    print(json.dumps({"result": "PASS", "release": tag}))


if __name__ == "__main__":
    main()

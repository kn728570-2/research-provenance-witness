#!/usr/bin/env python3
"""Reviewer checks for witness releases. Standard library plus openssl only.

  verify.py receipt  --receipt R --manifest M
  verify.py item     --manifest M --id EV-000001 --salt HEX --file F
  verify.py chain    M0 M1 [M2 ...]         (oldest first)
  verify.py time     --receipt R --tsr T --ca CA.pem [--untrusted I.pem]

Run `gh attestation verify` on each release's receipt first (see VERIFY.md
for the full flags); it proves the receipt came from the witness workflow. These checks then tie the receipt
to the manifest, an item to the manifest, and manifests to each other.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manifest_policy  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fail(reason: str):
    print(json.dumps({"result": "FAIL", "reason": reason}))
    raise SystemExit(1)


def cmd_receipt(args):
    receipt = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
    raw = Path(args.manifest).read_bytes()
    manifest = manifest_policy.validate(raw)
    obs = receipt.get("ledger_observation", {})
    if receipt.get("schema_version") != "WITNESS_RECEIPT_V1_1":
        fail("RECEIPT_SCHEMA_VERSION")
    if receipt["request_identity"].get("commit_identity_input_supplied") \
            is not False:
        fail("RECEIPT_NOT_BLIND")
    if obs.get("manifest_sha256") != sha(raw):
        fail("MANIFEST_DIGEST_MISMATCH")
    if obs.get("manifest_item_count") != len(manifest["items"]) or \
            obs.get("manifest_sequence") != manifest["sequence"]:
        fail("MANIFEST_SUMMARY_MISMATCH")
    return {"ledger_commit": obs["observed_ledger_commit"],
            "manifest_sequence": manifest["sequence"],
            "items": len(manifest["items"])}


def cmd_item(args):
    manifest = manifest_policy.validate(Path(args.manifest).read_bytes())
    try:
        salt = bytes.fromhex(args.salt)
    except ValueError:
        fail("SALT_NOT_HEX")
    if len(salt) != 32:
        fail("SALT_LENGTH")
    data = Path(args.file).read_bytes()
    for item in manifest["items"]:
        if item["id"] == args.id:
            if item["salted_sha256"] != manifest_policy.item_digest(
                    item["id"], salt, data):
                fail("ITEM_DIGEST_MISMATCH")
            return {"id": item["id"],
                    "manifest_sequence": manifest["sequence"]}
    fail("ITEM_NOT_IN_MANIFEST")


def cmd_chain(args):
    previous_raw, previous = None, None
    for path in args.manifests:
        raw = Path(path).read_bytes()
        manifest = manifest_policy.validate(raw)
        if previous is not None:
            if manifest["sequence"] == previous["sequence"]:
                if raw != previous_raw:
                    fail(f"SAME_SEQUENCE_DIFFERENT_BYTES: {path}")
                continue
            if manifest["sequence"] != previous["sequence"] + 1:
                fail(f"SEQUENCE_GAP: {path}")
            if manifest["previous_manifest_sha256"] != sha(previous_raw):
                fail(f"PREVIOUS_DIGEST_MISMATCH: {path}")
            if manifest["items"][:len(previous["items"])] != \
                    previous["items"]:
                fail(f"HISTORY_REWRITTEN: {path}")
        elif manifest["sequence"] != 0:
            print(json.dumps({"note": "chain starts after genesis"}))
        previous_raw, previous = raw, manifest
    return {"manifests": len(args.manifests),
            "latest_sequence": previous["sequence"]}


def cmd_time(args):
    digest = sha(Path(args.receipt).read_bytes())
    command = ["openssl", "ts", "-verify", "-digest", digest, "-in",
               args.tsr, "-CAfile", args.ca]
    if args.untrusted:
        command += ["-untrusted", args.untrusted]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode != 0:
        fail("RFC3161_VERIFY_FAILED")
    text = subprocess.run(["openssl", "ts", "-reply", "-in", args.tsr,
                           "-text"], capture_output=True, text=True).stdout
    gen = next((line.split(":", 1)[1].strip() for line in text.splitlines()
                if line.startswith("Time stamp:")), None)
    return {"receipt_sha256": digest, "tsa_time": gen}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("receipt")
    p.add_argument("--receipt", required=True)
    p.add_argument("--manifest", required=True)
    p = sub.add_parser("item")
    p.add_argument("--manifest", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--salt", required=True)
    p.add_argument("--file", required=True)
    p = sub.add_parser("chain")
    p.add_argument("manifests", nargs="+")
    p = sub.add_parser("time")
    p.add_argument("--receipt", required=True)
    p.add_argument("--tsr", required=True)
    p.add_argument("--ca", required=True)
    p.add_argument("--untrusted")
    args = parser.parse_args(argv)
    try:
        result = {"receipt": cmd_receipt, "item": cmd_item,
                  "chain": cmd_chain, "time": cmd_time}[args.cmd](args)
    except manifest_policy.ManifestError as exc:
        fail(str(exc))
    except (OSError, ValueError, KeyError) as exc:
        fail(f"INPUT_ERROR: {type(exc).__name__}")
    print(json.dumps({"result": "PASS", **result}, sort_keys=True))
    return result


if __name__ == "__main__":
    main()

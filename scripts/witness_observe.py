#!/usr/bin/env python3
"""Blind observer for the private evidence ledger.

The caller supplies only a publication event ID. The ledger repository,
branch and manifest path are fixed in code. The ledger commit is derived from
GitHub's ref API and the manifest is read at exactly that commit, so no
caller can tell the witness which commit or manifest to expect.

Raw GitHub responses stay inside the run. Only their SHA-256 digests go in
the receipt. The manifest itself is published, because it holds only opaque
IDs and salted digests (no sizes or source commits) (see manifest_policy.py).
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import manifest_policy
from witnesslib import (HEX_OBJECT_ID, LEDGER_BRANCH, LEDGER_REPOSITORY,
                        MANIFEST_PATH, canonical_bytes, check_event_id,
                        sha256_bytes)

API_BASE = "https://api.github.com"
OUTPUT_DIR = Path("out")
SELECTED_HEADERS = ("etag", "last-modified", "x-github-api-version-selected")
USER_AGENT = "research-provenance-witness-v1.1"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so the Authorization header is never re-sent."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code,
                                     "REDIRECT_REFUSED", headers, fp)


def default_opener(request, timeout=30):
    return urllib.request.build_opener(_NoRedirect).open(request,
                                                         timeout=timeout)


def _request(url: str, token: str, accept: str, opener):
    request = urllib.request.Request(url, method="GET", headers={
        "Accept": accept,
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    })
    with opener(request, timeout=30) as response:
        body = response.read()
        headers = {k.lower(): v for k, v in response.headers.items()}
    return body, headers


def fetch_ledger_ref(token: str, opener=default_opener):
    branch = urllib.parse.quote(LEDGER_BRANCH, safe="")
    url = f"{API_BASE}/repos/{LEDGER_REPOSITORY}/git/ref/heads/{branch}"
    body, headers = _request(url, token, "application/vnd.github+json",
                             opener)
    selected = {k: headers[k] for k in SELECTED_HEADERS if k in headers}
    return body, selected


def fetch_manifest_at(commit: str, token: str,
                      opener=default_opener) -> bytes:
    if not HEX_OBJECT_ID.fullmatch(commit):
        raise ValueError("LEDGER_COMMIT_NOT_DERIVED")
    path = urllib.parse.quote(MANIFEST_PATH, safe="")
    url = (f"{API_BASE}/repos/{LEDGER_REPOSITORY}/contents/{path}"
           f"?ref={commit}")
    body, _ = _request(url, token, "application/vnd.github.raw+json",
                       opener)
    return body


def derive_ref_observation(body: bytes) -> dict:
    parsed = json.loads(body.decode("utf-8"))
    observed = str(parsed["object"]["sha"]).lower()
    if not HEX_OBJECT_ID.fullmatch(observed):
        raise ValueError("GitHub response object.sha is not a Git object id")
    if parsed.get("ref") != f"refs/heads/{LEDGER_BRANCH}":
        raise ValueError("GitHub response names an unexpected ref")
    return {
        "observed_ref": parsed["ref"],
        "observed_object_type": parsed["object"].get("type", "unknown"),
        "observed_ledger_commit": observed,
    }


def build_receipt(publication_event_id: str, ref_body: bytes,
                  ref_headers: dict, manifest_raw: bytes,
                  execution_env=None) -> dict:
    env = os.environ if execution_env is None else execution_env
    check_event_id(publication_event_id)
    ref_obs = derive_ref_observation(ref_body)
    manifest = manifest_policy.validate(manifest_raw)
    return {
        "schema_version": "WITNESS_RECEIPT_V1_1",
        "request_identity": {
            "ledger_repository": LEDGER_REPOSITORY,
            "ledger_branch": LEDGER_BRANCH,
            "publication_event_id": publication_event_id,
            "commit_identity_input_supplied": False,
            "manifest_identity_input_supplied": False,
        },
        "ledger_observation": {
            **ref_obs,
            "commit_derivation": ("GitHub ref API object.sha; no "
                                  "caller-supplied expected commit"),
            "manifest_path": MANIFEST_PATH,
            "manifest_read_at": "observed_ledger_commit",
            "manifest_sha256": sha256_bytes(manifest_raw),
            "manifest_size_bytes": len(manifest_raw),
            "manifest_schema_version": manifest["schema_version"],
            "manifest_sequence": manifest["sequence"],
            "manifest_item_count": len(manifest["items"]),
            "previous_manifest_sha256": manifest["previous_manifest_sha256"],
        },
        "raw_response_hashes": {
            "ref_body_sha256": sha256_bytes(ref_body),
            "ref_selected_headers_sha256":
                sha256_bytes(canonical_bytes(ref_headers)),
            "manifest_response_sha256": sha256_bytes(manifest_raw),
            "raw_ref_response_published": False,
        },
        "execution_identity": {
            "workflow_repository": env.get("GITHUB_REPOSITORY"),
            "workflow_run_id": env.get("GITHUB_RUN_ID"),
            "workflow_run_attempt": env.get("GITHUB_RUN_ATTEMPT"),
            "workflow_ref": env.get("GITHUB_WORKFLOW_REF"),
            "workflow_source_sha": env.get("GITHUB_SHA"),
        },
        "attestation_transparency_evidence": {
            "status": "PENDING_POST_RECEIPT",
            "receipt_is_immutable_attestation_subject": True,
        },
        "time_anchor_evidence": {
            "status": "PENDING_POST_RECEIPT",
            "rfc3161_token_is_sidecar": True,
        },
        "resulting_classification": "REMOTE_HASH_CONFIRMED_WITNESS",
    }


def refuse_outside_main(env) -> None:
    if env.get("GITHUB_ACTIONS") == "true" and \
            env.get("GITHUB_REF") != "refs/heads/main":
        raise SystemExit("WITNESS_REFUSED: runs only from refs/heads/main")


def parse_args(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", required=True,
                        choices=[LEDGER_REPOSITORY])
    parser.add_argument("--publication-event-id", required=True)
    parser.add_argument("--out-dir", default=str(OUTPUT_DIR))
    return parser.parse_args(argv)


def run(argv=None, env=None, opener=default_opener) -> dict:
    env = os.environ if env is None else env
    args = parse_args(argv)
    refuse_outside_main(env)
    check_event_id(args.publication_event_id)
    token = env.get("WITNESS_LEDGER_TOKEN")
    if not token:
        raise SystemExit("AUTHENTICATION_REQUIRED: WITNESS_LEDGER_TOKEN "
                         "unavailable")
    ref_body, ref_headers = fetch_ledger_ref(token, opener)
    commit = derive_ref_observation(ref_body)["observed_ledger_commit"]
    manifest_raw = fetch_manifest_at(commit, token, opener)
    del token
    receipt = build_receipt(args.publication_event_id, ref_body,
                            ref_headers, manifest_raw, env)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    receipt_bytes = canonical_bytes(receipt)
    (out / "witness-receipt.json").write_bytes(receipt_bytes)
    (out / MANIFEST_PATH).write_bytes(manifest_raw)
    summary = {
        "result": "PASS",
        "classification": receipt["resulting_classification"],
        "receipt_sha256": sha256_bytes(receipt_bytes),
        "observed_ledger_commit": commit,
        "manifest_sha256": receipt["ledger_observation"]["manifest_sha256"],
        "manifest_item_count":
            receipt["ledger_observation"]["manifest_item_count"],
    }
    print(json.dumps(summary, sort_keys=True))
    return summary


if __name__ == "__main__":
    run()

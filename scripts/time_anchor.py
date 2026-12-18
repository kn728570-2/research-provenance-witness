#!/usr/bin/env python3
"""Optional RFC 3161 time anchor for the exact witness receipt.

Only the receipt's SHA-256 digest leaves the run. The timestamp authority
(TSA) signs that digest with its own clock and key, which is independent of
GitHub and Sigstore. The token is kept as a sidecar, so the receipt stays the
immutable attestation subject.

Fail-closed: when the anchor is not configured or does not verify, the record
says so and the strong state is not awarded. A failed anchor never blocks the
lower, already-earned classifications.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
URL = re.compile(r"^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$")
STRONG = "EXTERNAL_TIME_ANCHORED_STRONG"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_config(path: Path) -> dict:
    config = json.loads(path.read_text(encoding="utf-8"))
    allowed = {"enabled", "url", "ca_file", "untrusted_file", "note"}
    if set(config) - allowed:
        raise ValueError("TSA_CONFIG_UNKNOWN_FIELD")
    if config.get("enabled") is not True:
        return {"enabled": False}
    if not isinstance(config.get("url"), str) or not URL.fullmatch(
            config["url"]):
        raise ValueError("TSA_CONFIG_URL")
    for key in ("ca_file", "untrusted_file"):
        value = config.get(key)
        if value is None and key == "untrusted_file":
            continue
        resolved = (ROOT / str(value)).resolve()
        if ROOT not in resolved.parents or not resolved.is_file():
            raise ValueError(f"TSA_CONFIG_{key.upper()}")
        config[key] = resolved
    return config


def openssl(*args: str) -> str:
    done = subprocess.run(["openssl", "ts", *args], capture_output=True,
                          text=True, check=False)
    if done.returncode != 0:
        raise RuntimeError("OPENSSL_TS_FAILED: " +
                           (done.stderr or done.stdout).strip()[-400:])
    return done.stdout + done.stderr


def post_query(url: str, query: bytes, opener=urllib.request.urlopen):
    request = urllib.request.Request(url, data=query, method="POST", headers={
        "Content-Type": "application/timestamp-query",
        "Accept": "application/timestamp-reply",
        "User-Agent": "research-provenance-witness-v1.1",
    })
    with opener(request, timeout=30) as response:
        return response.read()


def reply_fields(tsr: Path) -> dict:
    text = openssl("-reply", "-in", str(tsr), "-text")
    fields = {}
    for key, label in (("gen_time", "Time stamp"),
                       ("serial_number", "Serial number"),
                       ("policy_oid", "Policy OID"),
                       ("tsa_name", "TSA"),
                       ("tsa_status", "Status")):
        match = re.search(rf"^{re.escape(label)}:\s*(.+)$", text, re.M)
        fields[key] = match.group(1).strip() if match else None
    return fields


def anchor(config: dict, receipt: Path, out_dir: Path,
           opener=urllib.request.urlopen, reply_bytes: bytes | None = None
           ) -> dict:
    receipt_sha = sha256_file(receipt)
    record = {
        "schema_version": "WITNESS_TIME_ANCHOR_V1",
        "receipt_sha256": receipt_sha,
        "strong_external_time_anchor": False,
        "resulting_classification": None,
    }
    if not config.get("enabled"):
        record["status"] = "NOT_CONFIGURED"
        return record
    record["tsa_url"] = config["url"]
    tsq = out_dir / "witness-receipt.tsq"
    tsr = out_dir / "witness-receipt.tsr"
    try:
        openssl("-query", "-digest", receipt_sha, "-sha256", "-cert",
                "-out", str(tsq))
        data = reply_bytes if reply_bytes is not None else post_query(
            config["url"], tsq.read_bytes(), opener)
        tsr.write_bytes(data)
        verify = ["-verify", "-queryfile", str(tsq), "-in", str(tsr),
                  "-CAfile", str(config["ca_file"])]
        if config.get("untrusted_file"):
            verify += ["-untrusted", str(config["untrusted_file"])]
        openssl(*verify)
        # Second, independent check: the token's imprint is the receipt.
        openssl("-verify", "-digest", receipt_sha, "-in", str(tsr),
                "-CAfile", str(config["ca_file"]),
                *(["-untrusted", str(config["untrusted_file"])]
                  if config.get("untrusted_file") else []))
    except Exception as exc:  # fail closed, keep the evidence we have
        record["status"] = "FAILED"
        record["failure"] = str(exc)[:400]
        return record
    record.update({
        "status": "VERIFIED",
        "tsq_sha256": sha256_file(tsq),
        "tsr_sha256": sha256_file(tsr),
        "ca_file_sha256": sha256_file(Path(config["ca_file"])),
        **reply_fields(tsr),
        "strong_external_time_anchor": True,
        "resulting_classification": STRONG,
    })
    return record


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--receipt", required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    record = anchor(load_config(Path(args.config)), Path(args.receipt),
                    out_dir)
    (out_dir / "witness-time-anchor.json").write_text(
        json.dumps(record, sort_keys=True, indent=2) + "\n",
        encoding="utf-8")
    print(json.dumps({"result": "PASS", "time_anchor": record["status"],
                      "classification": record["resulting_classification"]},
                     sort_keys=True))


if __name__ == "__main__":
    main()

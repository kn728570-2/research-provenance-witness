# Verifying a witness release

You need the GitHub CLI (`gh`), Python 3.10+ and, for timestamps, `openssl`.
Download a release's files into a folder, then from a clone of this repo:

## 1. The receipt came from this workflow

```
gh attestation verify witness-receipt.json --repo <owner>/research-provenance-witness
```

This checks the Sigstore signature, the signing workflow and the public
transparency-log entry for the exact receipt bytes.

## 2. The manifest is the one the witness read

```
python3 scripts/verify.py receipt --receipt witness-receipt.json --manifest EVIDENCE_MANIFEST.json
```

## 3. A disclosed file is in the ledger

The researcher privately gives you the file, its item ID and its salt.

```
python3 scripts/verify.py item --manifest EVIDENCE_MANIFEST.json --id EV-000001 --salt <64 hex> --file <the file>
```

A match means this exact file was committed to the ledger no later than the
release's logged time. It says nothing about whether the file's contents are
right.

## 4. The ledger was only added to

Collect `EVIDENCE_MANIFEST.json` from several releases, oldest first:

```
python3 scripts/verify.py chain m-oldest.json m-next.json m-latest.json
```

## 5. Independent timestamp (when present)

If the release includes `witness-receipt.tsr`, fetch the timestamp
authority's CA certificate from that authority yourself, then:

```
python3 scripts/verify.py time --receipt witness-receipt.json --tsr witness-receipt.tsr --ca <tsa-ca.pem>
```

## What this does not show

The data's correctness, that nothing was omitted, or anything about the
time before the first witness run. The ledger owner controls the ledger,
this repository and its token; the logs prove when, not who else agreed.

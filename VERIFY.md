# Verifying a witness release

You need the GitHub CLI (`gh`), Python 3.10+ and, for timestamps, `openssl`.
Download a release's files into a folder, then from a clone of this repo:

## 1. The receipt came from this workflow

```
gh attestation verify witness-receipt.json \
    --repo <owner>/research-provenance-witness \
    --signer-workflow <owner>/research-provenance-witness/.github/workflows/witness.yml \
    --source-ref refs/heads/main \
    --source-digest <workflow_source_sha from the receipt> \
    --format json
```

This checks the Sigstore signature, that the signing workflow is this
repository's `witness.yml` run from `main` at the stated commit, and the
transparency-log entry for the exact receipt bytes. Read the workflow source
at that commit yourself. In the JSON output, the transparency-log entry's
`integratedTime` (Unix seconds) is the logged time to cite. Verify each
release you rely on separately; the commands below do not check
attestations.

## 2. The manifest is the one the witness read

```
python3 scripts/verify.py receipt --receipt witness-receipt.json --manifest EVIDENCE_MANIFEST.json
```

## 3. A disclosed file is in the ledger

The researcher privately gives you the file, its item ID and its salt.

```
python3 scripts/verify.py item --manifest EVIDENCE_MANIFEST.json --id EV-000001 --salt <64 hex> --file <the file>
```

The digest checked is `SHA-256("EVIDENCE_LEDGER_V1" 0x00 || id 0x00 || salt ||
file)`. A match means this exact file was committed to the ledger no later than
the release's logged time. It says nothing about whether the file's contents are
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

The data's correctness or authorship, that nothing was omitted, or anything
about the time before the first witness run (git commit dates are
author-controlled). You cannot read the private ledger, so you rely on the
manifest bytes and the workflow source. The ledger owner controls the ledger,
this repository, its token and when each run is dispatched; the logs prove
when, not who else agreed. A release the owner deletes can no longer be
checked unless you saved its files.

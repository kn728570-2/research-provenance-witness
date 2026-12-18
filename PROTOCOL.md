# Provenance Witness Protocol v1.1

Status: BUILT, NOT YET RUN LIVE. Effective 2026-12-18.
Supersedes nothing: v1.0 (`kn728570/rca-provenance-witness`) stays as its
own historical record.

## Actors and authorities

- **Ledger owner**: adds salted digests to the private ledger and keeps the
  salts. Controls which items exist.
- **Witness**: this public repository's workflow. Reads the ledger with a
  dedicated read-only token stored only in the `witness` environment.
- **Attestation authority**: this repository's own Actions identity, OIDC
  token and Sigstore signing path. Separate from the ledger token.
- **Timestamp authority (optional)**: an RFC 3161 service that signs the
  receipt digest with its own clock and key.
- **Reviewer**: anyone. Needs no credentials.

## Request identity

The workflow accepts exactly one input: `publication_event_id`
(1 to 64 characters: letters, digits, `.`, `_`, `-`). Ledger repository,
branch (`main`) and manifest path (`EVIDENCE_MANIFEST.json`) are fixed in
code. No expected commit, manifest digest or equivalent is accepted.

**Invariant: derive the commit; never receive the commit to be checked.**

## Observation procedure

1. Refuse unless running from `refs/heads/main`.
2. `GET /repos/{ledger}/git/ref/heads/main`; take `object.sha` as the
   observed ledger commit.
3. `GET /repos/{ledger}/contents/EVIDENCE_MANIFEST.json?ref={commit}` (raw).
4. Validate the manifest against the allow-list policy
   (`scripts/manifest_policy.py`): exact field set (V2: items hold only `id`
   and `salted_sha256`), opaque sequential IDs, hex digests, canonical bytes,
   no duplicates.
5. Write `witness-receipt.json` (compact canonical JSON) with the derived
   commit, manifest digest, sequence, item count, previous-manifest digest,
   SHA-256 of the raw ref response and headers, and run identity.
   Item count, sequence and run time are public by design.
6. Attest the receipt unchanged. Bind the Sigstore bundle to the exact
   receipt digest in `witness-attestation-transparency.json`.
7. Optionally obtain and verify an RFC 3161 token over the receipt digest
   (`witness-receipt.tsr`, recorded in `witness-time-anchor.json`).
8. Publish everything as a release named
   `witness-<event>-run<run id>-a<attempt>`.

Raw GitHub responses are never written to artifacts. Only their digests are.

## Classifications

- `REMOTE_HASH_CONFIRMED_WITNESS`: the witness derived the ledger commit and
  read a policy-valid manifest at it.
- `PUBLIC_SIGSTORE_TRANSPARENCY_ANCHORED`: the exact receipt was attested
  and the bundle carries a public transparency-log entry.
- `EXTERNAL_TIME_ANCHORED_STRONG`: an RFC 3161 token over the exact receipt
  digest verified against the configured authority's CA, matching the
  query's nonce. Awarded only by `scripts/time_anchor.py`, never from
  GitHub, OIDC, Sigstore or Rekor time.

v1.0's Registrar cross-verification states are not used here: the ledger is
append-only and checked by manifest chaining instead.

## Ledger chaining

Each manifest records the SHA-256 of the manifest it replaced and a sequence
number one higher. A later manifest's items must begin with every earlier
item unchanged. `scripts/verify.py chain` checks this across releases.

## Fail-closed rules

Missing token, API error, unexpected ref, non-hex object ID, any manifest
policy violation, receipt/manifest mismatch, attestation subject mismatch or
missing transparency entry stops the run. A failed or unconfigured time
anchor is recorded as such and never awards the strong state; it does not
remove states already earned.

## Hash construction (frozen with schema EVIDENCE_MANIFEST_V2)

`salted_sha256 = SHA-256( "EVIDENCE_LEDGER_V1" || 0x00 || id || 0x00 || salt ||
file_bytes )`, where `id` is the ASCII item ID (`EV-` and six digits), `salt` is
exactly 32 random bytes and `file_bytes` is the file as stored. The sequence
number, item count and run time are public. Sizes and source commits are not in
the manifest.

## What a reviewer can and cannot conclude

Can: a disclosed file matches a salted digest in a manifest that this
workflow's code observed in the private ledger's main branch, and that the
receipt for that observation was publicly logged by the logged time. Across
the releases that remain published, ledger manifests were only appended to.

Cannot: that the data is correct or complete or who authored it; anything
before the first witness run (chronology starts there; git commit dates in
the ledger are author-controlled and are not evidence of time); that the
ledger repository itself was untampered, since an outsider cannot read it and
sees only the manifest bytes and their digest; independence from the ledger
owner, who controls the ledger, this repository, the token and when each run
is dispatched; or the contents of releases the owner later deletes (enable
immutable releases to reduce that risk).

## Operating rule

Dispatch one run at a time. GitHub keeps only one pending run per concurrency
group and cancels older pending ones.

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
   (`scripts/manifest_policy.py`): exact field set, opaque sequential IDs,
   hex digests, canonical bytes, no duplicates.
5. Write `witness-receipt.json` (compact canonical JSON) with the derived
   commit, manifest digest, sequence, item count, previous-manifest digest,
   SHA-256 of the raw ref response and headers, and run identity.
6. Attest the receipt unchanged. Bind the Sigstore bundle to the exact
   receipt digest in `witness-attestation-transparency.json`.
7. Optionally obtain and verify an RFC 3161 token over the receipt digest
   (`witness-receipt.tsr`, recorded in `witness-time-anchor.json`).
8. Publish everything as a release named
   `witness-<event>-run<run id>`.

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

## What a reviewer can and cannot conclude

Can: a disclosed file existed exactly as shown by the logged time; the
ledger was read blind by this workflow at a named commit; ledger history was
only appended to between published releases.

Cannot: that the data is correct or complete; anything before the first
witness run; independence from the ledger owner, who controls the ledger,
this repository and the token.

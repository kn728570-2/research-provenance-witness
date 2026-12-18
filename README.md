# Research Provenance Witness

A public GitHub Actions witness that lets outside reviewers check the
provenance and chain of custody of research evidence kept in private
repositories, without those repositories being made public.

**What it proves.** A file the researcher discloses to you matches a salted
digest that was in a manifest this workflow observed, and that observation
was publicly logged by a given time. Across the releases that remain
published, the manifest was only ever appended to.

**What it does not prove.** That the file's contents are correct, that an
experiment was real, that nothing was left out, or who made the file. The
researcher controls the ledger, this repository, the token and the moment of
each run, so nothing here is independent of them. Nothing is established
about the time before the first witness run; git commit dates are
author-controlled and are not evidence of time. Provenance is not validity.

**What is public.** Each release publishes the manifest: opaque item IDs and
salted digests, the sequence number and the previous manifest's digest. The
release notes and receipt also show the item count, the sequence, the ledger
commit SHA and the time of the run. File sizes, source commits, paths and
labels are not published. The publication event ID appears in the release tag
and title, so keep it neutral (a date or counter).

## How it works

1. Evidence files are hashed privately as
   `sha256("EVIDENCE_LEDGER_V1" 0x00 || id 0x00 || salt || file)` with a
   fresh 32-byte random salt per file. Only the salted digest and an opaque ID
   go into `EVIDENCE_MANIFEST.json` in a private ledger repository, with the
   sequence number and chain digest. No sizes, paths, names or descriptions.
2. This workflow is dispatched (one run at a time) with one input, a publication event ID. It
   reads the ledger branch head through GitHub's API, derives the commit
   itself, and fetches the manifest at exactly that commit. It is never told
   which commit or manifest to expect.
3. It writes a receipt holding the derived commit and the manifest's digest,
   and attests that exact receipt with GitHub artifact attestations. The
   public Sigstore instance and transparency log are used only when this
   repository is public, so it must be public before the first run.
4. Optionally it gets an RFC 3161 timestamp token for the receipt digest from
   an independent timestamp authority (DigiCert, see `config/tsa.json`).
5. The receipt, manifest, Sigstore bundle and sidecars are published as a
   GitHub release, so they do not expire.

Reviewers: see [VERIFY.md](VERIFY.md). Protocol: [PROTOCOL.md](PROTOCOL.md).
Owner setup and token safety: [SECURITY.md](SECURITY.md).

## Lineage

Adapted from an earlier v1.0 witness (September 2026), keeping its rule: **derive the commit;
never receive the commit to be checked.** Changes in v1.1: a hash-only
ledger instead of a research repo, raw GitHub responses kept private,
dispatch inputs passed only through environment variables, actions pinned to
commit SHAs, permanent releases, no redirect-following with the token, a
manifest of IDs and salted digests only (schema `EVIDENCE_MANIFEST_V2`), and an
optional RFC 3161 anchor.

## Status

Run live since 2026-12-18. The RFC 3161 anchor was enabled after the first two
runs, so their releases record it as `NOT_CONFIGURED`. The automated tests use
a throwaway local timestamp authority.

Run the tests with `python3 tests/run_all.py` (Python 3.10+, openssl).

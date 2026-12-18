# Research Provenance Witness

A public GitHub Actions witness that lets outside reviewers check the
provenance and chain of custody of research evidence kept in private
repositories, without those repositories being made public.

**What it proves.** A file the researcher discloses to you existed, byte for
byte, no later than a publicly logged time, and the ledger that lists it was
only ever added to.

**What it does not prove.** That the file's contents are correct, that an
experiment was real, or that nothing was left out. Provenance is not
validity.

## How it works

1. Evidence files are hashed privately as `sha256(salt || file)` with a
   fresh 32-byte random salt per file. Only the salted digest, its size, an
   opaque ID and the private source commit go into `EVIDENCE_MANIFEST.json`
   in a private ledger repository. No paths, names or descriptions.
2. This workflow is dispatched with one input, a publication event ID. It
   reads the ledger branch head through GitHub's API, derives the commit
   itself, and fetches the manifest at exactly that commit. It is never told
   which commit or manifest to expect.
3. It writes a receipt holding the derived commit and the manifest's digest,
   and attests that exact receipt with GitHub artifact attestations
   (Sigstore public-good instance, public transparency log).
4. Optionally it gets an RFC 3161 timestamp token for the receipt digest from
   an independent timestamp authority (off until a service is chosen).
5. The receipt, manifest, Sigstore bundle and sidecars are published as a
   GitHub release, so they do not expire.

Reviewers: see [VERIFY.md](VERIFY.md). Protocol: [PROTOCOL.md](PROTOCOL.md).
Owner setup and token safety: [SECURITY.md](SECURITY.md).

## Lineage

Adapted from the v1.0 witness at `kn728570/rca-provenance-witness`
(commit `41a19b5`, Sept 22, 2026), keeping its rule: **derive the commit;
never receive the commit to be checked.** Changes in v1.1: a hash-only
ledger instead of a research repo, raw GitHub responses kept private,
dispatch inputs passed only through environment variables, actions pinned to
commit SHAs, permanent releases, and an optional RFC 3161 anchor.

## Status

Built and tested offline on 2026-12-18. Not yet run live. The RFC 3161 path
is tested only against a throwaway local timestamp authority.

Run the tests with `python3 tests/run_all.py` (Python 3.10+, openssl).

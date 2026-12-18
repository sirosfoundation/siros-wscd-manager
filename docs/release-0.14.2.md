# The 0.14.2 GitHub Packages replacement and release integrity

## Incident and current artifact

The first `org.siros:siros-wscd-manager:0.14.2` AAR uploaded to GitHub
Packages came from `de867959`, before the tagged source at `f965ebf3` gained
`FfiWscdConfig.softkey_keys_file`. The stale version was deleted on
2026-11-23 and run 43769468953 republished the canonical build. This was an
in-place replacement, so Gradle clients with a warm cache must refresh the
module (or evict its cached `0.14.2` files).

On 2026-12-18 the registry artifact and the release asset were downloaded
again and compared byte-for-byte. They are identical, so the currently
published GitHub Packages artifact is the canonical one; no second
replacement is needed.

| Artifact | SHA-256 (both GitHub Packages and release asset) |
|---|---|
| AAR | `67e073c2695404c24e91fc0592062bf3031cb6713623c2db4fc2ccaabbb38c7e` |
| POM | `0ba91766340ea5c1f660231ddf697b8bc707285eda15ce9d1ed21e2266dbc3fa` |

## Prevention

The release workflow no longer treats every failed Maven deploy as a
successful skip. Only an existing-version/conflict response enters the
verification path, which downloads both remote files and compares their
SHA-256 digests with the files just built. A mismatch, a missing artifact, an
authentication failure, and any non-conflict deploy error all fail the
release loudly. `.github/scripts/verify_github_package.py` is the single
implementation and `tests/test_release_artifact_verification.py` guards the
mismatch and multi-artifact cases.

## Maven Central backfill

At the same verification time, Maven Central still returned 404 for 0.14.2.
An attempted re-run of historical run 43769468953 was refused by GitHub
("its workflow file may be broken"), so this change cannot truthfully record
the Central backfill as complete. Publishing that historical version still
requires an authorized Central release action; the fixed checksum gate
prevents the GitHub Packages half of the incident from recurring silently.

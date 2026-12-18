#!/usr/bin/env python3
"""Fail unless GitHub Packages serves exactly the artifacts just built."""

import argparse
import base64
import hashlib
import os
import sys
import urllib.error
import urllib.request


def remote_sha256(url: str, actor: str, token: str) -> str:
    credentials = base64.b64encode(f"{actor}:{token}".encode()).decode("ascii")
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Basic {credentials}",
            "Accept": "application/octet-stream",
            "User-Agent": "siros-wscd-manager-release-verifier",
        },
    )
    digest = hashlib.sha256()
    with urllib.request.urlopen(request, timeout=60) as response:
        for chunk in iter(lambda: response.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def local_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as artifact:
        for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(repository: str, version: str, actor: str, token: str, artifacts: list[str]) -> None:
    base = (
        f"https://maven.pkg.github.com/{repository}/org/siros/"
        f"siros-wscd-manager/{version}"
    )
    for path in artifacts:
        extension = os.path.splitext(path)[1]
        if extension not in (".aar", ".pom"):
            raise ValueError(f"unsupported release artifact type: {path}")
        name = f"siros-wscd-manager-{version}{extension}"
        expected = local_sha256(path)
        actual = remote_sha256(f"{base}/{name}", actor, token)
        if actual != expected:
            raise ValueError(
                f"GitHub Packages {name} is stale: remote sha256={actual}, "
                f"built sha256={expected}. Delete the incorrect registry version "
                "before retrying; never treat a checksum mismatch as a successful deploy."
            )
        print(f"Verified GitHub Packages {name}: sha256={actual}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--actor", required=True)
    parser.add_argument("artifacts", nargs="+")
    args = parser.parse_args()
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        parser.error("GITHUB_TOKEN is required")
    try:
        verify(args.repository, args.version, args.actor, token, args.artifacts)
    except (OSError, ValueError, urllib.error.URLError) as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

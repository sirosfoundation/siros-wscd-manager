import hashlib
import importlib.util
import os
import pathlib
import tempfile
import unittest
from unittest import mock


SCRIPT = (
    pathlib.Path(__file__).parents[1]
    / ".github"
    / "scripts"
    / "verify_github_package.py"
)
SPEC = importlib.util.spec_from_file_location("verify_github_package", SCRIPT)
verifier = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(verifier)


class ReleaseArtifactVerificationTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.previous_directory = os.getcwd()
        os.chdir(self.temporary.name)
        pathlib.Path("target").mkdir()
        pathlib.Path("target/siros_wscd_manager-0.14.2.aar").write_bytes(b"canonical aar")
        pathlib.Path("target/siros-wscd-manager-0.14.2.pom").write_bytes(b"canonical pom")

    def tearDown(self):
        os.chdir(self.previous_directory)
        self.temporary.cleanup()

    def test_matching_remote_artifacts_are_accepted(self):
        with mock.patch.object(
            verifier,
            "remote_sha256",
            side_effect=[
                hashlib.sha256(b"canonical aar").hexdigest(),
                hashlib.sha256(b"canonical pom").hexdigest(),
            ],
        ) as remote:
            verifier.verify(
                "sirosfoundation/siros-wscd-manager",
                "0.14.2",
                "release-bot",
                "token",
                ["aar", "pom"],
            )
        self.assertEqual(remote.call_count, 2)
        self.assertIn("/org/siros/siros-wscd-manager/0.14.2/", remote.call_args.args[0])

    def test_stale_remote_artifact_is_a_loud_failure(self):
        with mock.patch.object(verifier, "remote_sha256", return_value="0" * 64):
            with self.assertRaisesRegex(ValueError, "is stale"):
                verifier.verify(
                    "sirosfoundation/siros-wscd-manager",
                    "0.14.2",
                    "release-bot",
                    "token",
                    ["aar"],
                )

    def test_all_artifacts_must_match_not_only_the_aar(self):
        with mock.patch.object(
            verifier,
            "remote_sha256",
            side_effect=[hashlib.sha256(b"canonical aar").hexdigest(), "0" * 64],
        ) as remote:
            with self.assertRaisesRegex(ValueError, r"0\.14\.2\.pom is stale"):
                verifier.verify(
                    "sirosfoundation/siros-wscd-manager",
                    "0.14.2",
                    "release-bot",
                    "token",
                    ["aar", "pom"],
                )
        self.assertEqual(remote.call_count, 2)

    def test_paths_and_versions_cannot_be_injected(self):
        for version in ["../../etc/passwd", "/tmp/stale", "0.14.2/other"]:
            with self.assertRaisesRegex(ValueError, "invalid package version"):
                verifier.verify(
                    "sirosfoundation/siros-wscd-manager",
                    version,
                    "release-bot",
                    "token",
                    ["aar"],
                )
        with self.assertRaisesRegex(ValueError, "unsupported release artifact type"):
            verifier.verify(
                "sirosfoundation/siros-wscd-manager",
                "0.14.2",
                "release-bot",
                "token",
                ["../../etc/passwd"],
            )


if __name__ == "__main__":
    unittest.main()

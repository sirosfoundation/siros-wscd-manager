import hashlib
import importlib.util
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
    def test_matching_remote_artifacts_are_accepted(self):
        with tempfile.NamedTemporaryFile(suffix=".aar") as artifact:
            artifact.write(b"canonical tagged build")
            artifact.flush()
            expected = hashlib.sha256(b"canonical tagged build").hexdigest()
            with mock.patch.object(verifier, "remote_sha256", return_value=expected) as remote:
                verifier.verify(
                    "sirosfoundation/siros-wscd-manager",
                    "0.14.2",
                    "release-bot",
                    "token",
                    [artifact.name],
                )
            remote.assert_called_once()
            self.assertIn("/org/siros/siros-wscd-manager/0.14.2/", remote.call_args.args[0])

    def test_stale_remote_artifact_is_a_loud_failure(self):
        with tempfile.NamedTemporaryFile(suffix=".aar") as artifact:
            artifact.write(b"canonical tagged build")
            artifact.flush()
            with mock.patch.object(verifier, "remote_sha256", return_value="0" * 64):
                with self.assertRaisesRegex(ValueError, "is stale"):
                    verifier.verify(
                        "sirosfoundation/siros-wscd-manager",
                        "0.14.2",
                        "release-bot",
                        "token",
                        [artifact.name],
                    )

    def test_all_artifacts_must_match_not_only_the_aar(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for name, content in [("artifact.aar", b"aar"), ("artifact.pom", b"pom")]:
                path = pathlib.Path(directory, name)
                path.write_bytes(content)
                paths.append(str(path))
            with mock.patch.object(
                verifier,
                "remote_sha256",
                side_effect=[hashlib.sha256(b"aar").hexdigest(), "0" * 64],
            ) as remote:
                with self.assertRaisesRegex(ValueError, r"siros-wscd-manager-0\.14\.2\.pom is stale"):
                    verifier.verify(
                        "sirosfoundation/siros-wscd-manager",
                        "0.14.2",
                        "release-bot",
                        "token",
                        paths,
                    )
            self.assertEqual(remote.call_count, 2)


if __name__ == "__main__":
    unittest.main()

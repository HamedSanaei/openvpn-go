"""Unit tests for release tag-to-commit verification and release workflow invariants."""

from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

from check_release_files import SEMVER_RE, validate_semver
from verify_release_tag import gh_api_fetch, verify_tag_commit


COMMIT = "a" * 40
RELEASE_TAG = "v0.3.0"


class ReleaseTagVerificationTest(unittest.TestCase):
    REPO = "HamedSanaei/openvpn-go"
    OTHER_COMMIT = "c" * 40
    TAG_OBJ_1 = "1" * 40
    TAG_OBJ_2 = "2" * 40

    def _mock_fetch(self, routes):
        def fetch(endpoint):
            if endpoint not in routes:
                raise ValueError(f"GitHub API request {endpoint!r} failed (exit 1): HTTP 404 Not Found")
            value = routes[endpoint]
            if isinstance(value, Exception):
                raise value
            return value
        return fetch

    def test_lightweight_tag_matches_and_mismatches(self):
        ref_ep = f"repos/{self.REPO}/git/ref/tags/{RELEASE_TAG}"
        resolved = verify_tag_commit(
            self.REPO,
            RELEASE_TAG,
            COMMIT,
            fetch_json=self._mock_fetch({
                ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "commit", "sha": COMMIT}},
            }),
        )
        self.assertEqual(resolved, COMMIT)

        with self.assertRaisesRegex(ValueError, "resolves to commit"):
            verify_tag_commit(
                self.REPO,
                RELEASE_TAG,
                COMMIT,
                fetch_json=self._mock_fetch({
                    ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "commit", "sha": self.OTHER_COMMIT}},
                }),
            )

    def test_annotated_and_nested_tags(self):
        ref_ep = f"repos/{self.REPO}/git/ref/tags/{RELEASE_TAG}"
        tag1_ep = f"repos/{self.REPO}/git/tags/{self.TAG_OBJ_1}"
        tag2_ep = f"repos/{self.REPO}/git/tags/{self.TAG_OBJ_2}"

        resolved = verify_tag_commit(
            self.REPO,
            RELEASE_TAG,
            COMMIT,
            fetch_json=self._mock_fetch({
                ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                tag1_ep: {"sha": self.TAG_OBJ_1, "object": {"type": "commit", "sha": COMMIT}},
            }),
        )
        self.assertEqual(resolved, COMMIT)

        # Treating the annotated tag object SHA as the expected commit SHA must fail closed.
        with self.assertRaisesRegex(ValueError, "resolves to commit"):
            verify_tag_commit(
                self.REPO,
                RELEASE_TAG,
                self.TAG_OBJ_1,
                fetch_json=self._mock_fetch({
                    ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                    tag1_ep: {"sha": self.TAG_OBJ_1, "object": {"type": "commit", "sha": COMMIT}},
                }),
            )

        # Annotated tag pointing to a different commit must fail closed.
        with self.assertRaisesRegex(ValueError, "resolves to commit"):
            verify_tag_commit(
                self.REPO,
                RELEASE_TAG,
                COMMIT,
                fetch_json=self._mock_fetch({
                    ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                    tag1_ep: {"sha": self.TAG_OBJ_1, "object": {"type": "commit", "sha": self.OTHER_COMMIT}},
                }),
            )

        # Nested annotated tag (tag1 -> tag2 -> commit) dereferences cleanly.
        nested = verify_tag_commit(
            self.REPO,
            RELEASE_TAG,
            COMMIT,
            fetch_json=self._mock_fetch({
                ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                tag1_ep: {"sha": self.TAG_OBJ_1, "object": {"type": "tag", "sha": self.TAG_OBJ_2}},
                tag2_ep: {"sha": self.TAG_OBJ_2, "object": {"type": "commit", "sha": COMMIT}},
            }),
        )
        self.assertEqual(nested, COMMIT)

        # Annotated tag targeting tree or blob must fail closed.
        for bad_type in ("tree", "blob"):
            with self.subTest(target_type=bad_type), self.assertRaisesRegex(ValueError, "unsupported git object type"):
                verify_tag_commit(
                    self.REPO,
                    RELEASE_TAG,
                    COMMIT,
                    fetch_json=self._mock_fetch({
                        ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                        tag1_ep: {"sha": self.TAG_OBJ_1, "object": {"type": bad_type, "sha": COMMIT}},
                    }),
                )

    def test_tag_verification_failure_modes(self):
        ref_ep = f"repos/{self.REPO}/git/ref/tags/{RELEASE_TAG}"
        tag1_ep = f"repos/{self.REPO}/git/tags/{self.TAG_OBJ_1}"
        tag2_ep = f"repos/{self.REPO}/git/tags/{self.TAG_OBJ_2}"

        # Missing tag ref (404).
        with self.assertRaisesRegex(ValueError, "404"):
            verify_tag_commit(self.REPO, RELEASE_TAG, COMMIT, fetch_json=self._mock_fetch({}))

        # Invalid caller arguments fail before querying GitHub API.
        for bad_args in (
            ("not-a-repo", RELEASE_TAG, COMMIT),
            (self.REPO, "v1.2.3-01", COMMIT),
            (self.REPO, "v1.2.3+build.1", COMMIT),
            (self.REPO, RELEASE_TAG, "short"),
        ):
            with self.subTest(bad_args=bad_args), self.assertRaises(ValueError):
                verify_tag_commit(*bad_args, fetch_json=self._mock_fetch({}))

        # Prefix-match array response (exact tag missing) or malformed ref object => fail.
        for payload in (
            [{"ref": f"refs/tags/{RELEASE_TAG}-rc.1", "object": {"type": "commit", "sha": COMMIT}}],
            {"ref": "refs/tags/v0.3.1", "object": {"type": "commit", "sha": COMMIT}},
            {"ref": f"refs/tags/{RELEASE_TAG}"},
            {"ref": f"refs/tags/{RELEASE_TAG}", "object": None},
            {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"sha": COMMIT}},
            {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "commit"}},
            {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "commit", "sha": ""}},
            {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "commit", "sha": "not-a-sha"}},
            {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tree", "sha": COMMIT}},
            {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "blob", "sha": COMMIT}},
        ):
            with self.subTest(ref_payload=payload), self.assertRaises(ValueError):
                verify_tag_commit(self.REPO, RELEASE_TAG, COMMIT, fetch_json=self._mock_fetch({ref_ep: payload}))

        # Invalid annotated tag object payloads.
        for bad_tag_obj in (
            None,
            [],
            {},
            {"sha": self.TAG_OBJ_2, "object": {"type": "commit", "sha": COMMIT}},
            {"sha": self.TAG_OBJ_1, "object": None},
            {"sha": self.TAG_OBJ_1, "object": {"type": "commit"}},
            {"sha": self.TAG_OBJ_1, "object": {"sha": COMMIT}},
        ):
            with self.subTest(tag_payload=bad_tag_obj), self.assertRaises(ValueError):
                verify_tag_commit(
                    self.REPO,
                    RELEASE_TAG,
                    COMMIT,
                    fetch_json=self._mock_fetch({
                        ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                        tag1_ep: bad_tag_obj,
                    }),
                )

        # Cyclic nested tag objects (self-loop and 2-node cycle).
        with self.assertRaisesRegex(ValueError, "cyclic annotated tag"):
            verify_tag_commit(
                self.REPO,
                RELEASE_TAG,
                COMMIT,
                fetch_json=self._mock_fetch({
                    ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                    tag1_ep: {"sha": self.TAG_OBJ_1, "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                }),
            )
        with self.assertRaisesRegex(ValueError, "cyclic annotated tag"):
            verify_tag_commit(
                self.REPO,
                RELEASE_TAG,
                COMMIT,
                fetch_json=self._mock_fetch({
                    ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                    tag1_ep: {"sha": self.TAG_OBJ_1, "object": {"type": "tag", "sha": self.TAG_OBJ_2}},
                    tag2_ep: {"sha": self.TAG_OBJ_2, "object": {"type": "tag", "sha": self.TAG_OBJ_1}},
                }),
            )

        # Excessive nesting (> max_depth).
        chain_routes = {
            ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "tag", "sha": f"{0:040x}"}},
        }
        for i in range(9):
            cur = f"{i:040x}"
            nxt = f"{i + 1:040x}"
            chain_routes[f"repos/{self.REPO}/git/tags/{cur}"] = {
                "sha": cur,
                "object": {"type": "tag", "sha": nxt},
            }
        chain_routes[f"repos/{self.REPO}/git/tags/{9:040x}"] = {
            "sha": f"{9:040x}",
            "object": {"type": "commit", "sha": COMMIT},
        }
        with self.assertRaisesRegex(ValueError, "nesting exceeds limit"):
            verify_tag_commit(self.REPO, RELEASE_TAG, COMMIT, fetch_json=self._mock_fetch(chain_routes))

        # Invalid JSON and non-zero exit from gh_api_fetch (mocked subprocess, no real network call).
        with mock.patch("verify_release_tag.subprocess.run") as run_mock:
            run_mock.return_value = subprocess.CompletedProcess(["gh", "api", ref_ep], 0, stdout="{not-json", stderr="")
            with self.assertRaisesRegex(ValueError, "invalid JSON"):
                gh_api_fetch(ref_ep)
            run_mock.return_value = subprocess.CompletedProcess(["gh", "api", ref_ep], 1, stdout="", stderr="HTTP 404")
            with self.assertRaisesRegex(ValueError, "failed"):
                gh_api_fetch(ref_ep)

    def test_semver_parity_across_tag_and_build_validators(self):
        build_script = (Path(__file__).resolve().parent / "build-release.sh").read_text(encoding="utf-8")
        self.assertIn(
            r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
            r"(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$",
            build_script,
        )
        for tag in ("v1.2.3", "v0.3.0", "v1.2.3-rc.1", "v0.3.0-beta.1", "v1.2.3-0", "v1.2.3-0a", "v1.2.3-alpha.0"):
            with self.subTest(valid_tag=tag):
                self.assertIsNotNone(SEMVER_RE.fullmatch(tag))
                self.assertEqual(validate_semver(tag), tag)
        for tag in ("1.2.3", "v1.2", "v01.2.3", "v1.2.3-01", "v1.2.3-alpha.01", "v1.2.3+build.1", "v1.2.3-", "v1.2.3-alpha..1"):
            with self.subTest(invalid_tag=tag):
                self.assertIsNone(SEMVER_RE.fullmatch(tag))
                with self.assertRaises(ValueError):
                    validate_semver(tag)

    def test_tag_moved_between_prepare_and_publish_and_workflow_invariants(self):
        ref_ep = f"repos/{self.REPO}/git/ref/tags/{RELEASE_TAG}"
        state = {"sha": COMMIT}

        def dynamic_fetch(endpoint):
            self.assertEqual(endpoint, ref_ep)
            return {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "commit", "sha": state["sha"]}}

        # Checkpoint A (prepare): tag points to candidate commit A => passes.
        self.assertEqual(verify_tag_commit(self.REPO, RELEASE_TAG, COMMIT, fetch_json=dynamic_fetch), COMMIT)

        # Tag is force-updated to commit B before publish.
        state["sha"] = self.OTHER_COMMIT

        # Checkpoints B & C (publish): same candidate commit A => fails closed.
        with self.assertRaisesRegex(ValueError, f"resolves to commit {self.OTHER_COMMIT}, expected {COMMIT}"):
            verify_tag_commit(self.REPO, RELEASE_TAG, COMMIT, fetch_json=dynamic_fetch)

        # Verify release.yml enforces automated security without manual reviewer gates.
        workflow = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertEqual(workflow.count("tools/verify_release_tag.py"), 3)
        self.assertEqual(workflow.count('--commit "$GITHUB_SHA"'), 3)
        self.assertEqual(workflow.count("gh release create"), 1)
        self.assertIn("group: openvpn-go-release-publication", workflow)
        self.assertIn("cancel-in-progress: false", workflow)
        for forbidden in (
            "beta-release",
            "release_approvals.py",
            "RELEASE_APPROVALS.json",
            "BETA_SECURITY_REVIEWER_ID",
            "BETA_PROVENANCE_REVIEWER_ID",
            "deployment-branch-policies",
            "issues/3/comments",
            "v0.1.0-beta",
        ):
            self.assertNotIn(forbidden, workflow)

        # Verify CLI --help succeeds cleanly.
        script = Path(__file__).resolve().parent / "verify_release_tag.py"
        help_res = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True)
        self.assertEqual(help_res.returncode, 0, help_res.stderr)


if __name__ == "__main__":
    unittest.main()

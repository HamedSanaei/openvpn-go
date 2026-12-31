import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

from check_release_files import check_candidate, validate_semver
from release_approvals import SEMVER_TAG, check_approvals
from verify_release_tag import gh_api_fetch, verify_tag_commit


COMMIT = "a" * 40
MANIFEST = "b" * 64
RELEASE_TAG = "v0.3.0"
REVIEWERS = {"security": 101, "provenance": 102}
TAG_POLICIES = {
    "total_count": 1,
    "branch_policies": [{"id": 1, "name": "v*", "type": "tag"}],
}
PROTECTED = {
    "name": "beta-release",
    "can_admins_bypass": False,
    "deployment_branch_policy": {
        "protected_branches": False,
        "custom_branch_policies": True,
    },
    "protection_rules": [{
        "type": "required_reviewers",
        "prevent_self_review": True,
        "reviewers": [{"type": "User", "reviewer": {"id": user_id}} for user_id in REVIEWERS.values()],
    }],
}


def comment(role, sequence=1, decision="approve", commit=COMMIT, manifest=MANIFEST):
    date = f"2026-11-26T10:00:{sequence:02d}Z"
    return {
        "id": sequence,
        "body": f"openvpn-go {decision} {role} {commit} {manifest}",
        "user": {"type": "User", "login": f"{role}-reviewer", "id": REVIEWERS[role]},
        "created_at": date,
        "updated_at": date,
        "html_url": f"https://example.test/issue#comment-{sequence}",
    }


class ReleaseFilesTest(unittest.TestCase):
    def test_exact_reviewed_files(self):
        with TemporaryDirectory() as name:
            root = Path(name)
            assets = [f"openvpn-go-v0.1.0-beta-{target}.tar.gz" for target in
                      ("darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64")]
            assets.append("sbom.spdx.json")
            for item in assets:
                (root / item).write_bytes(item.encode())
            lines = [f"{hashlib.sha256(item.encode()).hexdigest()}  {item}\n" for item in assets]
            manifest = root / "SHA256SUMS"
            manifest.write_bytes("".join(lines).encode())
            check_candidate(root)
            extra = root / "unexpected.tar.gz"
            extra.touch()
            with self.assertRaises(ValueError):
                check_candidate(root)
            extra.unlink()
            for bad in (lines[:-1], lines[1:], lines + lines[:1], lines[::-1]):
                manifest.write_bytes("".join(bad).encode())
                with self.assertRaises(ValueError):
                    check_candidate(root)
            candidate = root / assets[0]
            manifest.write_bytes("".join(lines).encode())
            candidate.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                check_candidate(root)
            candidate.unlink()
            with self.assertRaises(ValueError):
                check_candidate(root)


class ReleaseApprovalTest(unittest.TestCase):
    def verify(
        self,
        comments,
        environment=PROTECTED,
        actor_id=7,
        actor="release-operator",
        release_tag=RELEASE_TAG,
        policies=TAG_POLICIES,
    ):
        return check_approvals(
            environment,
            comments,
            REVIEWERS,
            actor_id,
            actor,
            COMMIT,
            MANIFEST,
            release_tag=release_tag,
            deployment_branch_policies=policies,
        )

    def test_both_approvals_bind_candidate(self):
        evidence = self.verify([comment("security"), comment("provenance", 2)])
        self.assertEqual(evidence["release_tag"], RELEASE_TAG)
        self.assertEqual(evidence["commit"], COMMIT)
        self.assertEqual(evidence["sha256sums_sha256"], MANIFEST)
        self.assertEqual(evidence["approvals"]["provenance"]["reviewer_id"], REVIEWERS["provenance"])

    def test_paginated_and_exact_tag_policies(self):
        security, provenance = comment("security"), comment("provenance", 2)
        paginated = [
            {"total_count": 2, "branch_policies": [{"id": 1, "name": "v0.2.*", "type": "tag"}]},
            {"total_count": 2, "branch_policies": [{"id": 2, "name": "v0.3.0", "type": "tag"}]},
        ]
        evidence = self.verify([security, provenance], policies=paginated, release_tag="v0.3.0")
        self.assertEqual(evidence["release_tag"], "v0.3.0")
        with self.assertRaisesRegex(ValueError, "do not authorize release tag"):
            self.verify([security, provenance], policies=paginated, release_tag="v0.3.1")

    def test_missing_stale_or_revoked_approval(self):
        security = comment("security")
        for comments in (
            [security],
            [security, comment("provenance", 2, commit="c" * 40)],
            [security, comment("provenance", 2, manifest="d" * 64)],
            [comment("provenance", 3, "revoke"), security, comment("provenance", 2)],
        ):
            with self.subTest(comments=comments), self.assertRaisesRegex(ValueError, "missing current"):
                self.verify(comments)

    def test_wrong_reviewer_edited_comment_or_self_approval(self):
        security, provenance = comment("security"), comment("provenance", 2)
        wrong = {**security, "user": provenance["user"]}
        edited = {**security, "updated_at": provenance["created_at"]}
        for altered in (wrong, edited):
            with self.subTest(comment=altered), self.assertRaisesRegex(ValueError, "missing current"):
                self.verify([altered, provenance])
        with self.assertRaisesRegex(ValueError, "independent reviewer IDs"):
            self.verify([security, provenance], actor_id=REVIEWERS["security"])
        with self.assertRaisesRegex(ValueError, "missing current"):
            self.verify([security, provenance], actor="security-reviewer")

    def test_unprotected_environment_fails_closed(self):
        security, provenance = comment("security"), comment("provenance", 2)
        self.assertTrue(self.verify([security, provenance]))

        disabled_self_review = copy.deepcopy(PROTECTED)
        disabled_self_review["protection_rules"][0]["prevent_self_review"] = False

        team_only = copy.deepcopy(PROTECTED)
        team_only["protection_rules"][0]["reviewers"][0]["type"] = "Team"

        missing_admin_bypass = copy.deepcopy(PROTECTED)
        del missing_admin_bypass["can_admins_bypass"]

        missing_branch_policy = copy.deepcopy(PROTECTED)
        del missing_branch_policy["deployment_branch_policy"]

        # Historical unrestricted environment with only required_reviewers must fail closed.
        reviewers_only = {
            "name": "beta-release",
            "protection_rules": copy.deepcopy(PROTECTED["protection_rules"]),
        }

        bad_environments = [
            {},
            {"name": "beta-release"},
            reviewers_only,
            disabled_self_review,
            team_only,
            # can_admins_bypass missing, null, true, or non-bool
            missing_admin_bypass,
            {**PROTECTED, "can_admins_bypass": None},
            {**PROTECTED, "can_admins_bypass": True},
            {**PROTECTED, "can_admins_bypass": 0},
            {**PROTECTED, "can_admins_bypass": "false"},
            # deployment_branch_policy missing, null, malformed, unrestricted, or protected_branches
            missing_branch_policy,
            {**PROTECTED, "deployment_branch_policy": None},
            {**PROTECTED, "deployment_branch_policy": []},
            {**PROTECTED, "deployment_branch_policy": "tag"},
            {**PROTECTED, "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": False}},
            {**PROTECTED, "deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False}},
            {**PROTECTED, "deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": True}},
            {**PROTECTED, "deployment_branch_policy": {"protected_branches": 0, "custom_branch_policies": 1}},
            {**PROTECTED, "deployment_branch_policy": {"custom_branch_policies": True}},
            # protection_rules or reviewers malformed/null
            {**PROTECTED, "protection_rules": None},
            {**PROTECTED, "protection_rules": "required_reviewers"},
            {**PROTECTED, "protection_rules": [{"type": "required_reviewers", "prevent_self_review": True, "reviewers": None}]},
        ]
        for environment in bad_environments:
            with self.subTest(environment=environment), self.assertRaises(ValueError):
                self.verify([security, provenance], environment=environment)

    def test_invalid_deployment_tag_policies_and_tags_fail_closed(self):
        security, provenance = comment("security"), comment("provenance", 2)

        bad_policies = [
            (None, "explicit custom tag deployment policies"),
            ({}, "explicit custom tag deployment policies"),
            ([], "explicit custom tag deployment policies"),
            ({"total_count": 0, "branch_policies": []}, "explicit custom tag deployment policies"),
            # Missing, truncated, boolean, negative, or inconsistent total_count.
            ({"branch_policies": [{"id": 1, "name": "v*", "type": "tag"}]}, "explicit custom tag deployment policies"),
            ({"total_count": 2, "branch_policies": [{"id": 1, "name": "v*", "type": "tag"}]}, "explicit custom tag deployment policies"),
            ({"total_count": True, "branch_policies": [{"id": 1, "name": "v*", "type": "tag"}]}, "explicit custom tag deployment policies"),
            ({"total_count": -1, "branch_policies": []}, "explicit custom tag deployment policies"),
            ([{"total_count": 2, "branch_policies": [{"id": 1, "name": "v*", "type": "tag"}]}], "explicit custom tag deployment policies"),
            ([
                {"total_count": 2, "branch_policies": [{"id": 1, "name": "v0.2.*", "type": "tag"}]},
                {"total_count": 3, "branch_policies": [{"id": 2, "name": "v0.3.0", "type": "tag"}]},
            ], "explicit custom tag deployment policies"),
            ([
                {"total_count": 1, "branch_policies": [{"id": 1, "name": "v*", "type": "tag"}]},
                {},
            ], "explicit custom tag deployment policies"),
            # Unwrapped raw list without GitHub API envelope.
            ([{"id": 1, "name": "v*", "type": "tag"}], "explicit custom tag deployment policies"),
            # Malformed policy entry.
            ({"total_count": 1, "branch_policies": ["not-a-dict"]}, "policy entry is malformed"),
            # Branch policy allows arbitrary branch deployments.
            ({"total_count": 1, "branch_policies": [{"id": 1, "name": "main", "type": "branch"}]}, "allow only tags"),
            # Mixing a tag policy with a branch policy still allows branches.
            ({"total_count": 2, "branch_policies": [{"id": 1, "name": "v*", "type": "tag"}, {"id": 2, "name": "main", "type": "branch"}]}, "allow only tags"),
            # Missing type or malformed pattern.
            ({"total_count": 1, "branch_policies": [{"id": 1, "name": "v*"}]}, "allow only tags"),
            ({"total_count": 1, "branch_policies": [{"id": 1, "name": "", "type": "tag"}]}, "pattern is malformed"),
            ({"total_count": 1, "branch_policies": [{"id": 1, "name": "v* bad", "type": "tag"}]}, "pattern is malformed"),
            # Overly broad wildcard allowing non-version tags.
            ({"total_count": 1, "branch_policies": [{"id": 1, "name": "*", "type": "tag"}]}, "too permissive"),
            # Tag pattern that does not authorize RELEASE_TAG (v0.3.0).
            ({"total_count": 1, "branch_policies": [{"id": 1, "name": "v0.2.*", "type": "tag"}]}, "do not authorize release tag"),
        ]
        for policies, pattern in bad_policies:
            with self.subTest(policies=policies), self.assertRaisesRegex(ValueError, pattern):
                self.verify([security, provenance], policies=policies)

        for good_tag in ("v1.2.3", "v0.3.0", "v1.2.3-rc.1", "v0.3.0-beta.1", "v1.2.3-0", "v1.2.3-0a", "v1.2.3-alpha.0"):
            with self.subTest(good_release_tag=good_tag):
                out = self.verify([security, provenance], release_tag=good_tag)
                self.assertEqual(out["release_tag"], good_tag)
        for bad_tag in (
            None,
            "",
            "main",
            "1.2.3",
            "v1.2",
            "v01.2.3",
            "v0.3.0;id",
            "v1.2.3-01",
            "v1.2.3-alpha.01",
            "v1.2.3+build.1",
            "v1.2.3-",
            "v1.2.3-alpha..1",
        ):
            with self.subTest(release_tag=bad_tag), self.assertRaises(ValueError):
                self.verify([security, provenance], release_tag=bad_tag)

    def test_semver_validators_consistent(self):
        build_script = (Path(__file__).resolve().parent / "build-release.sh").read_text(encoding="utf-8")
        self.assertIn(
            r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
            r"(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$",
            build_script,
        )
        valid = ("v1.2.3", "v0.3.0", "v1.2.3-rc.1", "v0.3.0-beta.1", "v1.2.3-0", "v1.2.3-0a", "v1.2.3-alpha.0")
        invalid = ("1.2.3", "v1.2", "v01.2.3", "v1.2.3-01", "v1.2.3-alpha.01", "v1.2.3+build.1", "v1.2.3-", "v1.2.3-alpha..1")
        for tag in valid:
            with self.subTest(valid_tag=tag):
                self.assertIsNotNone(SEMVER_TAG.fullmatch(tag))
                self.assertEqual(validate_semver(tag), tag)
        for tag in invalid:
            with self.subTest(invalid_tag=tag):
                self.assertIsNone(SEMVER_TAG.fullmatch(tag))
                with self.assertRaises(ValueError):
                    validate_semver(tag)

    def test_fail_closed_invalid_inputs_bots_and_historical_exceptions(self):
        security, provenance = comment("security"), comment("provenance", 2)

        # Invalid commit or manifest hash rejected before inspecting comments.
        with self.assertRaises(ValueError):
            check_approvals(
                PROTECTED, [security, provenance], REVIEWERS, 7, "op", "not-a-sha", MANIFEST,
                release_tag=RELEASE_TAG, deployment_branch_policies=TAG_POLICIES,
            )
        with self.assertRaises(ValueError):
            check_approvals(
                PROTECTED, [security, provenance], REVIEWERS, 7, "op", COMMIT, "short",
                release_tag=RELEASE_TAG, deployment_branch_policies=TAG_POLICIES,
            )

        # Non-positive, boolean or duplicate reviewer IDs rejected.
        for bad_reviewers in (
            {"security": -1, "provenance": 102},
            {"security": True, "provenance": 102},
            {"security": 101, "provenance": 101},
            {"security": 101},
        ):
            with self.subTest(reviewers=bad_reviewers), self.assertRaises(ValueError):
                check_approvals(
                    PROTECTED, [security, provenance], bad_reviewers, 7, "op", COMMIT, MANIFEST,
                    release_tag=RELEASE_TAG, deployment_branch_policies=TAG_POLICIES,
                )

        # Empty actor or non-positive actor_id rejected.
        with self.assertRaises(ValueError):
            check_approvals(
                PROTECTED, [security, provenance], REVIEWERS, 0, "op", COMMIT, MANIFEST,
                release_tag=RELEASE_TAG, deployment_branch_policies=TAG_POLICIES,
            )
        with self.assertRaises(ValueError):
            check_approvals(
                PROTECTED, [security, provenance], REVIEWERS, 7, "   ", COMMIT, MANIFEST,
                release_tag=RELEASE_TAG, deployment_branch_policies=TAG_POLICIES,
            )

        # Bot user, missing timestamp, extra prose, malformed metadata or historical exception text rejected.
        bot_sec = copy.deepcopy(security)
        bot_sec["user"]["type"] = "Bot"
        empty_ts = {**security, "created_at": "", "updated_at": ""}
        prose = {**security, "body": security["body"] + "\nMaintainer one-time exception"}
        bad_user = {**security, "user": "not-a-dict"}
        bad_body = {**security, "body": 123}
        bool_id = {**security, "id": True}
        missing_url = {**security, "html_url": ""}
        case_self = copy.deepcopy(security)
        for bad_comment in (bot_sec, empty_ts, prose, bad_user, bad_body, bool_id, missing_url):
            with self.subTest(comment=bad_comment), self.assertRaisesRegex(ValueError, "missing current"):
                self.verify([bad_comment, provenance])
        with self.assertRaisesRegex(ValueError, "missing current"):
            self.verify([case_self, provenance], actor="SECURITY-REVIEWER")

        # Re-approval after an earlier revocation succeeds only if newer unedited approve exists.
        reapproved = self.verify([
            comment("security", 1, "approve"),
            comment("security", 2, "revoke"),
            comment("security", 3, "approve"),
            comment("provenance", 4, "approve"),
        ])
        self.assertEqual(reapproved["approvals"]["security"]["comment_id"], 3)

    def test_cli_main_requires_policies_and_tag(self):
        script = Path(__file__).resolve().parent / "release_approvals.py"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_path = root / "env.json"
            pol_path = root / "policies.json"
            comments_path = root / "comments.json"
            manifest_path = root / "SHA256SUMS"

            manifest_bytes = b"sample-manifest-content\n"
            manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
            manifest_path.write_bytes(manifest_bytes)
            env_path.write_text(json.dumps(PROTECTED), encoding="utf-8")
            pol_path.write_text(json.dumps(TAG_POLICIES), encoding="utf-8")
            comments_path.write_text(
                json.dumps([[
                    comment("security", 1, "approve", COMMIT, manifest_hash),
                    comment("provenance", 2, "approve", COMMIT, manifest_hash),
                ]]),
                encoding="utf-8",
            )

            base_env = {
                **os.environ,
                "GITHUB_SHA": COMMIT,
                "GITHUB_ACTOR_ID": "7",
                "GITHUB_TRIGGERING_ACTOR": "release-operator",
                "SECURITY_REVIEWER_ID": str(REVIEWERS["security"]),
                "PROVENANCE_REVIEWER_ID": str(REVIEWERS["provenance"]),
            }
            base_env.pop("BETA_ENVIRONMENT_POLICIES_PATH", None)
            base_env.pop("RELEASE_TAG", None)
            base_env.pop("GITHUB_REF_NAME", None)

            # Missing policies & tag fails closed.
            res_missing = subprocess.run(
                [sys.executable, str(script), str(env_path), str(comments_path), str(manifest_path)],
                env=base_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_missing.returncode, 0)

            # Env-supplied policies & tag (matching .github/workflows/release.yml) succeeds.
            ok_env = {
                **base_env,
                "BETA_ENVIRONMENT_POLICIES_PATH": str(pol_path),
                "RELEASE_TAG": RELEASE_TAG,
            }
            res_ok = subprocess.run(
                [sys.executable, str(script), str(env_path), str(comments_path), str(manifest_path)],
                env=ok_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            out = json.loads(res_ok.stdout)
            self.assertEqual(out["release_tag"], RELEASE_TAG)
            self.assertEqual(out["commit"], COMMIT)
            self.assertEqual(out["sha256sums_sha256"], manifest_hash)
            for role in ("security", "provenance"):
                rec = out["approvals"][role]
                self.assertEqual(rec["decision"], "approve")
                self.assertEqual(rec["reviewer_id"], REVIEWERS[role])
                self.assertEqual(rec["reviewer"], f"{role}-reviewer")
                self.assertIsInstance(rec["comment_id"], int)
                self.assertTrue(rec["comment_url"].startswith("https://"))
                self.assertTrue(rec["created_at"])

            # Empty {} fallback (matching release.yml when policy API fails) fails closed.
            empty_pol = root / "empty-policies.json"
            empty_pol.write_text("{}", encoding="utf-8")
            res_empty_pol = subprocess.run(
                [sys.executable, str(script), str(env_path), str(comments_path), str(manifest_path)],
                env={**ok_env, "BETA_ENVIRONMENT_POLICIES_PATH": str(empty_pol)},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_empty_pol.returncode, 0)

            # Malformed comments JSON (non-paginated object) fails closed.
            bad_comments = root / "bad-comments.json"
            bad_comments.write_text('{"message": "Not Found"}', encoding="utf-8")
            res_bad_comments = subprocess.run(
                [sys.executable, str(script), str(env_path), str(bad_comments), str(manifest_path)],
                env=ok_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_bad_comments.returncode, 0)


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
        # Lightweight tag directly pointing to expected commit => pass.
        resolved = verify_tag_commit(
            self.REPO,
            RELEASE_TAG,
            COMMIT,
            fetch_json=self._mock_fetch({
                ref_ep: {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "commit", "sha": COMMIT}},
            }),
        )
        self.assertEqual(resolved, COMMIT)

        # Lightweight tag directly pointing to another commit => fail.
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

        # Single annotated tag pointing to expected commit => pass.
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

        # Treating the annotated tag object SHA as expected commit SHA => fail.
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

        # Annotated tag pointing to another commit => fail.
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

        # Nested annotated tag (tag1 -> tag2 -> commit) => dereferences and passes.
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

        # Annotated tag pointing to tree or blob => fail.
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

        # Prefix-match array response (exact tag missing) or wrong ref name => fail.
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

        # Cyclic nested tag objects (self-cycle and 2-node cycle) => fail.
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

        # Excessive nesting (> max_depth) => fail.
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

    def test_tag_moved_between_prepare_and_publish_fails_and_workflow_wires_same_sha(self):
        ref_ep = f"repos/{self.REPO}/git/ref/tags/{RELEASE_TAG}"
        state = {"sha": COMMIT}

        def dynamic_fetch(endpoint):
            self.assertEqual(endpoint, ref_ep)
            return {"ref": f"refs/tags/{RELEASE_TAG}", "object": {"type": "commit", "sha": state["sha"]}}

        # Step A (prepare): tag points to candidate commit A => passes.
        self.assertEqual(verify_tag_commit(self.REPO, RELEASE_TAG, COMMIT, fetch_json=dynamic_fetch), COMMIT)

        # Tag is force-updated to commit B before publish.
        state["sha"] = self.OTHER_COMMIT

        # Step B / C (publish pre-approval & pre-release-create): same candidate commit A => fails closed.
        with self.assertRaisesRegex(ValueError, f"resolves to commit {self.OTHER_COMMIT}, expected {COMMIT}"):
            verify_tag_commit(self.REPO, RELEASE_TAG, COMMIT, fetch_json=dynamic_fetch)

        # Verify release.yml invokes verify_release_tag.py with $GITHUB_SHA at all 3 checkpoints
        # while keeping exactly one deployment-policy fetch and one release_approvals.py call.
        workflow = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertEqual(workflow.count("tools/verify_release_tag.py"), 3)
        self.assertEqual(workflow.count('--commit "$GITHUB_SHA"'), 3)
        self.assertEqual(workflow.count("tools/release_approvals.py"), 1)
        self.assertEqual(workflow.count("deployment-branch-policies"), 1)
        self.assertNotIn("v0.1.0-beta", workflow)

        # Verify CLI --help works cleanly.
        script = Path(__file__).resolve().parent / "verify_release_tag.py"
        help_res = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True)
        self.assertEqual(help_res.returncode, 0, help_res.stderr)


if __name__ == "__main__":
    unittest.main()

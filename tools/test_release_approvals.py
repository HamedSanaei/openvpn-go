import copy
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from check_release_files import check_candidate
from release_approvals import check_approvals


COMMIT = "a" * 40
MANIFEST = "b" * 64
REVIEWERS = {"security": 101, "provenance": 102}
PROTECTED = {
    "name": "beta-release",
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
    def verify(self, comments, environment=PROTECTED, actor_id=7, actor="release-operator"):
        return check_approvals(environment, comments, REVIEWERS, actor_id, actor, COMMIT, MANIFEST)

    def test_both_approvals_bind_candidate(self):
        evidence = self.verify([comment("security"), comment("provenance", 2)])
        self.assertEqual(evidence["commit"], COMMIT)
        self.assertEqual(evidence["sha256sums_sha256"], MANIFEST)
        self.assertEqual(evidence["approvals"]["provenance"]["reviewer_id"], REVIEWERS["provenance"])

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

    def test_unprotected_environment(self):
        security, provenance = comment("security"), comment("provenance", 2)
        self.assertTrue(self.verify([security, provenance]))
        disabled = copy.deepcopy(PROTECTED)
        disabled["protection_rules"][0]["prevent_self_review"] = False
        team_only = copy.deepcopy(PROTECTED)
        team_only["protection_rules"][0]["reviewers"][0]["type"] = "Team"
        open_branches = copy.deepcopy(PROTECTED)
        open_branches["deployment_branch_policy"] = {
            "protected_branches": False,
            "custom_branch_policies": False,
        }
        for environment in (
            {},
            {"name": "beta-release"},
            disabled,
            team_only,
            open_branches,
            {**PROTECTED, "can_admins_bypass": True},
        ):
            with self.subTest(environment=environment), self.assertRaises(ValueError):
                self.verify([security, provenance], environment=environment)

    def test_fail_closed_invalid_inputs_bots_and_historical_exceptions(self):
        security, provenance = comment("security"), comment("provenance", 2)

        # Invalid commit or manifest hash rejected before inspecting comments.
        with self.assertRaises(ValueError):
            check_approvals(PROTECTED, [security, provenance], REVIEWERS, 7, "op", "not-a-sha", MANIFEST)
        with self.assertRaises(ValueError):
            check_approvals(PROTECTED, [security, provenance], REVIEWERS, 7, "op", COMMIT, "short")

        # Non-positive, boolean or duplicate reviewer IDs rejected.
        for bad_reviewers in (
            {"security": -1, "provenance": 102},
            {"security": True, "provenance": 102},
            {"security": 101, "provenance": 101},
            {"security": 101},
        ):
            with self.subTest(reviewers=bad_reviewers), self.assertRaises(ValueError):
                check_approvals(PROTECTED, [security, provenance], bad_reviewers, 7, "op", COMMIT, MANIFEST)

        # Empty actor or non-positive actor_id rejected.
        with self.assertRaises(ValueError):
            check_approvals(PROTECTED, [security, provenance], REVIEWERS, 0, "op", COMMIT, MANIFEST)
        with self.assertRaises(ValueError):
            check_approvals(PROTECTED, [security, provenance], REVIEWERS, 7, "   ", COMMIT, MANIFEST)

        # Bot user, missing timestamp, extra prose or historical exception text rejected.
        bot_sec = copy.deepcopy(security)
        bot_sec["user"]["type"] = "Bot"
        empty_ts = {**security, "created_at": "", "updated_at": ""}
        prose = {**security, "body": security["body"] + "\nMaintainer one-time exception"}
        case_self = copy.deepcopy(security)
        for bad_comment in (bot_sec, empty_ts, prose):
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


if __name__ == "__main__":
    unittest.main()

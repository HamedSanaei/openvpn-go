"""Bind two GitHub reviewer decisions to the candidate commit and checksum manifest, and validate the release tag against environment deployment policies."""

import argparse
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import sys


ROLES = ("security", "provenance")
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
SEMVER_TAG = re.compile(
    r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
)
DECISION = re.compile(
    r"openvpn-go (approve|revoke) (security|provenance) ([0-9a-f]{40}) ([0-9a-f]{64})"
)


def _valid_positive_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _valid_nonneg_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _normalize_branch_policies(raw):
    """Normalize and validate GitHub deployment-branch-policies payloads (single page or paginated list)."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        items = raw.get("branch_policies")
        total = raw.get("total_count")
        if not isinstance(items, list) or not _valid_nonneg_int(total) or len(items) != total:
            return None
        return items
    if isinstance(raw, list):
        if not raw:
            return []
        if all(isinstance(page, dict) and "branch_policies" in page for page in raw):
            merged = []
            expected_total = None
            for page in raw:
                entries = page.get("branch_policies")
                total = page.get("total_count")
                if not isinstance(entries, list) or not _valid_nonneg_int(total):
                    return None
                if expected_total is None:
                    expected_total = total
                elif total != expected_total:
                    return None
                merged.extend(entries)
            if len(merged) != expected_total:
                return None
            return merged
        return None
    return None


def _validate_deployment_branch_policy(environment, release_tag, deployment_branch_policies):
    branch_policy = environment.get("deployment_branch_policy")
    if not isinstance(branch_policy, dict):
        raise ValueError("beta-release environment must define a non-null deployment_branch_policy")
    protected_branches = branch_policy.get("protected_branches")
    custom_policies = branch_policy.get("custom_branch_policies")
    if not isinstance(protected_branches, bool) or not isinstance(custom_policies, bool):
        raise ValueError("beta-release deployment_branch_policy flags must be explicit booleans")
    if protected_branches and custom_policies:
        raise ValueError("beta-release deployment_branch_policy cannot enable both protected_branches and custom_branch_policies")
    if not protected_branches and not custom_policies:
        raise ValueError("beta-release deployment_branch_policy must restrict deployments")
    if protected_branches:
        raise ValueError("beta-release deployment_branch_policy must use custom tag policies rather than protected_branches")

    raw_policies = deployment_branch_policies
    if raw_policies is None:
        raw_policies = environment.get("deployment_branch_policies")
    policies = _normalize_branch_policies(raw_policies)
    if not isinstance(policies, list) or not policies:
        raise ValueError("beta-release requires explicit custom tag deployment policies")

    matched_tag = False
    for entry in policies:
        if not isinstance(entry, dict):
            raise ValueError("beta-release deployment policy entry is malformed")
        policy_type = entry.get("type")
        pattern = entry.get("name")
        if policy_type != "tag":
            raise ValueError(f"beta-release deployment policy must allow only tags, got type {policy_type!r}")
        if not isinstance(pattern, str) or not pattern or any(ch.isspace() or ord(ch) < 32 for ch in pattern):
            raise ValueError("beta-release tag policy pattern is malformed")
        # Reject overly broad match-all patterns that authorize arbitrary non-version tags.
        if any(fnmatch.fnmatchcase(probe, pattern) for probe in ("arbitrary", "main", "not-a-release")):
            raise ValueError(f"beta-release tag policy pattern {pattern!r} is too permissive")
        if fnmatch.fnmatchcase(release_tag, pattern):
            matched_tag = True

    if not matched_tag:
        raise ValueError(f"beta-release tag policies do not authorize release tag {release_tag!r}")


def check_approvals(
    environment,
    comments,
    reviewers,
    actor_id,
    triggering_actor,
    commit,
    manifest_hash,
    *,
    release_tag=None,
    deployment_branch_policies=None,
):
    if not isinstance(commit, str) or HEX40.fullmatch(commit) is None:
        raise ValueError("expected a 40-character lowercase hex candidate commit")
    if not isinstance(manifest_hash, str) or HEX64.fullmatch(manifest_hash) is None:
        raise ValueError("expected a 64-character lowercase hex manifest SHA-256")
    if not isinstance(release_tag, str) or SEMVER_TAG.fullmatch(release_tag) is None:
        raise ValueError("expected a validated SemVer release tag")
    if not _valid_positive_int(actor_id) or not isinstance(triggering_actor, str) or not triggering_actor.strip():
        raise ValueError("missing triggering actor identity")
    if not isinstance(reviewers, dict) or set(reviewers.keys()) != set(ROLES):
        raise ValueError("configure reviewer IDs for both security and provenance roles")
    if not all(_valid_positive_int(uid) for uid in reviewers.values()):
        raise ValueError("configure two distinct independent positive reviewer IDs")
    expected = set(reviewers.values())
    if len(expected) != len(ROLES) or actor_id in expected:
        raise ValueError("configure two distinct independent reviewer IDs")
    if not isinstance(environment, dict) or environment.get("name") != "beta-release":
        raise ValueError("the beta-release environment must be protected")
    if environment.get("can_admins_bypass") is not False:
        raise ValueError("beta-release environment must explicitly set can_admins_bypass to false")
    _validate_deployment_branch_policy(environment, release_tag, deployment_branch_policies)

    protection_rules = environment.get("protection_rules")
    if not isinstance(protection_rules, list):
        raise ValueError("require both named reviewers in beta-release and prevent self-approval")
    for rule in protection_rules:
        if isinstance(rule, dict) and rule.get("type") == "required_reviewers" and rule.get("prevent_self_review") is True:
            rule_reviewers = rule.get("reviewers")
            if not isinstance(rule_reviewers, list):
                continue
            eligible = {
                item["reviewer"]["id"]
                for item in rule_reviewers
                if isinstance(item, dict)
                and item.get("type") == "User"
                and isinstance(item.get("reviewer"), dict)
                and _valid_positive_int(item["reviewer"].get("id"))
            }
            if expected <= eligible:
                break
    else:
        raise ValueError("require both named reviewers in beta-release and prevent self-approval")

    latest = {}
    for comment in comments:
        if not isinstance(comment, dict):
            continue
        user = comment.get("user")
        if not isinstance(user, dict):
            continue
        uid = user.get("id")
        login = user.get("login")
        if not _valid_positive_int(uid) or uid not in expected or user.get("type") != "User":
            continue
        if not isinstance(login, str) or not login or login.casefold() == triggering_actor.casefold():
            continue
        created_at = comment.get("created_at")
        updated_at = comment.get("updated_at")
        if not isinstance(created_at, str) or not created_at or created_at != updated_at:
            continue
        body = comment.get("body")
        if not isinstance(body, str):
            continue
        match = DECISION.fullmatch(body.strip())
        if match is None:
            continue
        decision, role, approved_commit, approved_manifest = match.groups()
        if uid != reviewers[role] or (approved_commit, approved_manifest) != (commit, manifest_hash):
            continue
        comment_id = comment.get("id")
        comment_url = comment.get("html_url")
        if not _valid_positive_int(comment_id) or not isinstance(comment_url, str) or not comment_url.strip():
            continue
        record = {
            "decision": decision,
            "reviewer_id": uid,
            "reviewer": login,
            "comment_id": comment_id,
            "comment_url": comment_url,
            "created_at": created_at,
        }
        previous = latest.get(role)
        if previous is None or (record["created_at"], record["comment_id"]) > (previous["created_at"], previous["comment_id"]):
            latest[role] = record

    for role in ROLES:
        if latest.get(role, {}).get("decision") != "approve":
            raise ValueError(f"missing current independent {role} approval for this commit and manifest")
    return {
        "release_tag": release_tag,
        "commit": commit,
        "sha256sums_sha256": manifest_hash,
        "approvals": latest,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("environment", type=Path)
    parser.add_argument("comments", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument(
        "--policies",
        type=Path,
        default=None,
        help="JSON output from GitHub deployment-branch-policies API (default: $BETA_ENVIRONMENT_POLICIES_PATH)",
    )
    parser.add_argument(
        "--tag",
        default=None,
        help="Validated SemVer release tag being published (default: $RELEASE_TAG or $GITHUB_REF_NAME)",
    )
    args = parser.parse_args()
    try:
        commit = os.environ["GITHUB_SHA"]
        if HEX40.fullmatch(commit) is None:
            raise ValueError("expected the full candidate commit")
        release_tag = args.tag or os.environ.get("RELEASE_TAG") or os.environ.get("GITHUB_REF_NAME")
        ids = {role: int(os.environ.get(f"{role.upper()}_REVIEWER_ID") or 0) for role in ROLES}
        environment = json.loads(args.environment.read_text(encoding="utf-8"))
        pages = json.loads(args.comments.read_text(encoding="utf-8"))
        if not isinstance(pages, list) or not all(isinstance(page, list) for page in pages):
            raise ValueError("expected paginated issue comments JSON array")
        policies_path = args.policies
        if policies_path is None:
            env_path = os.environ.get("BETA_ENVIRONMENT_POLICIES_PATH", "").strip()
            if env_path:
                policies_path = Path(env_path)
        branch_policies = None
        if policies_path is not None:
            branch_policies = json.loads(policies_path.read_text(encoding="utf-8"))
        manifest_hash = hashlib.sha256(args.manifest.read_bytes()).hexdigest()
        evidence = check_approvals(
            environment,
            (comment for page in pages for comment in page),
            ids,
            int(os.environ["GITHUB_ACTOR_ID"]),
            os.environ["GITHUB_TRIGGERING_ACTOR"],
            commit,
            manifest_hash,
            release_tag=release_tag,
            deployment_branch_policies=branch_policies,
        )
        print(json.dumps(evidence, indent=2, sort_keys=True))
    except (KeyError, OSError, TypeError, ValueError) as exc:
        sys.exit(f"Release approvals failed: {exc}")


if __name__ == "__main__":
    main()

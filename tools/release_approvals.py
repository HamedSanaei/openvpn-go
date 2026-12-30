"""Bind two GitHub reviewer decisions to the candidate commit and checksum manifest."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys


ROLES = ("security", "provenance")
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
DECISION = re.compile(
    r"openvpn-go (approve|revoke) (security|provenance) ([0-9a-f]{40}) ([0-9a-f]{64})"
)


def _valid_positive_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def check_approvals(environment, comments, reviewers, actor_id, triggering_actor, commit, manifest_hash):
    if not isinstance(commit, str) or HEX40.fullmatch(commit) is None:
        raise ValueError("expected a 40-character lowercase hex candidate commit")
    if not isinstance(manifest_hash, str) or HEX64.fullmatch(manifest_hash) is None:
        raise ValueError("expected a 64-character lowercase hex manifest SHA-256")
    if not _valid_positive_int(actor_id) or not isinstance(triggering_actor, str) or not triggering_actor.strip():
        raise ValueError("missing triggering actor identity")
    if not isinstance(reviewers, dict) or set(reviewers.keys()) != set(ROLES):
        raise ValueError("configure reviewer IDs for both security and provenance roles")
    if not all(_valid_positive_int(uid) for uid in reviewers.values()):
        raise ValueError("configure two distinct independent positive reviewer IDs")
    expected = set(reviewers.values())
    if len(expected) != len(ROLES) or actor_id in expected:
        raise ValueError("configure two distinct independent reviewer IDs")
    if not isinstance(environment, dict) or environment.get("name") != "beta-release" or environment.get("can_admins_bypass") is True:
        raise ValueError("the beta-release environment must be protected")
    branch_policy = environment.get("deployment_branch_policy")
    if isinstance(branch_policy, dict):
        if not branch_policy.get("protected_branches") and not branch_policy.get("custom_branch_policies"):
            raise ValueError("beta-release deployment_branch_policy must restrict deployments")
    for rule in environment.get("protection_rules", []):
        if rule.get("type") == "required_reviewers" and rule.get("prevent_self_review") is True:
            eligible = {
                item["reviewer"]["id"]
                for item in rule.get("reviewers", [])
                if item.get("type") == "User" and _valid_positive_int((item.get("reviewer") or {}).get("id"))
            }
            if expected <= eligible:
                break
    else:
        raise ValueError("require both named reviewers in beta-release and prevent self-approval")

    latest = {}
    for comment in comments:
        if not isinstance(comment, dict):
            continue
        user = comment.get("user") or {}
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
        match = DECISION.fullmatch((comment.get("body") or "").strip())
        if match is None:
            continue
        decision, role, approved_commit, approved_manifest = match.groups()
        if uid != reviewers[role] or (approved_commit, approved_manifest) != (commit, manifest_hash):
            continue
        record = {
            "decision": decision,
            "reviewer_id": uid,
            "reviewer": login,
            "comment_id": comment["id"],
            "comment_url": comment["html_url"],
            "created_at": created_at,
        }
        previous = latest.get(role)
        if previous is None or (record["created_at"], record["comment_id"]) > (previous["created_at"], previous["comment_id"]):
            latest[role] = record

    for role in ROLES:
        if latest.get(role, {}).get("decision") != "approve":
            raise ValueError(f"missing current independent {role} approval for this commit and manifest")
    return {"commit": commit, "sha256sums_sha256": manifest_hash, "approvals": latest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("environment", type=Path)
    parser.add_argument("comments", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        commit = os.environ["GITHUB_SHA"]
        if HEX40.fullmatch(commit) is None:
            raise ValueError("expected the full candidate commit")
        ids = {role: int(os.environ.get(f"{role.upper()}_REVIEWER_ID") or 0) for role in ROLES}
        environment = json.loads(args.environment.read_text(encoding="utf-8"))
        pages = json.loads(args.comments.read_text(encoding="utf-8"))
        manifest_hash = hashlib.sha256(args.manifest.read_bytes()).hexdigest()
        evidence = check_approvals(environment, (comment for page in pages for comment in page), ids,
                                   int(os.environ["GITHUB_ACTOR_ID"]), os.environ["GITHUB_TRIGGERING_ACTOR"],
                                   commit, manifest_hash)
        print(json.dumps(evidence, indent=2, sort_keys=True))
    except (KeyError, OSError, TypeError, ValueError) as exc:
        sys.exit(f"Release approvals failed: {exc}")


if __name__ == "__main__":
    main()

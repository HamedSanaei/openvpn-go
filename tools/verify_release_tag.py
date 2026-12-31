"""Verify that a GitHub release tag ref resolves to the exact expected candidate commit."""

import argparse
import json
import os
import re
import subprocess
import sys

from check_release_files import SEMVER_RE


HEX40 = re.compile(r"[0-9a-f]{40}")
REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
DEFAULT_MAX_DEPTH = 8


def _valid_positive_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def gh_api_fetch(endpoint: str):
    """Fetch and parse a GitHub REST API JSON response using gh api."""
    proc = subprocess.run(
        ["gh", "api", endpoint],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise ValueError(f"GitHub API request {endpoint!r} failed (exit {proc.returncode}): {detail}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"GitHub API request {endpoint!r} returned invalid JSON: {exc}") from exc


def _extract_git_object(payload, context_label: str) -> tuple[str, str]:
    if not isinstance(payload, dict):
        raise ValueError(f"{context_label} must be a JSON object")
    obj = payload.get("object")
    if not isinstance(obj, dict):
        raise ValueError(f"{context_label} missing git object metadata")
    obj_type = obj.get("type")
    obj_sha = obj.get("sha")
    if not isinstance(obj_type, str) or obj_type not in ("commit", "tag"):
        raise ValueError(f"{context_label} has unsupported git object type {obj_type!r}")
    if not isinstance(obj_sha, str) or HEX40.fullmatch(obj_sha) is None:
        raise ValueError(f"{context_label} missing valid 40-character object sha")
    return obj_type, obj_sha


def verify_tag_commit(
    repo: str,
    release_tag: str,
    expected_sha: str,
    *,
    fetch_json=None,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> str:
    """Resolve refs/tags/<release_tag> (peeling annotated tags) and verify it matches expected_sha."""
    if not isinstance(repo, str) or REPO_RE.fullmatch(repo) is None:
        raise ValueError(f"invalid GitHub repository {repo!r}")
    if not isinstance(release_tag, str) or SEMVER_RE.fullmatch(release_tag) is None:
        raise ValueError(f"invalid SemVer release tag {release_tag!r}")
    if not isinstance(expected_sha, str) or HEX40.fullmatch(expected_sha) is None:
        raise ValueError("expected a 40-character lowercase hex commit SHA")
    if not _valid_positive_int(max_depth):
        raise ValueError("max_depth must be a positive integer")

    fetch = gh_api_fetch if fetch_json is None else fetch_json
    ref_endpoint = f"repos/{repo}/git/ref/tags/{release_tag}"
    ref_payload = fetch(ref_endpoint)
    if not isinstance(ref_payload, dict):
        raise ValueError(f"tag ref {release_tag!r} did not resolve to a single Git ref object")
    expected_ref = f"refs/tags/{release_tag}"
    if ref_payload.get("ref") != expected_ref:
        raise ValueError(f"expected exact ref {expected_ref!r}, got {ref_payload.get('ref')!r}")

    obj_type, obj_sha = _extract_git_object(ref_payload, f"tag ref {expected_ref}")
    seen_tags = set()
    depth = 0
    while obj_type == "tag":
        if obj_sha in seen_tags:
            raise ValueError(f"cyclic annotated tag object detected at {obj_sha}")
        seen_tags.add(obj_sha)
        depth += 1
        if depth > max_depth:
            raise ValueError(f"annotated tag nesting exceeds limit ({max_depth})")
        tag_payload = fetch(f"repos/{repo}/git/tags/{obj_sha}")
        if not isinstance(tag_payload, dict):
            raise ValueError(f"annotated tag {obj_sha} must be a JSON object")
        resp_sha = tag_payload.get("sha")
        if resp_sha is not None and resp_sha != obj_sha:
            raise ValueError(f"annotated tag response sha {resp_sha!r} does not match requested {obj_sha!r}")
        obj_type, obj_sha = _extract_git_object(tag_payload, f"annotated tag {obj_sha}")

    if obj_type != "commit":
        raise ValueError(f"release tag {release_tag!r} resolved to non-commit object type {obj_type!r}")
    if obj_sha != expected_sha:
        raise ValueError(
            f"release tag {release_tag!r} resolves to commit {obj_sha}, expected {expected_sha}"
        )
    return obj_sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", ""),
        help="GitHub owner/repo (default: $GITHUB_REPOSITORY)",
    )
    parser.add_argument(
        "--tag",
        default=os.environ.get("RELEASE_TAG") or os.environ.get("RELEASE_VERSION", ""),
        help="Validated SemVer release tag to verify (default: $RELEASE_TAG or $RELEASE_VERSION)",
    )
    parser.add_argument(
        "--commit",
        default=os.environ.get("GITHUB_SHA", ""),
        help="Expected 40-character candidate commit SHA (default: $GITHUB_SHA)",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=DEFAULT_MAX_DEPTH,
        help=f"Maximum annotated tag dereference depth (default: {DEFAULT_MAX_DEPTH})",
    )
    args = parser.parse_args()
    try:
        resolved = verify_tag_commit(
            args.repo,
            args.tag,
            args.commit,
            max_depth=args.max_depth,
        )
        print(resolved)
    except (OSError, TypeError, ValueError) as exc:
        sys.exit(f"Release tag verification failed: {exc}")


if __name__ == "__main__":
    main()

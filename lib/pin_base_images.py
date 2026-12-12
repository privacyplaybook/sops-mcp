#!/usr/bin/env python3
"""Pin base Docker images by digest and check cosign signatures.

Finds all Dockerfiles in the repo, resolves the current digest for each
base image tag via the registry v2 API, and rewrites FROM lines to include
@sha256:... digests. Also verifies each digest with cosign against the
signer pinned for its registry (TRUSTED_SIGNERS in verify_base_images.py)
and records the results in base-images.lock.json. If any image could not
be pinned or did not verify (lib/verify_base_images.py would fail that lock
in CI), it writes nothing, prints what it would have changed, and exits 1.

Usage:
    python3 lib/pin_base_images.py          # from repo root
"""

import difflib
import io
import json
import os
import subprocess
import sys

import requests

# Run as `python3 lib/pin_base_images.py`, so lib/ is on sys.path.
from verify_base_images import (
    LOCK_FILE,
    FromRef,
    cosign_verify,
    find_dockerfiles,
    iter_from_refs,
)

# --- Registry helpers ---

DOCKER_HUB_AUTH = "https://auth.docker.io/token"
DOCKER_HUB_REGISTRY = "https://registry-1.docker.io"
GHCR_AUTH = "https://ghcr.io/token"
GHCR_REGISTRY = "https://ghcr.io"
QUAY_AUTH = "https://quay.io/v2/auth"
QUAY_REGISTRY = "https://quay.io"
CGR_AUTH = "https://cgr.dev/token"
CGR_REGISTRY = "https://cgr.dev"

# Accept headers for manifest list (multi-arch) and single manifest
MANIFEST_ACCEPT = ",".join([
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
])


def _parse_image_ref(image_ref: str) -> tuple[str, str, str]:
    """Parse image reference into (registry, repository, tag).

    Returns registry as '' for Docker Hub images.
    """
    # Strip any digest, well-formed or not: the base is everything before
    # the '@', as verify_base_images.FromRef.base has it.
    image_ref = image_ref.split("@", 1)[0]

    # Split tag
    if ":" in image_ref.split("/")[-1]:
        base, tag = image_ref.rsplit(":", 1)
    else:
        base, tag = image_ref, "latest"

    # Determine registry
    parts = base.split("/")
    if len(parts) == 1:
        # e.g. "python" -> Docker Hub library image
        return "", f"library/{parts[0]}", tag
    elif "." in parts[0] or ":" in parts[0]:
        # e.g. "ghcr.io/open-webui/open-webui" or "quay.io/jupyter/base-notebook"
        registry = parts[0]
        repo = "/".join(parts[1:])
        return registry, repo, tag
    elif len(parts) == 2 and parts[0] == "docker.io":
        return "", f"library/{parts[1]}" if "/" not in parts[1] else parts[1], tag
    else:
        # e.g. "grafana/grafana" -> Docker Hub non-library image
        return "", "/".join(parts), tag


def _get_token(registry: str, repository: str) -> str:
    """Get an anonymous bearer token for the registry."""
    if registry == "" or registry == "docker.io":
        resp = requests.get(DOCKER_HUB_AUTH, params={
            "service": "registry.docker.io",
            "scope": f"repository:{repository}:pull",
        })
    elif registry == "ghcr.io":
        resp = requests.get(GHCR_AUTH, params={
            "scope": f"repository:{repository}:pull",
        })
    elif registry == "quay.io":
        resp = requests.get(QUAY_AUTH, params={
            "service": "quay.io",
            "scope": f"repository:{repository}:pull",
        })
    elif registry == "cgr.dev":
        resp = requests.get(CGR_AUTH, params={
            "service": "cgr.dev",
            "scope": f"repository:{repository}:pull",
        })
    else:
        raise ValueError(f"Unknown registry: {registry}")

    resp.raise_for_status()
    return resp.json()["token"]


def _get_registry_url(registry: str) -> str:
    if registry == "" or registry == "docker.io":
        return DOCKER_HUB_REGISTRY
    elif registry == "ghcr.io":
        return GHCR_REGISTRY
    elif registry == "quay.io":
        return QUAY_REGISTRY
    elif registry == "cgr.dev":
        return CGR_REGISTRY
    else:
        raise ValueError(f"Unknown registry: {registry}")


def resolve_digest(image_ref: str) -> str | None:
    """Resolve the manifest digest for an image reference."""
    registry, repo, tag = _parse_image_ref(image_ref)
    token = _get_token(registry, repo)
    registry_url = _get_registry_url(registry)

    resp = requests.head(
        f"{registry_url}/v2/{repo}/manifests/{tag}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": MANIFEST_ACCEPT,
        },
    )
    if resp.status_code != 200:
        # Try GET instead of HEAD (some registries don't support HEAD)
        resp = requests.get(
            f"{registry_url}/v2/{repo}/manifests/{tag}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": MANIFEST_ACCEPT,
            },
        )
    if resp.status_code != 200:
        print(f"  WARNING: Failed to resolve digest for {image_ref}: HTTP {resp.status_code}")
        return None

    digest = resp.headers.get("Docker-Content-Digest")
    if not digest:
        print(f"  WARNING: No Docker-Content-Digest header for {image_ref}")
        return None

    return digest


# --- Cosign verification ---

def check_cosign(image_with_digest: str) -> tuple[bool, str]:
    """Verify the image against its registry's pinned signer.

    The signer table and the cosign call are verify_base_images's, so the
    lock records exactly what the CI check later re-verifies. Returns
    (success, details).
    """
    return cosign_verify(image_with_digest)


# --- Dockerfile processing ---
# FROM lines are parsed by verify_base_images.iter_from_refs, the same parser
# the CI check uses, so the two scripts always agree on each line's image.


def rewrite_dockerfile(
    text: str, name: str, refs: list[FromRef], updates: dict[str, str]
) -> tuple[str, list[str]]:
    """Pin the FROM lines of one Dockerfile's text: (new text, errors).

    `name` is the Dockerfile's path for error messages, `refs` its FROM
    references (from iter_from_refs), `updates` maps a base ref
    to its new digest. A line that needs a new reference but has more than
    an AS alias and a comment after it can't be rewritten, and is an error.
    """
    lines = _lines(text)
    errors = []
    for r in refs:
        if r.base not in updates:
            continue
        new_ref = f"{r.base}@{updates[r.base]}"
        new_line = r.rewrite(new_ref)
        if new_line is None:
            if r.image_ref != new_ref:
                errors.append(
                    f"{name}:{r.lineno}: can't rewrite this FROM line to "
                    f"{new_ref}; edit it by hand"
                )
            continue
        if r.lineno > len(lines) or lines[r.lineno - 1] != r.line:
            # The text is not what iter_from_refs read: never guess a line.
            errors.append(f"{name}:{r.lineno}: changed while being pinned")
            continue
        lines[r.lineno - 1] = new_line
    return "".join(lines), errors


def _lines(text: str) -> list[str]:
    """Split as iterating a file does (on \\n only), so line numbers match
    iter_from_refs; str.splitlines also breaks on \\f, U+2028 and others."""
    return io.StringIO(text).readlines()


def _print_diff(old: str, new: str, name: str) -> None:
    for line in difflib.unified_diff(
        _lines(old),
        _lines(new),
        fromfile=f"a/{name}",
        tofile=f"b/{name}",
    ):
        print(f"    {line.rstrip(chr(10))}")


# --- Main ---

def main() -> None:
    root = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    os.chdir(root)

    dockerfiles = find_dockerfiles(root)
    print(f"Found {len(dockerfiles)} Dockerfiles\n")

    # Collect unique image refs
    refs = list(iter_from_refs(root))
    all_refs: dict[str, list[str]] = {}  # base_ref -> [dockerfiles]
    for r in refs:
        all_refs.setdefault(r.base, []).append(os.path.relpath(r.path, root))

    print(f"Found {len(all_refs)} unique base images:\n")

    # Resolve digests and check cosign
    lock_data = {}
    updates = {}

    for ref, used_in in sorted(all_refs.items()):
        print(f"  {ref}")
        print(f"    Used in: {', '.join(used_in)}")

        digest = resolve_digest(ref)
        if digest:
            print(f"    Digest: {digest}")
            updates[ref] = digest

            # Determine full image ref for cosign (need registry prefix for Docker Hub)
            registry, repo, _tag = _parse_image_ref(ref)
            if registry:
                cosign_ref = f"{registry}/{repo}@{digest}"
            else:
                cosign_ref = f"docker.io/{repo}@{digest}"

            cosign_ok, cosign_detail = check_cosign(cosign_ref)
            status = "signed" if cosign_ok else "unsigned"
            print(f"    Cosign: {status} ({cosign_detail})")

            lock_data[ref] = {
                "digest": digest,
                "cosign_signed": cosign_ok,
                "cosign_detail": cosign_detail,
                "used_in": used_in,
            }
        else:
            print("    Digest: FAILED TO RESOLVE")
            lock_data[ref] = {
                "digest": None,
                "cosign_signed": False,
                "cosign_detail": "digest resolution failed",
                "used_in": used_in,
            }
        print()

    # Work out every change before writing any, so a failure writes nothing.
    rewritten: dict[str, tuple[str, str]] = {}  # dockerfile -> (old, new)
    rewrite_errors = []
    for df in dockerfiles:
        with open(df) as f:
            old = f.read()
        new, errs = rewrite_dockerfile(
            old, os.path.relpath(df, root),
            [r for r in refs if r.path == df], updates,
        )
        rewritten[df] = (old, new)
        rewrite_errors.extend(errs)

    lock_path = os.path.join(root, LOCK_FILE)
    lock_text = json.dumps(lock_data, indent=2, sort_keys=True)

    total = len(lock_data)
    pinned = sum(1 for v in lock_data.values() if v["digest"])
    signed = sum(1 for v in lock_data.values() if v["cosign_signed"])
    failed = pinned < total or signed < total or bool(rewrite_errors)

    if failed:
        # Show what would have changed, and leave the working tree alone:
        # a lock that fails here would only fail the verify job too.
        print(f"Not writing the Dockerfiles or {LOCK_FILE}; would have made:")
        for df, (old, new) in rewritten.items():
            relpath = os.path.relpath(df, root)
            if new != old:
                print(f"  Would update: {relpath}")
                _print_diff(old, new, relpath)
            else:
                print(f"  No changes: {relpath}")
        try:
            with open(lock_path) as f:
                old_lock = f.read()
        except FileNotFoundError:
            old_lock = ""
        if lock_text != old_lock:
            print(f"  Would update: {LOCK_FILE}")
            _print_diff(old_lock, lock_text, LOCK_FILE)
        else:
            print(f"  No changes: {LOCK_FILE}")
    else:
        # Update Dockerfiles
        print("Updating Dockerfiles...")
        for df, (old, new) in rewritten.items():
            relpath = os.path.relpath(df, root)
            if new != old:
                with open(df, "w") as f:
                    f.write(new)
                print(f"  Updated: {relpath}")
            else:
                print(f"  No changes: {relpath}")

        # Write lock file
        with open(lock_path, "w") as f:
            f.write(lock_text)
        print(f"\nWrote {lock_path}")

    # Summary
    print(f"\nSummary: {pinned}/{total} pinned, {signed}/{total} cosign verified")

    if pinned < total:
        print("ERROR: Some images could not be pinned!")
    if signed < total:
        print(
            "ERROR: Some images did not verify against their pinned signer; "
            "lib/verify_base_images.py would fail this lock."
        )
    for err in rewrite_errors:
        print(f"ERROR: {err}")
    if failed:
        print("Nothing was written. Fix the errors above and re-run.")
        sys.exit(1)


if __name__ == "__main__":
    main()

"""Verify the Dockerfile base images against base-images.lock.json.

Checks that every FROM line is pinned by digest, and that each pinned
digest is the one base-images.lock.json records for that image (and that
neither side has an image the other lacks). A Dependabot base-image PR
changes only the Dockerfile, so it fails here until the lock is
regenerated with lib/pin_base_images.py.

Then verifies, with cosign, that every locked digest is signed by the
identity pinned for its registry (TRUSTED_SIGNERS): for cgr.dev/chainguard,
Chainguard's release workflow. A missing cosign, an unsigned image, a
registry with no pinned signer, or a signature from anyone else fails the
check.

This is a CI check: it validates structure and provenance. It does NOT
re-resolve tags to digests from registries.
"""

import glob
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Iterator
from typing import Any, NamedTuple

# Every FROM line, as Docker reads it: the keyword, any flags
# (--platform=...), the image reference, and the rest of the line. The rest
# is matched loosely so that no FROM line escapes the checks; whether it can
# be rewritten (pin_base_images.py) is decided by REWRITABLE_TAIL_RE.
FROM_LINE_RE = re.compile(
    r"^(?P<keyword>FROM\s+)"       # FROM keyword
    r"(?P<flags>(?:--\S+\s+)*)"    # optional flags, e.g. --platform=...
    r"(?P<ref>\S+)"                # image reference
    r"(?P<tail>.*)$",              # alias, comment, anything else
    re.IGNORECASE,
)
# The tail of a FROM line pin_base_images.py can rewrite: an optional
# AS alias and an optional comment.
REWRITABLE_TAIL_RE = re.compile(
    r"^(?P<alias>\s+AS\s+\S+)?"    # optional AS alias
    r"(?P<comment>\s*#.*)?"        # optional comment
    r"\s*$",
    re.IGNORECASE,
)

PINNED_RE = re.compile(r"^(?P<base>[^@]+)@(?P<digest>sha256:[a-f0-9]{64})$")

LOCK_FILE = "base-images.lock.json"
FIX_HINT = (
    "Run 'python3 lib/pin_base_images.py' on this branch and commit the "
    "resulting Dockerfile and base-images.lock.json (see \"Base image "
    "updates from Dependabot\" in README.md)."
)
COSIGN_HINT = (
    "Every base image must verify with cosign against the signer pinned for "
    "its registry (TRUSTED_SIGNERS). Check cosign is on PATH and the "
    "registry is reachable; if the signature itself fails, do not merge: "
    "the image is not the one its publisher signed."
)


def find_dockerfiles(root: str) -> list[str]:
    patterns = ["**/Dockerfile", "**/Dockerfile.*", "**/Dockerfile_*"]
    files: set[str] = set()
    for pattern in patterns:
        files.update(glob.glob(os.path.join(root, pattern), recursive=True))
    return sorted(files)


class FromRef(NamedTuple):
    """One FROM line's image reference.

    `base` is the reference without any digest: everything before the
    first '@'. `digest` is set only when the reference is properly pinned
    (`<base>@sha256:<64 hex>`); for an unpinned or malformed one it is
    None, and the base is still everything before the '@'.
    """

    path: str      # the Dockerfile, as found under the root
    lineno: int    # 1-based
    line: str      # the line as read, newline included
    image_ref: str
    base: str
    digest: str | None

    def rewrite(self, new_ref: str) -> str | None:
        """The line with its image reference replaced, or None.

        None when the line has more than an AS alias and a comment after
        the reference, which pin_base_images.py leaves alone. The rewritten
        line ends in a single newline; trailing whitespace outside a comment
        is dropped.
        """
        m = FROM_LINE_RE.match(self.line)
        if not m:
            return None
        tail = REWRITABLE_TAIL_RE.match(m.group("tail"))
        if not tail:
            return None
        return (
            f"{m.group('keyword')}{m.group('flags')}{new_ref}"
            f"{tail.group('alias') or ''}{tail.group('comment') or ''}\n"
        )


def parse_from_line(path: str, lineno: int, line: str) -> FromRef | None:
    """Parse one Dockerfile line; None unless it is a FROM line to check.

    scratch and ARG-based refs ($VAR, ${VAR}) are skipped: they name no
    image that can be pinned.
    """
    m = FROM_LINE_RE.match(line)
    if not m:
        return None
    image_ref = m.group("ref")
    if image_ref.lower() == "scratch" or image_ref.startswith("$"):
        return None
    pinned = PINNED_RE.match(image_ref)
    if pinned:
        return FromRef(
            path, lineno, line, image_ref,
            pinned.group("base"), pinned.group("digest"),
        )
    return FromRef(path, lineno, line, image_ref, image_ref.split("@", 1)[0], None)


def iter_from_refs(root: str) -> Iterator[FromRef]:
    """Every checked FROM reference in every Dockerfile under `root`.

    The one FROM-line parser for both this script and pin_base_images.py,
    in Dockerfile then line order.
    """
    for df in find_dockerfiles(root):
        with open(df) as f:
            for i, line in enumerate(f, 1):
                ref = parse_from_line(df, i, line)
                if ref is not None:
                    yield ref


def _digest_pin_errors(root: str, refs: list[FromRef]) -> list[str]:
    return [
        f"{os.path.relpath(r.path, root)}:{r.lineno}: "
        f"{r.image_ref} is not digest-pinned"
        for r in refs
        if r.digest is None
    ]


def check_digest_pins(root: str) -> list[str]:
    """Check all FROM lines have @sha256: digests. Returns list of errors."""
    return _digest_pin_errors(root, list(iter_from_refs(root)))


def load_lock(root: str) -> tuple[dict[str, Any] | None, list[str]]:
    """Read base-images.lock.json once: (lock data, errors).

    The data is None, with one error, when the file is missing, unreadable,
    not JSON, or not a JSON object.
    """
    lock_path = os.path.join(root, LOCK_FILE)
    if not os.path.exists(lock_path):
        return None, [f"{LOCK_FILE} not found"]
    try:
        with open(lock_path) as f:
            lock_data = json.load(f)
    except (OSError, ValueError) as e:
        return None, [f"{LOCK_FILE} could not be read: {e}"]
    if not isinstance(lock_data, dict):
        return None, [f"{LOCK_FILE} is not a JSON object"]
    return lock_data, []


def _lock_agreement_errors(
    root: str, refs: list[FromRef], lock_data: dict[str, Any]
) -> list[str]:
    errors = []
    seen = set()
    for r in refs:
        # Unpinned: check_digest_pins reports it. Count the image as used
        # so its lock entry is not reported a second time.
        seen.add(r.base)
        if r.digest is None:
            continue
        where = f"{os.path.relpath(r.path, root)}:{r.lineno}"
        entry = lock_data.get(r.base)
        if entry is None:
            errors.append(f"{where}: {r.base} is not in {LOCK_FILE}")
            continue
        locked = entry.get("digest") if isinstance(entry, dict) else None
        if locked != r.digest:
            errors.append(
                f"{where}: {r.base} is pinned to {r.digest}, "
                f"but {LOCK_FILE} records {locked}"
            )

    errors.extend(
        f"{LOCK_FILE}: {base} is not used by any FROM line"
        for base in sorted(set(lock_data) - seen)
    )
    return errors


def check_lock_agreement(root: str) -> list[str]:
    """Check the Dockerfile digests and base-images.lock.json agree.

    Every digest-pinned FROM image must have a lock entry with the same
    digest, and every lock entry must be used by some FROM line. FROM lines
    that are not digest-pinned are left to check_digest_pins. Returns a
    list of errors.
    """
    lock_data, errors = load_lock(root)
    if lock_data is None:
        return errors
    return _lock_agreement_errors(root, list(iter_from_refs(root)), lock_data)


# The signer each registry's images must carry, as (certificate identity,
# OIDC issuer). cosign verify takes both exactly, never as regexps, so a
# signature from any other Sigstore identity fails. A base image from a
# registry not listed here is refused: there is no signer to pin it to.
#
# Chainguard's public images are signed keylessly by the release workflow of
# chainguard-images/images on main, through GitHub Actions OIDC. Read from
# the signing certificates of the pinned cgr.dev/chainguard/python digests
# and of the current :latest and :latest-dev (2026-11-22): `cosign verify
# --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*'
# <image> | jq '.[].optional | {Issuer, Subject}'`. If Chainguard changes
# its signer, this check fails closed until the pin here is updated.
# The trailing slash keeps cgr.dev/chainguard-private/... and the like out.
TRUSTED_SIGNERS = {
    "cgr.dev/chainguard/": (
        "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main",
        "https://token.actions.githubusercontent.com",
    ),
}

COSIGN_TIMEOUT = 60
# The check reaches cgr.dev, Rekor and Sigstore's TUF CDN on every PR, so a
# timeout or network failure is retried after RETRY_DELAYS seconds; a
# FINAL_ERRORS answer is not.
RETRY_DELAYS = (2, 5)
COSIGN_ATTEMPTS = len(RETRY_DELAYS) + 1
# cosign errors that are a final answer, not a network blip: a signature
# that isn't the pinned signer's, no signature at all, or no such digest.
# Retrying won't change them. Matched anywhere in stderr, since with several
# signatures cosign puts per-signature errors on later lines.
FINAL_ERRORS = (
    "no matching signatures",
    "no signatures found",
    "MANIFEST_UNKNOWN",
)
UNSIGNED = "records it as not cosign-signed"


def signer_for(image: str) -> tuple[str, str] | None:
    """The (identity, issuer) an image must be signed by, or None.

    `image` is a fully qualified reference (registry included), with or
    without a tag or digest.
    """
    for prefix, signer in TRUSTED_SIGNERS.items():
        if image.startswith(prefix):
            return signer
    return None


def cosign_verify(image_with_digest: str) -> tuple[bool, str]:
    """Verify `image_with_digest` was signed by its registry's pinned signer.

    Returns (ok, detail). Never raises for a cosign failure: a missing
    cosign, a timeout, an unlisted registry and a wrong signer all come
    back as (False, reason).
    """
    signer = signer_for(image_with_digest)
    if signer is None:
        return False, (
            "no pinned signer for this registry (TRUSTED_SIGNERS in "
            "lib/verify_base_images.py)"
        )
    identity, issuer = signer
    args = [
        "cosign", "verify",
        "--certificate-identity", identity,
        "--certificate-oidc-issuer", issuer,
        image_with_digest,
    ]
    detail = ""
    for attempt in range(COSIGN_ATTEMPTS):
        if attempt:
            time.sleep(RETRY_DELAYS[attempt - 1])
        try:
            result = subprocess.run(
                args, capture_output=True, text=True, timeout=COSIGN_TIMEOUT,
                check=False,
            )
        except FileNotFoundError:
            return False, "cosign not installed"
        except subprocess.TimeoutExpired:
            detail = f"verification timed out after {COSIGN_TIMEOUT}s"
            continue
        if result.returncode == 0:
            # The identity is not in the detail: it is printed, and CodeQL
            # reads the issuer URL as a secret (clear-text logging).
            return True, "verified against the pinned signer"
        lines = result.stderr.strip().splitlines()
        detail = lines[-1] if lines else f"cosign exited {result.returncode}"
        if any(e in result.stderr for e in FINAL_ERRORS):
            break
    return False, detail


def _cosign_ref(ref: str, digest: str) -> str:
    """The fully qualified ref@digest cosign needs for a lock key."""
    parts = ref.split("/")
    if "." not in parts[0] and len(parts) <= 2:  # noqa: PLR2004 - [namespace/]name
        # Docker Hub image
        repo = ref if "/" in ref else f"library/{ref}"
        return f"docker.io/{repo.split(':')[0]}@{digest}"
    return f"{ref.split(':', 1)[0]}@{digest}"


def check_cosign_signatures(lock_data: dict[str, Any]) -> list[str]:
    """Verify every lock entry's digest against its pinned signer.

    Returns a list of errors. Every base image must verify: an entry the
    lock records as unsigned is an error too, so `"cosign_signed": false`
    can't be used to skip the check. `lock_data` is the lock as load_lock
    read it, once check_digest_pins and check_lock_agreement have passed
    on it, so it is a JSON object of entries with digests.
    """
    errors = []
    for ref, info in sorted(lock_data.items()):
        if not info.get("cosign_signed"):
            errors.append(
                f"{ref}: {LOCK_FILE} {UNSIGNED}; every base image must "
                f"carry a signature from its pinned signer"
            )
            continue
        ok, detail = cosign_verify(_cosign_ref(ref, info["digest"]))
        if ok:
            print(f"  Cosign OK: {ref} ({detail})")
        else:
            errors.append(f"{ref}: cosign verification failed: {detail}")
    return errors


def main(root: str | None = None) -> int:
    if root is None:
        root = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
    os.chdir(root)

    # Parse the Dockerfiles and read the lock once; every check below works
    # from the same data.
    refs = list(iter_from_refs(root))
    lock_data, lock_errors = load_lock(root)

    # Check 1: Digest pins (mandatory)
    print("Checking digest pins...")
    errors = _digest_pin_errors(root, refs)
    if errors:
        for err in errors:
            print(f"  ERROR: {err}")
    else:
        print("  All FROM lines are digest-pinned.")

    # Check 2: Dockerfile digests match the lock (mandatory). The cosign
    # check below verifies the lock's digests, so a stale lock would have
    # it vouch for images the Dockerfile no longer uses.
    print(f"\nChecking Dockerfile digests against {LOCK_FILE}...")
    if lock_data is not None:
        lock_errors = _lock_agreement_errors(root, refs, lock_data)
    if lock_errors:
        for err in lock_errors:
            print(f"  ERROR: {err}")
    else:
        print(f"  Dockerfile digests match {LOCK_FILE}.")

    # Check 3: Cosign signatures (mandatory). Only once both checks pass:
    # on a malformed lock this would crash, and on a stale lock or an
    # unpinned FROM it would verify digests the Dockerfile does not use.
    print("\nChecking cosign signatures...")
    cosign_errors: list[str] = []
    if errors or lock_errors or lock_data is None:
        print("  Skipped until the checks above pass.")
    else:
        cosign_errors = check_cosign_signatures(lock_data)
        if cosign_errors:
            for err in cosign_errors:
                print(f"  ERROR: {err}")
        else:
            print("  Every base image is signed by its pinned signer.")

    if errors or lock_errors or cosign_errors:
        print(
            f"\n{len(errors)} digest pin error(s), "
            f"{len(lock_errors)} lock mismatch error(s), "
            f"{len(cosign_errors)} signature error(s) found."
        )
        only_unsigned = cosign_errors and all(
            UNSIGNED in e for e in cosign_errors
        )
        if errors or lock_errors or only_unsigned:
            print(FIX_HINT)
        if only_unsigned:
            print(
                "If the regenerated lock still records an image as unsigned, "
                "do not merge: it did not verify against its pinned signer."
            )
        elif cosign_errors:
            print(COSIGN_HINT)
        return 1

    print("\nAll base image checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

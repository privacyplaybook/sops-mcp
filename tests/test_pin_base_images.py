"""lib/pin_base_images.py: the shared FROM parser, and no writes on failure."""

import importlib.util
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LIB = ROOT / "lib"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, LIB / f"{name}.py")
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


# The pinner imports requests, a maintainer-only dependency that CI's test
# environment need not have. These tests never reach the network.
try:
    import requests  # noqa: F401
except ImportError:
    sys.modules["requests"] = types.ModuleType("requests")

verifier = _load("verify_base_images")
pinner = _load("pin_base_images")

DEV = "cgr.dev/chainguard/python:latest-dev"
RUN = "cgr.dev/chainguard/python:latest"
OLD_DEV = "sha256:" + "1" * 64
OLD_RUN = "sha256:" + "2" * 64
NEW_DEV = "sha256:" + "a" * 64
NEW_RUN = "sha256:" + "b" * 64

DOCKERFILE = f"FROM {DEV}@{OLD_DEV} AS build\nRUN true\nFROM {RUN}@{OLD_RUN}\n"


def _entry(digest, signed=True):
    return {
        "cosign_detail": "verified against the pinned signer",
        "cosign_signed": signed,
        "digest": digest,
        "used_in": ["Dockerfile"],
    }


LOCK_TEXT = json.dumps(
    {DEV: _entry(OLD_DEV), RUN: _entry(OLD_RUN)}, indent=2, sort_keys=True
)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch) -> Path:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "Dockerfile").write_text(DOCKERFILE)
    (tmp_path / "base-images.lock.json").write_text(LOCK_TEXT)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _registry(monkeypatch, digests: dict, unsigned: frozenset = frozenset()):
    """Fake the registry (tag -> digest, or None) and cosign.

    cosign refs carry no tag, so `unsigned` names digests, not tags.
    """
    monkeypatch.setattr(pinner, "resolve_digest", digests.get)

    def _cosign(image):
        if image.rsplit("@", 1)[1] in unsigned:
            return False, "no matching signatures"
        return True, "verified against the pinned signer"

    monkeypatch.setattr(pinner, "check_cosign", _cosign)


def _snapshot(root: Path) -> dict:
    return {p.name: p.read_bytes() for p in sorted(root.iterdir()) if p.is_file()}


def test_success_writes_both_files(repo: Path, monkeypatch, capsys) -> None:
    _registry(monkeypatch, {DEV: NEW_DEV, RUN: NEW_RUN})
    pinner.main()
    out = capsys.readouterr().out
    assert (repo / "Dockerfile").read_text() == (
        f"FROM {DEV}@{NEW_DEV} AS build\nRUN true\nFROM {RUN}@{NEW_RUN}\n"
    )
    lock = json.loads((repo / "base-images.lock.json").read_text())
    assert lock[DEV]["digest"] == NEW_DEV
    assert lock[RUN]["digest"] == NEW_RUN
    assert "Updated: Dockerfile" in out
    assert "Wrote " in out
    assert "Summary: 2/2 pinned, 2/2 cosign verified" in out
    # The verifier agrees with what the pinner wrote.
    monkeypatch.setattr(verifier, "check_cosign_signatures", lambda lock_data: [])
    assert verifier.main(str(repo)) == 0


FAILURES = {
    "could not be pinned": ({DEV: NEW_DEV}, frozenset()),
    "did not verify": ({DEV: NEW_DEV, RUN: NEW_RUN}, frozenset({NEW_RUN})),
}


@pytest.mark.parametrize("error", FAILURES)
def test_failure_writes_nothing(repo: Path, monkeypatch, capsys, error) -> None:
    """#82: a failed pin or verify leaves the Dockerfile and lock alone."""
    _registry(monkeypatch, *FAILURES[error])
    before = _snapshot(repo)
    with pytest.raises(SystemExit) as exc:
        pinner.main()
    assert exc.value.code == 1
    assert _snapshot(repo) == before
    out = capsys.readouterr().out
    assert error in out
    assert "Nothing was written" in out
    assert "Wrote " not in out
    assert "Updated: " not in out
    # What it would have changed is shown as a diff.
    assert "Would update: Dockerfile" in out
    assert f"+FROM {DEV}@{NEW_DEV} AS build" in out
    assert "Would update: base-images.lock.json" in out


def test_failure_does_not_create_a_missing_lock(repo: Path, monkeypatch) -> None:
    (repo / "base-images.lock.json").unlink()
    _registry(monkeypatch, {DEV: NEW_DEV})
    with pytest.raises(SystemExit):
        pinner.main()
    assert not (repo / "base-images.lock.json").exists()
    assert (repo / "Dockerfile").read_text() == DOCKERFILE


def test_null_digest_shows_in_the_lock_diff(repo: Path, monkeypatch, capsys) -> None:
    _registry(monkeypatch, {DEV: NEW_DEV})
    with pytest.raises(SystemExit):
        pinner.main()
    assert '+    "digest": null' in capsys.readouterr().out


def test_platform_flag_is_pinned(repo: Path, monkeypatch) -> None:
    """R2-5: a --platform line is pinned, and the verifier then accepts it."""
    (repo / "Dockerfile").write_text(
        f"FROM --platform=$BUILDPLATFORM {DEV} AS build\nFROM {RUN}\n"
    )
    _registry(monkeypatch, {DEV: NEW_DEV, RUN: NEW_RUN})
    pinner.main()
    assert (repo / "Dockerfile").read_text() == (
        f"FROM --platform=$BUILDPLATFORM {DEV}@{NEW_DEV} AS build\n"
        f"FROM {RUN}@{NEW_RUN}\n"
    )
    monkeypatch.setattr(verifier, "check_cosign_signatures", lambda lock_data: [])
    assert verifier.main(str(repo)) == 0


def test_malformed_digest_is_repinned_on_its_base(repo: Path, monkeypatch) -> None:
    """R2-6: both scripts read the base of a malformed digest the same way."""
    (repo / "Dockerfile").write_text(DOCKERFILE.replace(OLD_RUN, OLD_RUN + "x"))
    looked_up = []

    def _resolve(ref):
        looked_up.append(ref)
        return {DEV: NEW_DEV, RUN: NEW_RUN}.get(ref)

    _registry(monkeypatch, {})
    monkeypatch.setattr(pinner, "resolve_digest", _resolve)
    pinner.main()
    assert sorted(looked_up) == [RUN, DEV]
    assert f"FROM {RUN}@{NEW_RUN}\n" in (repo / "Dockerfile").read_text()
    monkeypatch.setattr(verifier, "check_cosign_signatures", lambda lock_data: [])
    assert verifier.main(str(repo)) == 0


@pytest.mark.parametrize("sep", ["\x0c", "\x0b", "\x1c", "\x85", "\u2028", "\u2029"])
def test_line_numbers_ignore_other_line_breaks(repo: Path, monkeypatch, sep) -> None:
    """Only \\n ends a line, as in iter_from_refs, so the FROM line is the
    one rewritten, never the line before it."""
    dockerfile = (
        f"FROM {DEV}@{OLD_DEV} AS build\n# a{sep}b\nRUN true\nFROM {RUN}@{OLD_RUN}\n"
    )
    (repo / "Dockerfile").write_text(dockerfile)
    _registry(monkeypatch, {DEV: NEW_DEV, RUN: NEW_RUN})
    pinner.main()
    assert (repo / "Dockerfile").read_text() == (
        f"FROM {DEV}@{NEW_DEV} AS build\n# a{sep}b\nRUN true\nFROM {RUN}@{NEW_RUN}\n"
    )


def test_unrewritable_line_fails_without_writing(
    repo: Path, monkeypatch, capsys
) -> None:
    dockerfile = f"FROM {DEV} AS build extra\nFROM {RUN}@{OLD_RUN}\n"
    (repo / "Dockerfile").write_text(dockerfile)
    _registry(monkeypatch, {DEV: NEW_DEV, RUN: NEW_RUN})
    before = _snapshot(repo)
    with pytest.raises(SystemExit) as exc:
        pinner.main()
    assert exc.value.code == 1
    assert _snapshot(repo) == before
    assert "Dockerfile:1: can't rewrite this FROM line" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        # As before #54: alias and comment kept, a trailing newline ensured,
        # and trailing whitespace dropped unless it is part of a comment.
        (f"FROM {DEV}@{OLD_DEV} AS build  # stage  \n",
         f"FROM {DEV}@{NEW_DEV} AS build  # stage  \n"),
        (f"FROM {DEV}  \r\n", f"FROM {DEV}@{NEW_DEV}\n"),
        (f"from {DEV} as b", f"from {DEV}@{NEW_DEV} as b\n"),
    ],
)
def test_rewrite_keeps_alias_and_comment(line, expected) -> None:
    ref = verifier.parse_from_line("Dockerfile", 1, line)
    assert ref is not None
    assert ref.rewrite(f"{DEV}@{NEW_DEV}") == expected


def test_pinner_uses_the_shared_parser() -> None:
    """One FROM parser for both scripts (#54): the pinner has none of its own."""
    assert pinner.iter_from_refs is verifier.iter_from_refs
    assert not hasattr(pinner, "FROM_RE")
    assert not hasattr(pinner, "extract_from_refs")

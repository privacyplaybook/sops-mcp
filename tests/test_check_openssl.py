"""lib/check_openssl.py, the Dockerfile's build-time OpenSSL floor."""

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load_guard():
    spec = importlib.util.spec_from_file_location(
        "check_openssl", ROOT / "lib" / "check_openssl.py"
    )
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


guard = _load_guard()


def _record(name: str, version: str) -> str:
    # The fields apk writes around P: and V: in a real record.
    return f"C:Q1abc=\nP:{name}\nV:{version}\nA:x86_64\nS:1234\nT:{name}\n"


def _db(tmp_path: Path, *packages: tuple[str, str]) -> str:
    db = tmp_path / "installed"
    db.write_text("\n".join(_record(n, v) for n, v in packages) + "\n")
    return str(db)


BASE = (("glibc", "2.42-r5"), ("python-3.15", "3.15.2_git20261204-r0"))


def test_fixed_openssl_passes(tmp_path: Path) -> None:
    db = _db(
        tmp_path,
        *BASE,
        ("openssl-4.0-libcrypto", "4.0.4-r0"),
        ("openssl-4.0-libssl", "4.0.4-r0"),
    )
    assert guard.main([db]) == 0


def test_vulnerable_openssl_fails(tmp_path: Path, capsys) -> None:
    # The v0.12.1 image's versions.
    db = _db(
        tmp_path,
        *BASE,
        ("openssl-4.0-libcrypto", "4.0.3-r8"),
        ("openssl-4.0-libssl", "4.0.3-r8"),
    )
    assert guard.main([db]) == 1
    out = capsys.readouterr().out
    assert "openssl-4.0-libcrypto 4.0.3-r8 is older than 4.0.4-r0" in out
    assert "openssl-4.0-libssl 4.0.3-r8 is older than 4.0.4-r0" in out


def test_one_stale_library_fails(tmp_path: Path, capsys) -> None:
    db = _db(
        tmp_path,
        ("openssl-4.0-libcrypto", "4.0.4-r0"),
        ("openssl-4.0-libssl", "4.0.3-r8"),
    )
    assert guard.main([db]) == 1
    assert "openssl-4.0-libssl 4.0.3-r8" in capsys.readouterr().out


@pytest.mark.parametrize(
    "missing", ["openssl-4.0-libcrypto", "openssl-4.0-libssl"]
)
def test_missing_library_fails(tmp_path: Path, missing: str) -> None:
    present = {"openssl-4.0-libcrypto", "openssl-4.0-libssl"} - {missing}
    db = _db(tmp_path, *BASE, *((n, "4.0.4-r0") for n in present))
    assert guard.main([db]) == 1


def test_unreadable_database_fails(tmp_path: Path) -> None:
    assert guard.main([str(tmp_path / "absent")]) == 1


def test_unparseable_version_fails(tmp_path: Path, capsys) -> None:
    db = _db(
        tmp_path,
        ("openssl-4.0-libcrypto", "4.0.4-r0"),
        ("openssl-4.0-libssl", "garbage"),
    )
    assert guard.main([db]) == 1
    assert "unparseable" in capsys.readouterr().out


def test_unrelated_openssl_package_is_ignored(tmp_path: Path) -> None:
    # Not a library: its own version line, not held to the floor.
    db = _db(
        tmp_path,
        ("openssl-provider-legacy-allowed", "1.0-r0"),
        ("openssl-4.0-libcrypto", "4.0.4-r0"),
        ("openssl-4.0-libssl", "4.0.4-r0"),
    )
    assert guard.main([db]) == 0


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("4.0.3-r8", "4.0.4-r0"),
        ("4.0.4-r0", "4.0.4-r1"),
        ("4.0.4-r9", "4.0.10-r0"),
        ("4.0.4", "4.0.4.1"),
        ("4.0.9-r3", "4.1-r0"),
        ("4.0.4_rc1-r0", "4.0.4-r0"),
        ("4.0.4_alpha1", "4.0.4_beta1"),
        ("4.0.4-r0", "4.0.4_p1-r0"),
        ("4.0.4-r0", "4.0.4a-r0"),
    ],
)
def test_apk_version_order(lower: str, higher: str) -> None:
    assert guard.version_key(lower) < guard.version_key(higher)


def test_equal_versions() -> None:
    assert guard.version_key("4.0.4-r0") == guard.version_key("4.0.4")

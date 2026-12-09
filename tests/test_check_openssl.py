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


@pytest.mark.parametrize("missing", ["openssl-4.0-libcrypto", "openssl-4.0-libssl"])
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


FIXED = (
    ("openssl-4.0-libcrypto", "4.0.4-r0"),
    ("openssl-4.0-libssl", "4.0.4-r0"),
)


def test_non_utf8_file_path_is_tolerated(tmp_path: Path) -> None:
    db = tmp_path / "installed"
    text = "".join(_record(n, v) + "\n" for n, v in FIXED)
    db.write_bytes(text.encode() + b"C:Q1x=\nP:other\nV:1-r0\nF:usr/share/caf\xe9\n")
    assert guard.main([str(db)]) == 0


@pytest.mark.parametrize(
    ("flag", "attr"),
    [("--cryptography", "cryptography_openssl"), ("--loaded", "loaded_openssl")],
)
def test_upstream_openssl_below_floor_fails(
    tmp_path: Path, monkeypatch, capsys, flag: str, attr: str
) -> None:
    # cryptography 50.0.2's wheel bundles this one.
    monkeypatch.setattr(guard, attr, lambda: "OpenSSL 4.0.3 29 Sep 2026")
    db = _db(tmp_path, *FIXED)
    assert guard.main([flag, db]) == 1
    assert "4.0.3 is older than 4.0.4-r0" in capsys.readouterr().out


@pytest.mark.parametrize("flag", ["--cryptography", "--loaded"])
@pytest.mark.parametrize(
    "text", ["OpenSSL 4.0.4 1 Dec 2026", "OpenSSL 4.1.1 1 Dec 2026"]
)
def test_upstream_openssl_at_or_above_floor_passes(
    tmp_path: Path, monkeypatch, flag: str, text: str
) -> None:
    monkeypatch.setattr(guard, "cryptography_openssl", lambda: text)
    monkeypatch.setattr(guard, "loaded_openssl", lambda: text)
    assert guard.main([flag, _db(tmp_path, *FIXED)]) == 0


def test_unparseable_upstream_version_fails(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(guard, "cryptography_openssl", lambda: "LibreSSL 4.1.0")
    assert guard.main(["--cryptography", _db(tmp_path, *FIXED)]) == 1


def test_cryptography_not_importable_fails(tmp_path: Path, monkeypatch) -> None:
    def missing() -> str:
        raise ImportError("No module named 'cryptography'")

    monkeypatch.setattr(guard, "cryptography_openssl", missing)
    assert guard.main(["--cryptography", _db(tmp_path, *FIXED)]) == 1


def test_unknown_option_fails(tmp_path: Path) -> None:
    assert guard.main(["--crytography", _db(tmp_path, *FIXED)]) == 2


def test_real_cryptography_backend_reports_a_version() -> None:
    # Whatever cryptography ci.yml resolves (not the locked one: only the
    # image build in image.yml imports the shipped wheel) still has the
    # probe's import path, and its answer parses.
    assert guard.upstream_version(guard.cryptography_openssl())


def test_dockerfile_runs_the_check_in_the_final_stage() -> None:
    # The script is only a guard if the shipped stage runs it, with every
    # check switched on, against the image's apk database.
    dockerfile = (ROOT / "Dockerfile").read_text()
    final_stage = dockerfile[dockerfile.rindex("\nFROM ") :]
    expected = (
        "RUN --mount=type=bind,source=lib/check_openssl.py,"
        "target=/tmp/check_openssl.py \\\n"
        '    ["/opt/venv/bin/python", "-I", "/tmp/check_openssl.py", '
        '"--loaded", "--cryptography", "/usr/lib/apk/db/installed"]'
    )
    assert expected in final_stage


@pytest.mark.parametrize(
    "text",
    [
        "OpenSSL 4.0.4-dev",
        "OpenSSL 4.0.4-alpha1 1 Nov 2026",
        "OpenSSL 4.1.0 1 Oct 2026",  # 4.1 line, below its floor 4.1.1
        "OpenSSL 4.2.0 1 Jan 2027",  # a line with no floor listed
        "OpenSSL 3.5.4 30 Sep 2025",  # an older line, not listed
    ],
)
def test_prerelease_or_unlisted_line_fails(
    tmp_path: Path, monkeypatch, text: str
) -> None:
    monkeypatch.setattr(guard, "cryptography_openssl", lambda: text)
    assert guard.main(["--cryptography", _db(tmp_path, *FIXED)]) == 1


def test_apk_package_on_newer_line_below_its_floor_fails(tmp_path: Path) -> None:
    db = _db(
        tmp_path,
        ("openssl-4.1-libcrypto", "4.1.0-r0"),
        ("openssl-4.1-libssl", "4.1.1-r0"),
    )
    assert guard.main([db]) == 1


@pytest.mark.parametrize("error", [AttributeError("gone"), OSError("no .so")])
def test_probe_error_is_reported_not_raised(
    tmp_path: Path, monkeypatch, capsys, error: Exception
) -> None:
    def broken() -> str:
        raise error

    monkeypatch.setattr(guard, "loaded_openssl", broken)
    assert guard.main(["--loaded", _db(tmp_path, *FIXED)]) == 1
    assert "can't read it" in capsys.readouterr().out

"""Fail the image build if any OpenSSL in the image is older than a floor.

Run in the Dockerfile's final stage, so the build itself fails when the
image would still ship a vulnerable OpenSSL. The image has two:

- the base image's, from Wolfi packages. The runtime stage is distroless
  (no apk binary), so this reads the package database directly:
  `/usr/lib/apk/db/installed`, the file Grype also scans. With `--loaded`
  it also checks the libssl the `ssl` module actually loaded, in case a
  library file and the database disagree.
- the copy statically linked into the `cryptography` wheel, which apk
  doesn't know about and Grype doesn't see. `--cryptography` checks it;
  run with the venv's interpreter so it imports the shipped wheel.

    /opt/venv/bin/python -I lib/check_openssl.py --loaded --cryptography \
        /usr/lib/apk/db/installed

Every installed libcrypto and libssl package (`openssl-4.0-libcrypto`,
`openssl-4.0-libssl`, or an unversioned `libcrypto3` / `libssl3`), and
each OpenSSL the options name, must be at or above the floor for its
release line (FLOORS, by major.minor), compared as apk compares versions.
Fail-closed: a version on a line FLOORS doesn't list fails (an older line
such as 3.x may have its own fix, a newer one may not have it yet), as does
a pre-release ("4.0.4-dev"); add the line's floor deliberately.

Exits 1 naming each OpenSSL below its floor, on an unlisted line, with a
version this can't parse, or that can't be probed; if the database can't
be read or has no libcrypto or no libssl package at all (a moved database,
or a renamed package, must not pass). Exits 2 on an unknown option.

The default and `--loaded` use only the standard library (the runtime
image is distroless). `--cryptography` imports the `cryptography` package,
so run it with the venv's interpreter (`/opt/venv/bin/python -I`), not
`/usr/bin/python3`.
"""

import re
import sys

# Floor per OpenSSL release line, (major, minor) -> first fixed version.
# 4.0.4 (Wolfi 4.0.4-r0) fixes the Chainguard advisories (CGA-*) published
# against Wolfi's openssl-4.0 4.0.3-r8, the version in v0.12.1's image (OSV,
# ecosystem Wolfi, package openssl-4.0). 4.1.1 is the 4.1 line's release
# of the same date (1 Dec 2026). Upstream versions (the loaded library,
# cryptography's bundled copy) are compared without the package revision.
FLOORS = {(4, 0): "4.0.4-r0", (4, 1): "4.1.1-r0"}

DEFAULT_DB = "/usr/lib/apk/db/installed"

# openssl-4.0-libcrypto, openssl-libssl, libcrypto3, libssl3, ...
OPENSSL_LIB = re.compile(r"^(?:openssl(?:-\d+(?:\.\d+)*)?-)?lib(crypto|ssl)\d*$")

# apk's version grammar: digits[.digits]*[letter](_suffix[digits])*[-rN].
VERSION = re.compile(
    r"^(?P<nums>\d+(?:\.\d+)*)"
    r"(?P<letter>[a-z]?)"
    r"(?P<suffixes>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)"
    r"(?:-r(?P<rel>\d+))?$"
)
SUFFIX = re.compile(r"_(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)")
# Pre-release suffixes sort below no suffix (0); the rest above it.
SUFFIX_RANK = {
    "alpha": -4,
    "beta": -3,
    "pre": -2,
    "rc": -1,
    "cvs": 1,
    "svn": 2,
    "git": 3,
    "hg": 4,
    "p": 5,
}


def version_key(version: str) -> tuple:
    """Sort key for an apk version string. ValueError if it doesn't parse."""
    match = VERSION.match(version)
    if not match:
        raise ValueError(f"unparseable apk version {version!r}")
    nums = tuple(int(n) for n in match["nums"].split("."))
    letter = ord(match["letter"]) if match["letter"] else 0
    suffixes = tuple(
        (SUFFIX_RANK[name], int(num or 0))
        for name, num in SUFFIX.findall(match["suffixes"])
    )
    # No suffix ranks as (0, 0): above pre-releases, below _p and friends.
    # The trailing (0, 0) makes "1.0" vs "1.0_p1" compare on the suffix.
    return (nums, letter, (*suffixes, (0, 0)), int(match["rel"] or 0))


def installed_packages(text: str) -> list[tuple[str, str]]:
    """(name, version) for each package record in an apk installed database."""
    packages = []
    for record in re.split(r"\n\s*\n", text):
        fields = {}
        for line in record.splitlines():
            key, sep, value = line.partition(":")
            if sep and len(key) == 1 and key not in fields:
                fields[key] = value
        if "P" in fields:
            packages.append((fields["P"], fields.get("V", "")))
    return packages


def upstream_version(text: str) -> str:
    """ "4.0.3" from an "OpenSSL 4.0.3 29 Sep 2026" string.

    A suffix on the version ("4.0.4-dev", "4.0.4-alpha1") is a pre-release
    and doesn't parse, so it fails rather than passing as 4.0.4.
    """
    match = re.match(r"OpenSSL (\d+\.\d+\.\d+)(?: |$)", text)
    if not match:
        raise ValueError(f"unparseable OpenSSL version {text!r}")
    return match[1]


def below_floor(version: str) -> str | None:
    """Why `version` (apk or upstream form) fails its line's floor, or None."""
    key = version_key(version)
    line = key[0][:2]
    floor = FLOORS.get(line)
    if floor is None:
        listed = ", ".join(".".join(map(str, k)) for k in FLOORS)
        return (
            f"{version} is on OpenSSL line {'.'.join(map(str, line))}, "
            f"which has no floor (listed: {listed})"
        )
    if key < version_key(floor):
        return f"{version} is older than {floor}"
    return None


def check_upstream(label: str, probe, bad: list[str], checked: list[str]) -> None:
    try:
        text = probe()
    except Exception as exc:  # any probe failure fails the check
        bad.append(f"{label}: can't read it: {type(exc).__name__}: {exc}")
        return
    checked.append(f"{label}: {text}")
    try:
        reason = below_floor(upstream_version(text))
    except ValueError as exc:
        bad.append(f"{label}: {exc}")
        return
    if reason:
        bad.append(f"{label} ({text}): {reason}")


def loaded_openssl() -> str:
    import ssl  # noqa: PLC0415 - only for --loaded

    return ssl.OPENSSL_VERSION


def cryptography_openssl() -> str:
    from cryptography.hazmat.backends.openssl import (  # noqa: PLC0415
        backend,
    )

    return backend.openssl_version_text()


def main(args: list[str]) -> int:
    flags = {a for a in args if a.startswith("--")}
    unknown = flags - {"--loaded", "--cryptography"}
    if unknown:
        print(f"Unknown option(s): {sorted(unknown)}")
        return 2
    paths = [a for a in args if not a.startswith("--")]
    db = paths[0] if paths else DEFAULT_DB
    try:
        # File-path lines in the database are raw bytes; only P: and V:
        # are read, so undecodable bytes elsewhere must not stop the check.
        with open(db, encoding="utf-8", errors="surrogateescape") as handle:
            text = handle.read()
    except OSError as exc:
        print(f"Can't read the apk database {db}: {exc}")
        return 1

    bad: list[str] = []
    kinds = set()
    checked: list[str] = []
    for name, version in installed_packages(text):
        match = OPENSSL_LIB.match(name)
        if not match:
            continue
        kinds.add(match[1])
        checked.append(f"{name}-{version}")
        try:
            reason = below_floor(version)
            if reason:
                bad.append(f"{name} {reason}")
        except ValueError as exc:
            bad.append(f"{name}: {exc}")

    bad.extend(
        f"no lib{kind} package in {db}: nothing was checked"
        for kind in ("crypto", "ssl")
        if kind not in kinds
    )

    if "--loaded" in flags:
        check_upstream("ssl module's OpenSSL", loaded_openssl, bad, checked)
    if "--cryptography" in flags:
        check_upstream(
            "cryptography's bundled OpenSSL", cryptography_openssl, bad, checked
        )

    if bad:
        print("OpenSSL check FAILED:")
        for line in bad:
            print(f"  {line}")
        return 1
    print(f"OpenSSL OK: {'; '.join(checked)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""Fail the image build if the image's OpenSSL is older than a floor.

Run in the Dockerfile's final stage, so the build itself fails when the
image would still ship a vulnerable OpenSSL. The runtime stage is
distroless (no apk binary), so this reads Wolfi's package database
directly: `/usr/lib/apk/db/installed`, the file Grype also scans.

    python3 lib/check_openssl.py /usr/lib/apk/db/installed

Every installed libcrypto and libssl package (`openssl-4.0-libcrypto`,
`openssl-4.0-libssl`, or an unversioned `libcrypto3` / `libssl3`) must be
at or above MINIMUM, compared as apk compares versions. Exits non-zero
naming each package below it or with a version this can't parse, or if
the database has no libcrypto or no libssl package at all (a moved
database, or a renamed package, must not pass). Fail-closed: a package on
an older OpenSSL line (3.x) fails too, even if that line has its own fix;
change MINIMUM deliberately if the image ever moves to one.

Standard library only: the runtime image is distroless.
"""

import re
import sys

# 4.0.4-r0 fixes the OpenSSL advisories reported against 4.0.3-r8 in
# v0.12.1's image (owen/sops-mcp-deploy#37 on the operator's Gitea).
MINIMUM = "4.0.4-r0"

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
    "alpha": -4, "beta": -3, "pre": -2, "rc": -1,
    "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5,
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


def main(args: list[str]) -> int:
    db = args[0] if args else DEFAULT_DB
    try:
        with open(db, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        print(f"Can't read the apk database {db}: {exc}")
        return 1

    floor = version_key(MINIMUM)
    bad = []
    kinds = set()
    checked = []
    for name, version in installed_packages(text):
        match = OPENSSL_LIB.match(name)
        if not match:
            continue
        kinds.add(match[1])
        checked.append(f"{name}-{version}")
        try:
            if version_key(version) < floor:
                bad.append(f"{name} {version} is older than {MINIMUM}")
        except ValueError as exc:
            bad.append(f"{name}: {exc}")

    for kind in ("crypto", "ssl"):
        if kind not in kinds:
            bad.append(f"no lib{kind} package in {db}: nothing was checked")

    if bad:
        print("OpenSSL check FAILED:")
        for line in bad:
            print(f"  {line}")
        return 1
    print(f"OpenSSL OK (>= {MINIMUM}): {', '.join(checked)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

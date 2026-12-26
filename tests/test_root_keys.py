"""Root-key fidelity of the mutation tools (#67, #83).

Every mutation tool carries root keys it doesn't manage through unchanged
('_'-prefixed ones included), rotation keeps keys the metadata doesn't
describe, a non-string root key is a clear error rather than an internal
one, the edit tools no longer stamp an empty metadata block on a legacy
file, and sops_add_metadata warns when a derived value doesn't match.

The end-to-end tests need `sops` and `age-keygen` on PATH.
"""

import base64
import hashlib
import json
import subprocess
from pathlib import Path

import pytest
import yaml

from sops_mcp import server as server_module
from sops_mcp import sops as sops_module
from sops_mcp.authelia_hash import (
    MAX_SALT_BYTES,
    _adapted_b64decode,
    generate_authelia_pbkdf2_hash,
    verify_authelia_pbkdf2_hash,
)
from sops_mcp.domains import load_domains
from sops_mcp.secrets_derive import derivation_holds
from sops_mcp.server import SopsMcpServer
from sops_mcp.sops import SopsEncryptor, SopsError
from tests.helpers import make_domain, make_server


def _require(binary: str) -> None:
    if subprocess.run(
        ["which", binary], capture_output=True, check=False
    ).returncode != 0:
        pytest.skip(f"{binary} not installed")


@pytest.fixture
def server(tmp_path, monkeypatch):
    _require("sops")
    _require("age-keygen")
    key_file = tmp_path / "age.key"
    subprocess.run(
        ["age-keygen", "-o", str(key_file)],
        capture_output=True, text=True, check=True,
    )
    for raw in key_file.read_text().splitlines():
        line = raw.strip()
        if line.startswith("AGE-SECRET-KEY-"):
            monkeypatch.setenv("SOPS_AGE_KEY", line)
        elif line.startswith("# public key: "):
            monkeypatch.setenv(
                "SOPS_MCP_AGE_PUBLIC_KEY", line.split(": ", 1)[1]
            )
    return SopsMcpServer(SopsEncryptor(), load_domains())


def _domain(server):
    return server.domains["default"]


def _summary(result) -> str:
    return "\n".join(r.text for r in result[1:])


def _decrypt(server, result):
    return server.encryptor.decrypt(result[0].text, _domain(server))


# --- Unchanged output for an ordinary file --------------------------------
#
# A file with a metadata block, valid key names and no '_' keys must come
# out of every tool exactly as it did before this change: the same
# plaintext handed to sops (keys, order, values, block) and the same
# summary. The expectations below were captured from main at 21a52ce.


_STAMP = "<now>"


def _normalised(data):
    """The plaintext handed to encrypt(), with timestamps masked."""
    data = json.loads(json.dumps(data))
    for entry in data.get("_meta_unencrypted", {}).get("secrets", {}).values():
        if "last_rotated" in entry:
            entry["last_rotated"] = _STAMP
    return data


def _meta(**entries):
    return {"version": 1, "domain": "default", "secrets": entries}


_EXT = {"source": "external"}
_GEN = {
    "source": "generated",
    "generation": {"length": 20, "charset": "alphanumeric"},
    "last_rotated": _STAMP,
}


def _hash_of(source):
    return {
        "source": "derived",
        "derivation": {"transform": "sha256_hex", "from": source},
        "last_rotated": _STAMP,
    }


_V1_HASH = hashlib.sha256(b"ext-value-1").hexdigest()
_V2_HASH = hashlib.sha256(b"ext-value-2").hexdigest()


@pytest.fixture
async def ordinary(server, monkeypatch):
    """An ordinary file, and a list recording what each call encrypts."""
    created = await server._create_secrets({"secrets": [
        {"key_name": "API_KEY", "source": "external", "value": "ext-value-1"},
        {"key_name": "DB_PASS", "source": "generated", "length": 20},
        {"key_name": "API_KEY_HASH", "source": "derived",
         "transform": "sha256_hex", "from": "API_KEY"},
    ]})
    content = created[0].text
    db_pass = server.encryptor.decrypt(content, _domain(server))["DB_PASS"]
    calls: list = []
    real = server.encryptor.encrypt

    def recording(data, domain, **kwargs):
        calls.append(_normalised(data))
        return real(data, domain, **kwargs)

    monkeypatch.setattr(server.encryptor, "encrypt", recording)
    return content, db_pass, calls


async def test_ordinary_file_add_is_unchanged(server, ordinary):
    content, db_pass, calls = ordinary
    result = await server._add_secrets({
        "encrypted_content": content,
        "secrets": [{"key_name": "NEW_EXT", "source": "external",
                     "value": "v2"}],
    })
    assert [r.text for r in result[1:]] == [
        (
            "Secrets added:\n  NEW_EXT: external\n"
            "Preserved: API_KEY, DB_PASS, API_KEY_HASH"
        )
    ]
    assert calls == [{
        "API_KEY": "ext-value-1", "DB_PASS": db_pass,
        "API_KEY_HASH": _V1_HASH, "NEW_EXT": "v2",
        "_meta_unencrypted": _meta(
            API_KEY=_EXT, DB_PASS=_GEN, API_KEY_HASH=_hash_of("API_KEY"),
            NEW_EXT=_EXT,
        ),
    }]


async def test_ordinary_file_delete_is_unchanged(server, ordinary):
    content, _, calls = ordinary
    result = await server._delete_secrets({
        "encrypted_content": content, "key_names": ["DB_PASS"],
    })
    assert [r.text for r in result[1:]] == ["Deleted: DB_PASS"]
    assert calls == [{
        "API_KEY": "ext-value-1", "API_KEY_HASH": _V1_HASH,
        "_meta_unencrypted": _meta(
            API_KEY=_EXT, API_KEY_HASH=_hash_of("API_KEY"),
        ),
    }]


async def test_ordinary_file_rename_is_unchanged(server, ordinary):
    content, db_pass, calls = ordinary
    result = await server._rename_secret({
        "encrypted_content": content,
        "old_name": "API_KEY", "new_name": "API_TOKEN",
    })
    assert [r.text for r in result[1:]] == [
        (
            "Renamed API_KEY -> API_TOKEN\n"
            "Updated derivation references in: API_KEY_HASH"
        )
    ]
    assert calls == [{
        "API_TOKEN": "ext-value-1", "DB_PASS": db_pass,
        "API_KEY_HASH": _V1_HASH,
        "_meta_unencrypted": _meta(
            API_TOKEN=_EXT, DB_PASS=_GEN, API_KEY_HASH=_hash_of("API_TOKEN"),
        ),
    }]


async def test_ordinary_file_update_external_is_unchanged(server, ordinary):
    content, db_pass, calls = ordinary
    result = await server._update_external({
        "encrypted_content": content,
        "key_name": "API_KEY", "value": "ext-value-2",
    })
    assert [r.text for r in result[1:]] == [
        (
            "Updated external secret: API_KEY\n"
            "Recomputed (derived): API_KEY_HASH"
        ),
        (
            "Derived plaintexts (update any config files that reference "
            f"these):\nAPI_KEY_HASH = {_V2_HASH}"
        ),
    ]
    assert calls == [{
        "API_KEY": "ext-value-2", "DB_PASS": db_pass,
        "API_KEY_HASH": _V2_HASH,
        "_meta_unencrypted": _meta(
            API_KEY={**_EXT, "last_rotated": _STAMP}, DB_PASS=_GEN,
            API_KEY_HASH=_hash_of("API_KEY"),
        ),
    }]


async def test_ordinary_file_rotate_is_unchanged(server, ordinary):
    content, db_pass, calls = ordinary
    result = await server._rotate_generated({"encrypted_content": content})
    assert [r.text for r in result[1:]] == [
        (
            "Rotation complete:\n  Rotated: DB_PASS\n"
            "  Preserved: API_KEY, API_KEY_HASH"
        )
    ]
    (data,) = calls
    assert data["DB_PASS"] != db_pass
    data["DB_PASS"] = "<rotated>"
    assert data == {
        "API_KEY": "ext-value-1", "DB_PASS": "<rotated>",
        "API_KEY_HASH": _V1_HASH,
        "_meta_unencrypted": _meta(
            API_KEY=_EXT, DB_PASS=_GEN, API_KEY_HASH=_hash_of("API_KEY"),
        ),
    }


async def test_ordinary_file_rekey_is_unchanged(server, ordinary):
    content, db_pass, calls = ordinary
    result = await server._rekey({
        "encrypted_content": content, "domain": "default",
    })
    assert [r.text for r in result[1:]] == [
        (
            "Rekeyed onto domain 'default'.\n"
            "Recipients: 1 -> 1 (0 added, 0 removed)."
        )
    ]
    assert calls == [{
        "API_KEY": "ext-value-1", "DB_PASS": db_pass,
        "API_KEY_HASH": _V1_HASH,
        "_meta_unencrypted": _meta(
            API_KEY=_EXT, DB_PASS=_GEN, API_KEY_HASH=_hash_of("API_KEY"),
        ),
    }]


async def test_ordinary_partial_block_add_metadata_is_unchanged(
    server, monkeypatch
):
    """add_metadata takes a file whose block is partial; with valid names
    and no '_' keys its output is what it was."""
    domain = _domain(server)
    content = server.encryptor.encrypt(
        {"A": "va", "B": "vb", "_meta_unencrypted": _meta(A=_EXT)}, domain
    )
    calls: list = []
    real = server.encryptor.encrypt
    monkeypatch.setattr(
        server.encryptor, "encrypt",
        lambda data, d, **kw: calls.append(_normalised(data)) or real(
            data, d, **kw
        ),
    )
    result = await server._add_metadata({
        "encrypted_content": content,
        "secret_metadata": {"B": {"source": "external"}},
    })
    assert [r.text for r in result[1:]] == [
        "Added metadata:\n  B: external\nKept existing entries: A"
    ]
    assert calls == [{
        "A": "va", "B": "vb", "_meta_unencrypted": _meta(A=_EXT, B=_EXT),
    }]


# --- '_'-prefixed and other unmanaged root keys are carried through -------


_CARRIED = {
    "_LEGACY_TOKEN": "legacy-zz01",
    "_note_unencrypted": "plain-note-zz02",
    # Read as strings by the YAML 1.2 loader (#77), so carried as written.
    "on": "on-zz03",
    "yes": "yes-zz04",
    "NO": "no-zz05",
}


async def _file_with_extras(server, with_block=True):
    """A file holding API_KEY (external) plus the keys in _CARRIED, as the
    sops CLI could have made it."""
    domain = _domain(server)
    data = {"API_KEY": "ext-value-1", **_CARRIED}
    if with_block:
        data["_meta_unencrypted"] = _meta(API_KEY=_EXT)
    return server.encryptor.encrypt(data, domain, carried=dict(_CARRIED))


def _assert_carried(server, result):
    after = _decrypt(server, result)
    for key, value in _CARRIED.items():
        assert after[key] == value, key
    return after


async def test_note_unencrypted_stays_plaintext_and_unchanged(server):
    content = await _file_with_extras(server)
    raw = yaml.safe_load(content)
    assert raw["_note_unencrypted"] == "plain-note-zz02"
    assert raw["_LEGACY_TOKEN"].startswith("ENC[")


async def test_add_secrets_carries_unmanaged_keys(server):
    result = await server._add_secrets({
        "encrypted_content": await _file_with_extras(server),
        "secrets": [{"key_name": "NEW", "source": "generated"}],
    })
    after = _assert_carried(server, result)
    assert "NEW" in after
    assert "Preserved: API_KEY, _LEGACY_TOKEN" in _summary(result)
    # Still in the clear, as it was, and nothing else is.
    raw = yaml.safe_load(result[0].text)
    assert raw["_note_unencrypted"] == "plain-note-zz02"
    assert raw["_LEGACY_TOKEN"].startswith("ENC[")


async def test_delete_secrets_carries_unmanaged_keys(server):
    result = await server._delete_secrets({
        "encrypted_content": await _file_with_extras(server),
        "key_names": ["API_KEY"],
    })
    after = _assert_carried(server, result)
    assert "API_KEY" not in after


async def test_delete_secrets_can_delete_an_underscore_key(server):
    result = await server._delete_secrets({
        "encrypted_content": await _file_with_extras(server),
        "key_names": ["_LEGACY_TOKEN"],
    })
    after = _decrypt(server, result)
    assert "_LEGACY_TOKEN" not in after
    assert after["_note_unencrypted"] == "plain-note-zz02"


async def test_rename_secret_carries_unmanaged_keys(server):
    result = await server._rename_secret({
        "encrypted_content": await _file_with_extras(server),
        "old_name": "API_KEY", "new_name": "API_TOKEN",
    })
    after = _assert_carried(server, result)
    assert after["API_TOKEN"] == "ext-value-1"


async def test_rename_secret_can_rename_an_underscore_key(server):
    result = await server._rename_secret({
        "encrypted_content": await _file_with_extras(server),
        "old_name": "_LEGACY_TOKEN", "new_name": "LEGACY_TOKEN",
    })
    after = _decrypt(server, result)
    assert after["LEGACY_TOKEN"] == "legacy-zz01"
    assert "_LEGACY_TOKEN" not in after


async def test_update_external_carries_unmanaged_keys(server):
    result = await server._update_external({
        "encrypted_content": await _file_with_extras(server),
        "key_name": "API_KEY", "value": "ext-value-2",
    })
    after = _assert_carried(server, result)
    assert after["API_KEY"] == "ext-value-2"


@pytest.mark.parametrize("with_block", [True, False])
async def test_rekey_carries_unmanaged_keys(server, with_block):
    result = await server._rekey({
        "encrypted_content": await _file_with_extras(server, with_block),
        "domain": "default",
    })
    after = _assert_carried(server, result)
    assert ("_meta_unencrypted" in after) is with_block


async def test_rotate_carries_unmanaged_keys(server):
    result = await server._rotate_generated({
        "encrypted_content": await _file_with_extras(server),
    })
    _assert_carried(server, result)
    kept = _summary(result).split("Kept unchanged", 1)[1]
    for key in _CARRIED:
        assert key in kept
    for value in _CARRIED.values():
        assert value not in _summary(result)


async def test_rotate_keeps_a_derivation_built_on_an_undescribed_key(server):
    """A derived entry whose source the block doesn't describe was refused
    with the source; the source is now kept, so the derived value is too."""
    domain = _domain(server)
    content = server.encryptor.encrypt({
        "LEGACY": "src-zz06",
        "LEGACY_HASH": hashlib.sha256(b"src-zz06").hexdigest(),
        "_meta_unencrypted": _meta(LEGACY_HASH=_hash_of("LEGACY")),
    }, domain)
    result = await server._rotate_generated({"encrypted_content": content})
    after = _decrypt(server, result)
    assert after["LEGACY"] == "src-zz06"
    assert after["LEGACY_HASH"] == hashlib.sha256(b"src-zz06").hexdigest()
    assert "Preserved: LEGACY_HASH" in _summary(result)


def _sops_cli_encrypt(plaintext, domain, tmp_path):
    """Encrypt plaintext YAML with the sops CLI, as a user would."""
    plain = tmp_path / "plain.yaml"
    plain.write_text(plaintext)
    config = tmp_path / "empty-sops-config.yaml"
    config.write_text("")
    return subprocess.run(
        ["sops", "--config", str(config), "encrypt",
         "--age", domain.age_argument, "--input-type", "yaml",
         "--output-type", "yaml", str(plain)],
        capture_output=True, text=True, check=True,
    ).stdout


async def test_carried_keys_keep_float_types_sops_wrote(server, tmp_path):
    # An unmanaged key written by the sops CLI as a whole-number or
    # infinite float, and a plaintext int, keep their type and value
    # through a mutation: decrypt's float restoration (#86) feeds the
    # unchanged-value check the carried keys pass (#67).
    content = _sops_cli_encrypt(
        "API_KEY: ext-value-1\n_RATIO: 5.0\n_CEIL: .inf\n"
        "_port_unencrypted: 8080\n",
        _domain(server), tmp_path,
    )
    result = await server._add_secrets({
        "encrypted_content": content,
        "secrets": [{"key_name": "NEW", "source": "generated"}],
    })
    raw = yaml.safe_load(result[0].text)
    assert raw["_RATIO"].endswith(",type:float]")
    assert raw["_CEIL"].endswith(",type:float]")
    assert raw["_port_unencrypted"] == 8080
    after = _decrypt(server, result)
    assert type(after["_RATIO"]) is float
    assert after["_RATIO"] == 5.0
    assert after["_CEIL"] == float("inf")


async def test_update_external_still_refuses_a_new_plaintext_value(server):
    """Carrying a '*_unencrypted' key unchanged is not a way to write a new
    value into it: the encrypt() guard still refuses that."""
    domain = _domain(server)
    content = server.encryptor.encrypt(
        {"_tok_unencrypted": "old",
         "_meta_unencrypted": _meta(_tok_unencrypted=_EXT)},
        domain,
        carried={"_tok_unencrypted": "old"},
    )
    with pytest.raises(SopsError, match="plaintext"):
        await server._update_external({
            "encrypted_content": content,
            "key_name": "_tok_unencrypted", "value": "new-secret",
        })


# --- encrypt() guard: an unchanged carried '*_unencrypted' key -------------


def _no_sops(monkeypatch):
    monkeypatch.setattr(
        "sops_mcp.sops.subprocess.run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("sops ran")),
    )


@pytest.mark.parametrize(
    "carried",
    [
        {"a_unencrypted"},  # names only: no value to compare
        {"a_unencrypted": "old"},  # a different value
        {"a_unencrypted": 1},  # equal but not the same type as True
    ],
)
def test_guard_refuses_a_changed_unencrypted_key(monkeypatch, carried):
    _no_sops(monkeypatch)
    value = True if carried == {"a_unencrypted": 1} else "new"
    with pytest.raises(SopsError, match="plaintext"):
        SopsEncryptor().encrypt(
            {"a_unencrypted": value}, make_domain(), carried=carried
        )


def test_guard_passes_an_unchanged_unencrypted_key(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["ran"] = True
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr("sops_mcp.sops.subprocess.run", fake_run)
    SopsEncryptor().encrypt(
        {"a_unencrypted": "same"}, make_domain(),
        carried={"a_unencrypted": "same"},
    )
    assert seen["ran"]


# --- Non-string root keys: a clear error, not "Internal error" -------------


@pytest.fixture(params=["123", "true", "~", "1.5"])
async def odd_key_file(request, server):
    """A file whose root key YAML reads as an int, bool, null or float.
    sops writes such a string key quoted, so this is a hand edit."""
    domain = _domain(server)
    content = server.encryptor.encrypt(
        {"API_KEY": "ext-value-1", request.param: "odd-zz07",
         "_meta_unencrypted": _meta(API_KEY=_EXT)},
        domain,
        carried={request.param},
    )
    quoted = f'"{request.param}":'
    assert quoted in content
    return content.replace(quoted, f"{request.param}:"), request.param


_MUTATIONS = {
    "add": lambda s, c: s._add_secrets({
        "encrypted_content": c,
        "secrets": [{"key_name": "NEW", "source": "generated"}],
    }),
    "delete": lambda s, c: s._delete_secrets({
        "encrypted_content": c, "key_names": ["API_KEY"],
    }),
    "rename": lambda s, c: s._rename_secret({
        "encrypted_content": c, "old_name": "API_KEY", "new_name": "B",
    }),
    "update": lambda s, c: s._update_external({
        "encrypted_content": c, "key_name": "API_KEY", "value": "x",
    }),
    "rotate": lambda s, c: s._rotate_generated({"encrypted_content": c}),
    "rekey": lambda s, c: s._rekey({
        "encrypted_content": c, "domain": "default",
    }),
    "add_metadata": lambda s, c: s._add_metadata({
        "encrypted_content": c,
        "secret_metadata": {"X": {"source": "external"}},
    }),
}


@pytest.mark.parametrize("tool", sorted(_MUTATIONS))
async def test_non_string_root_key_is_a_clear_error(
    server, odd_key_file, tool
):
    content, key = odd_key_file
    # sops itself can't decrypt it, so no tool could succeed on it before.
    with pytest.raises(SopsError, match="non-string key"):
        server.encryptor.decrypt(content, _domain(server))
    with pytest.raises(ValueError, match="something other than a string") as e:
        await _MUTATIONS[tool](server, content)
    assert repr(yaml.safe_load(f"{key}: x").popitem()[0]) in str(e.value)
    assert "odd-zz07" not in str(e.value)


async def test_list_secrets_shows_a_non_string_root_key(server, odd_key_file):
    content, _ = odd_key_file
    result = await server._list_secrets({"encrypted_content": content})
    assert "API_KEY" in result[0].text


# --- No empty metadata block stamped on a legacy file ---------------------


async def _legacy(server):
    return server.encryptor.encrypt(
        {"A": "va", "B": "vb"}, _domain(server)
    )


async def test_delete_leaves_a_legacy_file_without_a_block(server):
    result = await server._delete_secrets({
        "encrypted_content": await _legacy(server), "key_names": ["A"],
    })
    assert _decrypt(server, result) == {"B": "vb"}
    assert "_meta_unencrypted" not in yaml.safe_load(result[0].text)


async def test_rename_leaves_a_legacy_file_without_a_block(server):
    result = await server._rename_secret({
        "encrypted_content": await _legacy(server),
        "old_name": "A", "new_name": "C",
    })
    assert _decrypt(server, result) == {"C": "va", "B": "vb"}

    # So sops_add_metadata can still retrofit one afterwards.
    added = await server._add_metadata({
        "encrypted_content": result[0].text,
        "secret_metadata": {"C": {"source": "external"},
                            "B": {"source": "generated"}},
    })
    assert set(_decrypt(server, added)["_meta_unencrypted"]["secrets"]) == {
        "B", "C",
    }


async def test_add_still_writes_a_block_for_its_new_entries(server):
    result = await server._add_secrets({
        "encrypted_content": await _legacy(server),
        "secrets": [{"key_name": "NEW", "source": "generated"}],
    })
    meta = _decrypt(server, result)["_meta_unencrypted"]
    assert set(meta["secrets"]) == {"NEW"}
    assert "keeps them unchanged" in _summary(result)


async def test_delete_keeps_a_block_that_was_there(server):
    domain = _domain(server)
    content = server.encryptor.encrypt(
        {"A": "va", "B": "vb", "_meta_unencrypted": _meta()}, domain
    )
    result = await server._delete_secrets({
        "encrypted_content": content, "key_names": ["A"],
    })
    assert _decrypt(server, result)["_meta_unencrypted"] == _meta()


# --- Spec field types (#67 item 3) ------------------------------------------


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ({"source": "derived", "transform": "sha256_hex", "from": ["A"]},
         "'from' must be a string"),
        ({"source": "derived", "transform": ["sha256_hex"], "from": "A"},
         "'transform' must be a string"),
        ({"source": "generated", "length": "32"},
         "'length' must be an integer"),
        ({"source": "generated", "length": True},
         "'length' must be an integer"),
    ],
)
async def test_spec_field_types_are_checked(spec, message):
    server = make_server()
    with pytest.raises(ValueError, match=message):
        await server._create_secrets({
            "secrets": [{"key_name": "A", "source": "external",
                         "value": "v"},
                        {"key_name": "B", **spec}],
        })


async def test_a_field_the_source_ignores_is_still_ignored(server):
    """Only the fields a source reads are type-checked: an external spec
    carrying a stray length was accepted before and still is."""
    result = await server._create_secrets({"secrets": [
        {"key_name": "A", "source": "external", "value": "v",
         "length": "junk", "from": ["x"]},
    ]})
    assert _decrypt(server, result)["A"] == "v"


async def test_add_metadata_from_must_be_a_string(server):
    with pytest.raises(ValueError, match="'from' must be a string"):
        await server._add_metadata({
            "encrypted_content": await _legacy(server),
            "secret_metadata": {
                "A": {"source": "external"},
                "B": {"source": "derived", "transform": "sha256_hex",
                      "from": ["A"]},
            },
        })


# --- add_metadata checks a derived value (#83 item 6) -----------------------


async def _derived_case(server, value):
    content = server.encryptor.encrypt(
        {"PW": "password-zz08", "PW_HASH": value}, _domain(server)
    )
    return await server._add_metadata({
        "encrypted_content": content,
        "secret_metadata": {
            "PW": {"source": "external"},
            "PW_HASH": {"source": "derived",
                        "transform": "pbkdf2_sha512_authelia", "from": "PW"},
        },
    })


async def test_add_metadata_warns_when_a_derived_value_does_not_match(server):
    result = await _derived_case(
        server, generate_authelia_pbkdf2_hash("another-password")
    )
    summary = _summary(result)
    assert "Warning: the current value of PW_HASH (from PW" in summary
    assert "password-zz08" not in summary
    # A warning, not a refusal: the entry is recorded.
    entry = _decrypt(server, result)["_meta_unencrypted"]["secrets"]["PW_HASH"]
    assert entry["source"] == "derived"


async def test_add_metadata_is_quiet_when_a_derived_value_matches(server):
    result = await _derived_case(
        server, generate_authelia_pbkdf2_hash("password-zz08")
    )
    assert "Warning" not in _summary(result)
    assert "could not check" not in _summary(result)


async def test_add_metadata_says_when_it_cannot_check(server):
    result = await _derived_case(server, "$argon2id$v=19$m=65536$abc$def")
    assert "could not check that the current value of PW_HASH" in (
        _summary(result)
    )


async def test_add_metadata_checks_a_deterministic_derivation(server):
    content = server.encryptor.encrypt(
        {"A": "va", "A_HASH": "not-the-hash"}, _domain(server)
    )
    result = await server._add_metadata({
        "encrypted_content": content,
        "secret_metadata": {
            "A": {"source": "external"},
            "A_HASH": {"source": "derived", "transform": "sha256_hex",
                       "from": "A"},
        },
    })
    assert "Warning: the current value of A_HASH" in _summary(result)


def test_derivation_holds():
    digest = hashlib.sha256(b"x").hexdigest()
    assert derivation_holds("x", "sha256_hex", digest) is True
    assert derivation_holds("y", "sha256_hex", digest) is False
    assert derivation_holds(1, "sha256_hex", digest) is False
    assert derivation_holds("x", "sha256_hex", None) is False
    hashed = generate_authelia_pbkdf2_hash("x")
    assert derivation_holds("x", "pbkdf2_sha512_authelia", hashed) is True
    assert derivation_holds("y", "pbkdf2_sha512_authelia", hashed) is False
    with pytest.raises(ValueError, match="Unknown transform"):
        derivation_holds("x", "rot13", "k")


@pytest.mark.parametrize(
    "encoded",
    [
        "",
        "plain",
        "$pbkdf2-sha256$310000$c2FsdA$aGFzaA",
        "$pbkdf2-sha512$abc$c2FsdA$aGFzaA",
        "$pbkdf2-sha512$0$c2FsdA$aGFzaA",
        "$pbkdf2-sha512$99999999$c2FsdA$aGFzaA",  # too many rounds to try
        "$pbkdf2-sha512$310000$!!$aGFzaA",
        "$pbkdf2-sha512$310000$c2FsdA$",
        # The derived length is fixed at 64 bytes, never read from the
        # hash: a longer one would multiply PBKDF2's work (review #96).
        "$pbkdf2-sha512$1000$c2FsdA$" + "A" * 87_382,
        "$pbkdf2-sha512$1000$c2FsdA$aGFzaA",  # shorter than 64 bytes
        # A salt over MAX_SALT_BYTES (1024): 1368 characters is 1026 bytes.
        "$pbkdf2-sha512$1000$" + "A" * 1368 + "$" + "A" * 86,
    ],
)
def test_verify_authelia_hash_cannot_tell(encoded, monkeypatch):
    def no_pbkdf2(*_args, **_kwargs):
        raise AssertionError("pbkdf2 ran")

    monkeypatch.setattr("sops_mcp.authelia_hash.hashlib.pbkdf2_hmac", no_pbkdf2)
    assert verify_authelia_pbkdf2_hash("x", encoded) is None


def test_verify_authelia_hash_reads_another_iteration_count():
    salt = b"0123456789abcdef"
    dk = hashlib.pbkdf2_hmac("sha512", b"pw", salt, 1000, dklen=64)

    def ab64(data):
        return base64.b64encode(data).decode().rstrip("=").replace("+", ".")

    encoded = f"$pbkdf2-sha512$1000${ab64(salt)}${ab64(dk)}"
    assert verify_authelia_pbkdf2_hash("pw", encoded) is True
    assert verify_authelia_pbkdf2_hash("pX", encoded) is False


# Hashes written by Authelia v4.39.28 itself, of the password "long-salt-pw":
#   authelia crypto hash generate pbkdf2 --variant sha512 \
#     --iterations 100000 --salt-size <1024|1025> --password long-salt-pw
AUTHELIA_FIXTURES = Path(__file__).parent / "fixtures" / "authelia"


def _authelia_hash(salt_bytes: int) -> str:
    path = AUTHELIA_FIXTURES / f"pbkdf2-sha512-salt{salt_bytes}.txt"
    encoded = path.read_text().strip()
    assert len(_adapted_b64decode(encoded.split("$")[3])) == salt_bytes
    return encoded


def test_verify_authelia_hash_with_a_long_salt():
    # A real Authelia hash with a salt at the cap verifies (#98): the cap
    # was 64 bytes, which gave such a hash "could not check".
    encoded = _authelia_hash(MAX_SALT_BYTES)
    assert verify_authelia_pbkdf2_hash("long-salt-pw", encoded) is True
    assert verify_authelia_pbkdf2_hash("long-salt-pX", encoded) is False
    assert derivation_holds(
        "long-salt-pw", "pbkdf2_sha512_authelia", encoded
    ) is True


def test_verify_authelia_hash_salt_over_the_cap(monkeypatch):
    def no_pbkdf2(*_args, **_kwargs):
        raise AssertionError("pbkdf2 ran")

    monkeypatch.setattr("sops_mcp.authelia_hash.hashlib.pbkdf2_hmac", no_pbkdf2)
    encoded = _authelia_hash(MAX_SALT_BYTES + 1)
    assert verify_authelia_pbkdf2_hash("long-salt-pw", encoded) is None


# --- One parse per mutation (#35 item 4) ------------------------------------


async def test_a_mutation_parses_the_file_once(server, monkeypatch):
    created = await server._create_secrets({
        "secrets": [{"key_name": "A", "source": "generated"}],
    })
    # decrypt parses the file once more, to take float types back from
    # its ENC tags (#86); that parse is decrypt's own and counted apart.
    count = {"n": 0, "in_decrypt": 0}
    inside = {"decrypt": False}
    real = sops_module.load_sops_yaml
    real_decrypt = server.encryptor.decrypt

    def counting(content):
        count["in_decrypt" if inside["decrypt"] else "n"] += 1
        return real(content)

    def decrypting(*args, **kwargs):
        inside["decrypt"] = True
        try:
            return real_decrypt(*args, **kwargs)
        finally:
            inside["decrypt"] = False

    monkeypatch.setattr(sops_module, "load_sops_yaml", counting)
    monkeypatch.setattr(server_module, "load_sops_yaml", counting)
    monkeypatch.setattr(server.encryptor, "decrypt", decrypting)
    await server._rotate_generated({"encrypted_content": created[0].text})
    assert count["n"] == 1
    assert count["in_decrypt"] == 1

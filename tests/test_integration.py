"""End-to-end integration tests exercising the real sops CLI with a
throwaway age keypair. Requires `sops` and `age-keygen` on PATH.
"""

import hashlib
import json
import math
import os
import subprocess
import sys

import pytest
import yaml

from sops_mcp import sops as sops_module
from sops_mcp.domains import load_domains
from sops_mcp.server import SopsMcpServer
from sops_mcp.sops import SopsEncryptor, SopsError


def _require(binary: str) -> None:
    if subprocess.run(
        ["which", binary], capture_output=True, check=False
    ).returncode != 0:
        pytest.skip(f"{binary} not installed")


@pytest.fixture
def age_keys(tmp_path, monkeypatch):
    _require("sops")
    _require("age-keygen")
    key_file = tmp_path / "age.key"
    subprocess.run(
        ["age-keygen", "-o", str(key_file)],
        capture_output=True, text=True, check=True,
    )
    private_key = None
    public_key = None
    for raw in key_file.read_text().splitlines():
        line = raw.strip()
        if line.startswith("AGE-SECRET-KEY-"):
            private_key = line
        elif line.startswith("# public key: "):
            public_key = line.split(": ", 1)[1]
    assert private_key
    assert public_key
    monkeypatch.setenv("SOPS_AGE_KEY", private_key)
    monkeypatch.setenv("SOPS_MCP_AGE_PUBLIC_KEY", public_key)
    return public_key


def _domain(server):
    """The server's only domain — these tests run single-domain."""
    return server.domains["default"]


@pytest.fixture
def server(age_keys):
    """Server built the way main() builds it, from the patched environment."""
    return SopsMcpServer(SopsEncryptor(), load_domains())


async def test_full_lifecycle(server):
    # 1. Create with generated + external + derived (sha256_hex)
    result = await server._create_secrets({
        "secrets": [
            {"key_name": "DB_ACCESS_KEY", "source": "generated", "length": 32},
            {
                "key_name": "SMTP_USER",
                "source": "external",
                "value": "user@example.com",
            },
            {
                "key_name": "DB_ACCESS_KEY_HASH",
                "source": "derived",
                "transform": "sha256_hex",
                "from": "DB_ACCESS_KEY",
            },
        ]
    })
    encrypted = result[0].text
    values = server.encryptor.decrypt(encrypted, _domain(server))
    assert len(values["DB_ACCESS_KEY"]) == 32
    assert values["SMTP_USER"] == "user@example.com"
    assert values["DB_ACCESS_KEY_HASH"] == hashlib.sha256(
        values["DB_ACCESS_KEY"].encode()
    ).hexdigest()

    # 2. List without decryption
    listed = await server._list_secrets({"encrypted_content": encrypted})
    listing = listed[0].text
    assert "DB_ACCESS_KEY" in listing
    assert "SMTP_USER" in listing
    assert "derived" in listing

    # 3. Rotate — generated changes, derived cascades, external preserved
    rotated_result = await server._rotate_generated(
        {"encrypted_content": encrypted}
    )
    rotated = rotated_result[0].text
    values_before = values
    values_after = server.encryptor.decrypt(rotated, _domain(server))
    assert values_after["DB_ACCESS_KEY"] != values_before["DB_ACCESS_KEY"]
    assert values_after["SMTP_USER"] == values_before["SMTP_USER"]
    assert values_after["DB_ACCESS_KEY_HASH"] == hashlib.sha256(
        values_after["DB_ACCESS_KEY"].encode()
    ).hexdigest()

    # 4. Add another secret
    added_result = await server._add_secrets({
        "encrypted_content": rotated,
        "secrets": [
            {"key_name": "API_KEY", "source": "external", "value": "abc123"},
        ],
    })
    added = added_result[0].text
    values = server.encryptor.decrypt(added, _domain(server))
    assert values["API_KEY"] == "abc123"
    assert values["DB_ACCESS_KEY"] == values_after["DB_ACCESS_KEY"]  # preserved

    # 5. Update external
    updated_result = await server._update_external({
        "encrypted_content": added,
        "key_name": "API_KEY",
        "value": "new-value",
    })
    updated = updated_result[0].text
    values = server.encryptor.decrypt(updated, _domain(server))
    assert values["API_KEY"] == "new-value"

    # 6. Rename — derivation reference must update
    renamed_result = await server._rename_secret({
        "encrypted_content": updated,
        "old_name": "DB_ACCESS_KEY",
        "new_name": "DATABASE_ACCESS_KEY",
    })
    renamed = renamed_result[0].text
    parsed = yaml.safe_load(renamed)
    assert "DATABASE_ACCESS_KEY" in parsed
    assert "DB_ACCESS_KEY" not in parsed
    assert (
        parsed["_meta_unencrypted"]["secrets"]["DB_ACCESS_KEY_HASH"]
        ["derivation"]["from"] == "DATABASE_ACCESS_KEY"
    )

    # 7. Delete — deleting a source without its dependent must fail
    with pytest.raises(ValueError, match="depend on it"):
        await server._delete_secrets({
            "encrypted_content": renamed,
            "key_names": ["DATABASE_ACCESS_KEY"],
        })

    # 8. Deleting both together works
    deleted_result = await server._delete_secrets({
        "encrypted_content": renamed,
        "key_names": ["DATABASE_ACCESS_KEY", "DB_ACCESS_KEY_HASH"],
    })
    deleted = deleted_result[0].text
    parsed = yaml.safe_load(deleted)
    assert "DATABASE_ACCESS_KEY" not in parsed
    assert "DB_ACCESS_KEY_HASH" not in parsed
    values = server.encryptor.decrypt(deleted, _domain(server))
    assert values["SMTP_USER"] == "user@example.com"
    assert values["API_KEY"] == "new-value"


async def test_update_external_cascades_to_derived(server):
    """Updating an external secret must recompute derived secrets that
    reference it."""
    result = await server._create_secrets({
        "secrets": [
            {
                "key_name": "UPSTREAM_KEY",
                "source": "external",
                "value": "original",
            },
            {
                "key_name": "UPSTREAM_KEY_HASH",
                "source": "derived",
                "transform": "sha256_hex",
                "from": "UPSTREAM_KEY",
            },
        ]
    })
    encrypted = result[0].text
    values = server.encryptor.decrypt(encrypted, _domain(server))
    assert values["UPSTREAM_KEY_HASH"] == hashlib.sha256(
        b"original"
    ).hexdigest()

    updated = await server._update_external({
        "encrypted_content": encrypted,
        "key_name": "UPSTREAM_KEY",
        "value": "new-upstream",
    })
    values = server.encryptor.decrypt(updated[0].text, _domain(server))
    assert values["UPSTREAM_KEY"] == "new-upstream"
    assert values["UPSTREAM_KEY_HASH"] == hashlib.sha256(
        b"new-upstream"
    ).hexdigest()


async def test_update_external_rejects_generated(server):
    result = await server._create_secrets({
        "secrets": [
            {"key_name": "TOKEN", "source": "generated", "length": 16},
        ]
    })
    with pytest.raises(ValueError, match="not 'external'"):
        await server._update_external({
            "encrypted_content": result[0].text,
            "key_name": "TOKEN",
            "value": "anything",
        })


async def test_oidc_convenience_creates_pair(server):
    result = await server._create_oidc_secret({
        "key_name": "GRAFANA_OIDC_CLIENT_SECRET",
        "description": "OIDC client secret for Grafana",
    })
    encrypted = result[0].text
    values = server.encryptor.decrypt(encrypted, _domain(server))
    assert len(values["GRAFANA_OIDC_CLIENT_SECRET"]) == 64
    assert values["GRAFANA_OIDC_CLIENT_SECRET"].isalnum()
    assert values["GRAFANA_OIDC_CLIENT_SECRET_HASH"].startswith(
        "$pbkdf2-sha512$310000$"
    )
    # The hash must be returned in the response so the user can paste it.
    all_text = "\n".join(r.text for r in result)
    assert "GRAFANA_OIDC_CLIENT_SECRET_HASH = $pbkdf2-sha512$" in all_text


async def test_derived_is_not_recomputed_when_source_unchanged(server):
    """When rotate_generated is called and a derived secret's source is
    unchanged (e.g. external), the derived value must be preserved, not
    recomputed — important for non-deterministic transforms."""
    result = await server._create_secrets({
        "secrets": [
            {"key_name": "GEN_TOKEN", "source": "generated", "length": 16},
            {
                "key_name": "FIXED_PASSWORD",
                "source": "external",
                "value": "my-fixed-password",
            },
            {
                "key_name": "FIXED_PASSWORD_HASH",
                "source": "derived",
                "transform": "pbkdf2_sha512_authelia",
                "from": "FIXED_PASSWORD",
            },
        ]
    })
    encrypted = result[0].text
    hash_before = server.encryptor.decrypt(encrypted, _domain(server))[
        "FIXED_PASSWORD_HASH"
    ]

    rotated = await server._rotate_generated(
        {"encrypted_content": encrypted}
    )
    values = server.encryptor.decrypt(rotated[0].text, _domain(server))
    assert values["FIXED_PASSWORD_HASH"] == hash_before


async def test_add_metadata_accepts_derived(server):
    """Retrofitting metadata onto an existing file must accept 'derived'
    entries with transform + from."""
    # Bootstrap an encrypted file without _meta_unencrypted by creating one
    # and stripping it.
    first = await server._create_secrets({
        "secrets": [
            {"key_name": "PASSWORD", "source": "external", "value": "p"},
            {"key_name": "PASSWORD_HASH", "source": "external", "value": "h"},
        ]
    })
    encrypted = first[0].text
    # Decrypt, drop _meta_unencrypted, re-encrypt (simulating legacy file).
    values = server.encryptor.decrypt(encrypted, _domain(server))
    values.pop("_meta_unencrypted", None)
    legacy = server.encryptor.encrypt(values, _domain(server))

    result = await server._add_metadata({
        "encrypted_content": legacy,
        "secret_metadata": {
            "PASSWORD": {"source": "external"},
            "PASSWORD_HASH": {
                "source": "derived",
                "transform": "sha256_hex",
                "from": "PASSWORD",
            },
        },
    })
    parsed = yaml.safe_load(result[0].text)
    meta = parsed["_meta_unencrypted"]["secrets"]
    assert meta["PASSWORD"]["source"] == "external"
    assert meta["PASSWORD_HASH"]["source"] == "derived"
    assert meta["PASSWORD_HASH"]["derivation"]["from"] == "PASSWORD"
    assert meta["PASSWORD_HASH"]["derivation"]["transform"] == "sha256_hex"


# --- Weak generated secrets come back with a warning, never refused (#62) ---

# Letters only, so a value can't be found in the summary by accident (the
# summary names lengths and bit counts).
_LETTERS = {"charset": "alphanumeric", "exclude_chars": "Z0123456789"}


async def test_create_warns_on_weak_secret_without_the_value(server):
    result = await server._create_secrets({
        "secrets": [
            {"key_name": "PIN", "source": "generated",
             "length": 5, **_LETTERS},
            {"key_name": "STRONG", "source": "generated", "length": 32},
        ]
    })
    values = server.encryptor.decrypt(result[0].text, _domain(server))
    assert len(values["PIN"]) == 5  # created, not refused
    summary = "\n".join(r.text for r in result[1:])
    warnings = [line for line in summary.splitlines() if "WARNING" in line]
    assert len(warnings) == 1  # only PIN; STRONG is above 64 bits
    assert "28 bits" in warnings[0]
    assert summary.index("PIN:") < summary.index("WARNING") < summary.index(
        "STRONG:"
    )
    for text in (r.text for r in result[1:]):
        assert values["PIN"] not in text.replace("PIN", "")


async def test_add_secrets_warns_on_weak_secret(server):
    created = await server._create_secrets({
        "secrets": [{"key_name": "A", "source": "generated"}]
    })
    added = await server._add_secrets({
        "encrypted_content": created[0].text,
        "secrets": [{"key_name": "B", "source": "generated",
                     "length": 8, "charset": "hex"}],
    })
    summary = "\n".join(r.text for r in added[1:])
    assert "WARNING: about 32 bits" in summary


async def test_strong_secrets_get_no_warning(server):
    result = await server._create_secrets({
        "secrets": [{"key_name": "A", "source": "generated",
                     "length": 11, "charset": "urlsafe"}]
    })
    assert not any("WARNING" in r.text for r in result[1:])


async def test_rotate_warns_on_weak_secret(server):
    created = await server._create_secrets({
        "secrets": [
            {"key_name": "PIN", "source": "generated",
             "length": 4, **_LETTERS},
            {"key_name": "STRONG", "source": "generated"},
            {"key_name": "EXT", "source": "external", "value": "x"},
        ]
    })
    rotated = await server._rotate_generated(
        {"encrypted_content": created[0].text}
    )
    values = server.encryptor.decrypt(rotated[0].text, _domain(server))
    assert len(values["PIN"]) == 4
    summary = "\n".join(r.text for r in rotated[1:])
    warnings = [line for line in summary.splitlines() if "WARNING" in line]
    assert len(warnings) == 1
    assert warnings[0].startswith("    PIN: WARNING: about 23 bits")
    # Listed under the Rotated line, not after Preserved.
    lines = summary.splitlines()
    rotated_at = next(i for i, ln in enumerate(lines) if "Rotated:" in ln)
    assert lines[rotated_at + 1] == warnings[0]
    assert values["PIN"] not in summary.replace("PIN", "")


def test_charset_schema_lists_urlsafe_and_documents_base64():
    from sops_mcp.server import SECRET_ITEM_SCHEMA

    charset = SECRET_ITEM_SCHEMA["properties"]["charset"]
    assert "urlsafe" in charset["enum"]
    assert "base64" in charset["enum"]
    assert "not base64 encoding" in charset["description"]
    assert "warning" in charset["description"]


async def test_rotate_keeps_keys_the_metadata_block_does_not_describe(server):
    """#46, #67: sops_add_secrets on a legacy file writes a block that lists
    only the new key. Rotation used to rebuild the file from that block
    alone, so it dropped the legacy keys, and then refused the file. It now
    carries them through unchanged (operator decision on #67), names them
    (never their values), and rotates only what the block describes."""
    domain = _domain(server)
    legacy = server.encryptor.encrypt(
        {"LEGACY_A": "value-a-zz91", "LEGACY_B": "value-b-zz92"}, domain
    )

    added = await server._add_secrets({
        "encrypted_content": legacy,
        "secrets": [
            {"key_name": "NEW_TOKEN", "source": "generated", "length": 24},
        ],
    })
    partial = added[0].text
    assert set(yaml.safe_load(partial)["_meta_unencrypted"]["secrets"]) == {
        "NEW_TOKEN"
    }
    before = server.encryptor.decrypt(partial, domain)

    rotated = await server._rotate_generated({"encrypted_content": partial})
    summary = "\n".join(r.text for r in rotated[1:])
    assert "Rotated: NEW_TOKEN" in summary
    assert (
        "Kept unchanged (not described by the _meta_unencrypted block, so "
        "never rotated): LEGACY_A, LEGACY_B"
    ) in summary
    for value in before.values():
        if isinstance(value, str):
            assert value not in summary

    after = server.encryptor.decrypt(rotated[0].text, domain)
    assert after["LEGACY_A"] == "value-a-zz91"
    assert after["LEGACY_B"] == "value-b-zz92"
    assert after["NEW_TOKEN"] != before["NEW_TOKEN"]
    assert set(after["_meta_unencrypted"]["secrets"]) == {"NEW_TOKEN"}


async def _with_extra(server, extra, entries=None):
    """A file made by sops_create_secrets (so its block is complete), then
    re-encrypted with `extra` keys added and `entries` merged into the
    block's secrets, the way a hand edit with the sops CLI would.

    encrypt() refuses root keys no tool may write, such as '_note' (#65),
    so `extra` is passed as `carried`, as for any legacy file: the sops
    CLI writes such keys, and rotate has to cope with them."""
    domain = _domain(server)
    created = await server._create_secrets({
        "secrets": [
            {"key_name": "TOKEN", "source": "generated", "length": 16},
        ],
    })
    values = server.encryptor.decrypt(created[0].text, domain)
    values.update(extra)
    values["_meta_unencrypted"]["secrets"].update(entries or {})
    return server.encryptor.encrypt(values, domain, carried=dict(extra))


@pytest.mark.parametrize(
    ("extra", "entries", "named"),
    [
        # A bare or scalar entry doesn't describe the key: topological_order
        # skips it, so rotating would drop the value and keep the entry.
        ({"LEGACY_A": "value-zz93"}, {"LEGACY_A": None}, "LEGACY_A"),
        ({"LEGACY_A": "value-zz93"}, {"LEGACY_A": "external"}, "LEGACY_A"),
        # '_'-prefixed keys used to be dropped too.
        ({"_note": "value-zz94"}, {}, "_note"),
        # Kept in the clear as it was, and unchanged (#67).
        ({"_note_unencrypted": "value-zz98"}, {}, "_note_unencrypted"),
        # A key named NO, which YAML 1.1 would load as False. sops (YAML
        # 1.2) keeps it a string, and so does the server's loader, so it is
        # named as written (the guard's str() is only a backstop).
        ({"NO": "value-zz95", "LEGACY_B": "value-zz96"}, {}, "NO"),
    ],
)
async def test_rotate_keeps_each_kind_of_undescribed_key(
    server, extra, entries, named
):
    content = await _with_extra(server, extra, entries)
    rotated = await server._rotate_generated({"encrypted_content": content})
    summary = "\n".join(r.text for r in rotated[1:])
    kept = summary.split("Kept unchanged", 1)[1]
    assert named in kept
    assert "TOKEN" not in kept
    for value in extra.values():
        assert value not in summary
    after = server.encryptor.decrypt(rotated[0].text, _domain(server))
    for key, value in extra.items():
        assert after[key] == value
    # The block is left as it was for the undescribed keys.
    assert after["_meta_unencrypted"]["secrets"] == {
        "TOKEN": after["_meta_unencrypted"]["secrets"]["TOKEN"],
        **(entries or {}),
    }


# --- sops_add_metadata repairs a partial block (#72) ----------------------


async def _partial(server):
    """A legacy file given one new key by sops_add_secrets: its block lists
    only NEW_TOKEN, so rotation refuses it (#46)."""
    legacy = server.encryptor.encrypt(
        {"LEGACY_A": "value-a-zz91", "LEGACY_B": "value-b-zz92"},
        _domain(server),
    )
    return await server._add_secrets({
        "encrypted_content": legacy,
        "secrets": [
            {"key_name": "NEW_TOKEN", "source": "generated", "length": 24},
        ],
    })


async def test_add_secrets_says_the_block_leaves_keys_out(server):
    added = await _partial(server)
    summary = "\n".join(r.text for r in added[1:])
    assert "does not describe 2 key(s): LEGACY_A, LEGACY_B" in summary
    assert "sops_add_metadata" in summary
    assert "value-a-zz91" not in summary

    # A file whose block is complete gets no such note.
    again = await server._add_secrets({
        "encrypted_content": (await server._create_secrets({
            "secrets": [{"key_name": "A", "source": "generated"}],
        }))[0].text,
        "secrets": [{"key_name": "B", "source": "generated"}],
    })
    assert "does not describe" not in "\n".join(r.text for r in again[1:])


async def test_partial_block_can_be_repaired_then_rotated(server):
    domain = _domain(server)
    partial = (await _partial(server))[0].text
    before = server.encryptor.decrypt(partial, domain)
    new_token_entry = yaml.safe_load(partial)["_meta_unencrypted"]["secrets"][
        "NEW_TOKEN"
    ]

    repaired = await server._add_metadata({
        "encrypted_content": partial,
        "secret_metadata": {
            "LEGACY_A": {"source": "external", "description": "kept"},
            "LEGACY_B": {"source": "generated"},
        },
    })
    summary = repaired[1].text
    assert "LEGACY_A: external - kept" in summary
    assert "Kept existing entries: NEW_TOKEN" in summary
    block = yaml.safe_load(repaired[0].text)["_meta_unencrypted"]
    assert block["domain"] == "default"
    # The existing entry is kept exactly; the new ones are added.
    assert block["secrets"]["NEW_TOKEN"] == new_token_entry
    assert block["secrets"]["LEGACY_A"]["source"] == "external"
    assert block["secrets"]["LEGACY_B"]["source"] == "generated"
    # Nothing dropped, nothing changed.
    after_repair = server.encryptor.decrypt(repaired[0].text, domain)
    assert {k: v for k, v in after_repair.items() if k != "_meta_unencrypted"} == {
        k: v for k, v in before.items() if k != "_meta_unencrypted"
    }

    rotated = await server._rotate_generated(
        {"encrypted_content": repaired[0].text}
    )
    values = server.encryptor.decrypt(rotated[0].text, domain)
    assert set(values) == {"LEGACY_A", "LEGACY_B", "NEW_TOKEN", "_meta_unencrypted"}
    assert values["LEGACY_A"] == "value-a-zz91"  # external: kept
    assert values["LEGACY_B"] != "value-b-zz92"  # generated: rotated
    assert len(values["LEGACY_B"]) == 32
    assert values["NEW_TOKEN"] != before["NEW_TOKEN"]
    assert len(values["NEW_TOKEN"]) == 24  # its own entry still governs it


async def test_add_metadata_never_replaces_a_described_key(server):
    partial = (await _partial(server))[0].text
    with pytest.raises(ValueError, match="already describes NEW_TOKEN"):
        await server._add_metadata({
            "encrypted_content": partial,
            "secret_metadata": {
                "LEGACY_A": {"source": "external"},
                "LEGACY_B": {"source": "external"},
                "NEW_TOKEN": {"source": "external"},
            },
        })


async def test_add_metadata_must_describe_every_undescribed_key(server):
    partial = (await _partial(server))[0].text
    with pytest.raises(
        ValueError, match="Keys in file but not in metadata: LEGACY_B"
    ):
        await server._add_metadata({
            "encrypted_content": partial,
            "secret_metadata": {"LEGACY_A": {"source": "external"}},
        })
    with pytest.raises(ValueError, match="Keys in metadata but not in file: X"):
        await server._add_metadata({
            "encrypted_content": partial,
            "secret_metadata": {
                "LEGACY_A": {"source": "external"},
                "LEGACY_B": {"source": "external"},
                "X": {"source": "external"},
            },
        })


async def test_add_metadata_refuses_a_complete_block(server):
    created = await server._create_secrets({
        "secrets": [{"key_name": "A", "source": "generated"}],
    })
    with pytest.raises(ValueError, match="already describes every key"):
        await server._add_metadata({
            "encrypted_content": created[0].text,
            "secret_metadata": {"A": {"source": "external"}},
        })


async def test_add_metadata_derives_from_a_described_key(server):
    partial = (await _partial(server))[0].text
    repaired = await server._add_metadata({
        "encrypted_content": partial,
        "secret_metadata": {
            "LEGACY_A": {"source": "external"},
            "LEGACY_B": {
                "source": "derived",
                "transform": "sha256_hex",
                "from": "NEW_TOKEN",
            },
        },
    })
    rotated = await server._rotate_generated(
        {"encrypted_content": repaired[0].text}
    )
    values = server.encryptor.decrypt(rotated[0].text, _domain(server))
    assert values["LEGACY_B"] == hashlib.sha256(
        values["NEW_TOKEN"].encode()
    ).hexdigest()


async def test_add_metadata_replaces_a_non_mapping_entry(server):
    """A bare entry doesn't describe its key (rotation refuses it), so it
    counts as undescribed and gets its new entry."""
    content = await _with_extra(
        server, {"LEGACY_A": "value-zz93"}, {"LEGACY_A": "external"}
    )
    repaired = await server._add_metadata({
        "encrypted_content": content,
        "secret_metadata": {"LEGACY_A": {"source": "external"}},
    })
    block = yaml.safe_load(repaired[0].text)["_meta_unencrypted"]["secrets"]
    assert block["LEGACY_A"] == {"source": "external"}
    assert block["TOKEN"]["source"] == "generated"
    rotated = await server._rotate_generated(
        {"encrypted_content": repaired[0].text}
    )
    values = server.encryptor.decrypt(rotated[0].text, _domain(server))
    assert values["LEGACY_A"] == "value-zz93"


@pytest.mark.parametrize("with_block", [True, False])
async def test_add_metadata_refuses_rather_than_drops_underscore_keys(
    server, with_block
):
    """Entries need ^[A-Z]... names, so a '_'-prefixed key can't be
    described. It used to be dropped from the file silently; now it is
    refused and named, never its value."""
    domain = _domain(server)
    if with_block:
        content = await _with_extra(
            server, {"_note": "value-zz94", "LEGACY_A": "value-zz95"}
        )
    else:
        content = server.encryptor.encrypt(
            {"_note": "value-zz94", "LEGACY_A": "value-zz95"},
            domain,
            carried={"_note"},
        )
    with pytest.raises(ValueError, match="no metadata entry can describe") as e:
        await server._add_metadata({
            "encrypted_content": content,
            "secret_metadata": {"LEGACY_A": {"source": "external"}},
        })
    assert "_note" in str(e.value)
    assert "value-zz94" not in str(e.value)


async def test_add_metadata_refuses_a_malformed_block(server):
    domain = _domain(server)
    content = server.encryptor.encrypt(
        {"A": "v", "_meta_unencrypted": {"version": 1, "secrets": ["A"]}},
        domain,
    )
    with pytest.raises(ValueError, match="block is malformed"):
        await server._add_metadata({
            "encrypted_content": content,
            "secret_metadata": {"A": {"source": "external"}},
        })


async def test_add_metadata_names_a_key_it_cannot_describe(server):
    """A legacy name an entry can't take is refused up front with the way
    out (rename), and once renamed the repair works (#72 review)."""
    domain = _domain(server)
    legacy = server.encryptor.encrypt(
        {"db_password": "value-zz97"}, domain, carried={"db_password"}
    )
    added = await server._add_secrets({
        "encrypted_content": legacy,
        "secrets": [{"key_name": "NEW", "source": "generated"}],
    })
    assert "sops_rename_secret" in added[1].text
    with pytest.raises(ValueError, match="describe: db_password") as e:
        await server._add_metadata({
            "encrypted_content": added[0].text,
            "secret_metadata": {"db_password": {"source": "external"}},
        })
    assert "sops_rename_secret" in str(e.value)
    assert "value-zz97" not in str(e.value)

    renamed = await server._rename_secret({
        "encrypted_content": added[0].text,
        "old_name": "db_password",
        "new_name": "DB_PASSWORD",
    })
    repaired = await server._add_metadata({
        "encrypted_content": renamed[0].text,
        "secret_metadata": {"DB_PASSWORD": {"source": "external"}},
    })
    rotated = await server._rotate_generated(
        {"encrypted_content": repaired[0].text}
    )
    values = server.encryptor.decrypt(rotated[0].text, domain)
    assert values["DB_PASSWORD"] == "value-zz97"


async def test_add_metadata_refuses_a_derivation_cycle(server):
    """A new derived entry may name a described key, but not one whose
    entry derives from it: rotation would refuse the result."""
    domain = _domain(server)
    legacy = server.encryptor.encrypt({"PW": "value-zz98"}, domain)
    added = await server._add_secrets({
        "encrypted_content": legacy,
        "secrets": [{"key_name": "HASH", "source": "derived",
                     "transform": "sha256_hex", "from": "PW"}],
    })
    with pytest.raises(ValueError, match="would not rotate"):
        await server._add_metadata({
            "encrypted_content": added[0].text,
            "secret_metadata": {
                "PW": {"source": "derived", "transform": "sha256_hex",
                       "from": "HASH"},
            },
        })


async def test_add_metadata_names_stale_entries(server):
    """An entry for a key no longer in the file is kept (it isn't this
    tool's to remove) but named, since rotation refuses an external one."""
    content = await _with_extra(
        server,
        {"LEGACY_A": "value-zz99"},
        {"GONE": {"source": "external"}},
    )
    repaired = await server._add_metadata({
        "encrypted_content": content,
        "secret_metadata": {"LEGACY_A": {"source": "external"}},
    })
    assert "not in the file: GONE" in repaired[1].text
    block = yaml.safe_load(repaired[0].text)["_meta_unencrypted"]["secrets"]
    assert block["GONE"] == {"source": "external"}


async def test_add_metadata_refuses_two_new_entries_deriving_from_each_other(
    server,
):
    legacy = server.encryptor.encrypt({"A": "va", "B": "vb"}, _domain(server))
    with pytest.raises(ValueError, match="would not rotate"):
        await server._add_metadata({
            "encrypted_content": legacy,
            "secret_metadata": {
                "A": {"source": "derived", "transform": "sha256_hex",
                      "from": "B"},
                "B": {"source": "derived", "transform": "sha256_hex",
                      "from": "A"},
            },
        })


async def test_add_metadata_names_but_accepts_an_existing_dangling_entry(
    server,
):
    """A derivation the block already got wrong isn't this call's to
    refuse: the repair goes ahead, and the summary names the problem."""
    content = await _with_extra(
        server,
        {"LEGACY_A": "value-zz99"},
        {"X": {"source": "derived",
               "derivation": {"transform": "sha256_hex", "from": "GONE"}}},
    )
    repaired = await server._add_metadata({
        "encrypted_content": content,
        "secret_metadata": {"LEGACY_A": {"source": "external"}},
    })
    assert "already fails rotation's derivation check" in repaired[1].text
    assert "X" in yaml.safe_load(repaired[0].text)["_meta_unencrypted"][
        "secrets"
    ]


async def test_rename_hint_offers_rename_when_underscore_keys_exist(server):
    """sops_rename_secret now carries '_'-prefixed keys through (#67), so
    it is offered for a file that holds one, and does what it says."""
    domain = _domain(server)
    content = server.encryptor.encrypt(
        {"db_password": "value-zz97", "_note": "value-zz94"},
        domain,
        carried={"db_password", "_note"},
    )
    with pytest.raises(ValueError, match="no metadata entry") as e:
        await server._add_metadata({
            "encrypted_content": content,
            "secret_metadata": {"DB": {"source": "external"}},
        })
    assert "with sops_rename_secret" in str(e.value)

    renamed = await server._rename_secret({
        "encrypted_content": content,
        "old_name": "db_password",
        "new_name": "DB_PASSWORD",
    })
    after = server.encryptor.decrypt(renamed[0].text, domain)
    assert after == {"DB_PASSWORD": "value-zz97", "_note": "value-zz94"}


async def test_rotate_keeps_a_plain_bad_name(server):
    content = await _with_extra(server, {"db_password": "value-zz97"})
    rotated = await server._rotate_generated({"encrypted_content": content})
    after = server.encryptor.decrypt(rotated[0].text, _domain(server))
    assert after["db_password"] == "value-zz97"


# --- YAML-ambiguous values round-trip unchanged (#77) ---

# Strings that YAML 1.1 (PyYAML) or YAML 1.2 (sops) would read as something
# else if written plain: numbers, octal/hex/binary/exponent forms, booleans,
# nulls, timestamps, sexagesimals, and the `=` and `<<` scalars.
AMBIGUOUS = [
    "0123", "0189", "007", "123", "0123456789", "1e3", "1E3", "+1", "-1",
    "1.", ".5", "0x1f", "0o17", "0b101", "1_000", "1:20", "12:30",
    "true", "True", "yes", "no", "on", "off", "y", "n",
    "null", "Null", "~", ".inf", "-.inf", ".nan",
    "2001-12-14", "=", "<<",
]


@pytest.mark.parametrize("value", AMBIGUOUS)
async def test_ambiguous_values_round_trip(server, value):
    domain = _domain(server)
    created = await server._create_secrets({
        "secrets": [
            # As a value, and as plaintext metadata (the description).
            {"key_name": "EXT", "source": "external", "value": value,
             "description": value},
            {"key_name": "GEN", "source": "generated", "length": 16},
        ]
    })
    content = created[0].text
    values = server.encryptor.decrypt(content, domain)
    assert values["EXT"] == value
    assert values["_meta_unencrypted"]["secrets"]["EXT"]["description"] == value

    listed = await server._list_secrets({"encrypted_content": content})
    assert "EXT" in listed[0].text

    added = await server._add_secrets({
        "encrypted_content": content,
        "secrets": [{"key_name": "EXT2", "source": "external", "value": value}],
    })
    rotated = await server._rotate_generated(
        {"encrypted_content": added[0].text}
    )
    after = server.encryptor.decrypt(rotated[0].text, domain)
    assert after["EXT"] == value
    assert after["EXT2"] == value
    assert after["_meta_unencrypted"]["secrets"]["EXT"]["description"] == value
    assert after["GEN"] != values["GEN"]

    updated = await server._update_external({
        "encrypted_content": rotated[0].text,
        "key_name": "EXT2",
        "value": value + "0",
    })
    final = server.encryptor.decrypt(updated[0].text, domain)
    assert final["EXT2"] == value + "0"
    assert final["EXT"] == value


async def test_all_digit_generated_secret_stays_a_string(server, monkeypatch):
    # '0189': no YAML 1.1 octal (8, 9), so PyYAML wrote it plain and sops
    # stored the integer 189.
    digits = iter("0189" * 2)
    monkeypatch.setattr(
        "sops_mcp.secrets_generator.secrets.choice", lambda _seq: next(digits)
    )
    created = await server._create_secrets({
        "secrets": [{"key_name": "PIN", "source": "generated",
                     "length": 4, "charset": "numeric"}]
    })
    assert "type:str" in created[0].text
    assert server.encryptor.decrypt(created[0].text, _domain(server))[
        "PIN"
    ] == "0189"

    rotated = await server._rotate_generated(
        {"encrypted_content": created[0].text}
    )
    assert server.encryptor.decrypt(rotated[0].text, _domain(server))[
        "PIN"
    ] == "0189"


@pytest.mark.parametrize(
    ("charset", "exclude"),
    [
        ("alphanumeric", "0123456789"),  # sops read it as 123456789
        ("numeric", "0189"),
        ("alphanumeric_symbols", "="),   # PyYAML could not parse the file
        ("alphanumeric_symbols", "1e3"),
    ],
)
async def test_ambiguous_exclude_chars_survive_rotation(
    server, charset, exclude
):
    created = await server._create_secrets({
        "secrets": [{"key_name": "S", "source": "generated", "length": 40,
                     "charset": charset, "exclude_chars": exclude}]
    })
    content = created[0].text
    for _ in range(2):
        rotated = await server._rotate_generated({"encrypted_content": content})
        content = rotated[0].text
        values = server.encryptor.decrypt(content, _domain(server))
        gen = values["_meta_unencrypted"]["secrets"]["S"]["generation"]
        assert gen["exclude_chars"] == exclude
        assert not set(values["S"]) & set(exclude)
    listed = await server._list_secrets({"encrypted_content": content})
    assert "S" in listed[0].text


async def test_numeric_exclude_chars_from_an_old_file_is_a_clear_error(server):
    # What 0.12.0 and earlier wrote for exclude_chars "0123456789".
    domain = _domain(server)
    created = await server._create_secrets({
        "secrets": [{"key_name": "S", "source": "generated", "length": 8}]
    })
    values = server.encryptor.decrypt(created[0].text, domain)
    values["_meta_unencrypted"]["secrets"]["S"]["generation"][
        "exclude_chars"
    ] = 123456789.0
    content = server.encryptor.encrypt(values, domain)
    with pytest.raises(ValueError, match="exclude_chars must be a string"):
        await server._rotate_generated({"encrypted_content": content})


# --- Numbers keep their exact value and type through sops (#84 review) ---


async def test_integers_keep_exact_value_and_type(server):
    domain = _domain(server)
    big = 2**53 + 1  # a float64 would round it
    data = {"BIG": big, "MAX": 2**63 - 1, "PORT": 8080, "RATIO": 0.5,
            "FLAG": True, "NOTHING": None, "TEXT": "0189"}
    content = server.encryptor.encrypt(data, domain)
    assert "type:int" in content
    assert "type:float" in content
    values = server.encryptor.decrypt(content, domain)
    for key, expected in data.items():
        assert values[key] == expected
        assert type(values[key]) is type(expected)


@pytest.mark.parametrize("value", [math.inf, -math.inf, math.nan])
async def test_infinite_number_round_trips(server, value):
    # Refused before #85, when decrypt could not read it back.
    domain = _domain(server)
    content = server.encryptor.encrypt({"A": {"deep": [value]}}, domain)
    assert "type:float" in content
    back = server.encryptor.decrypt(content, domain)["A"]["deep"][0]
    assert type(back) is float
    assert back == value or (math.isnan(back) and math.isnan(value))


@pytest.mark.parametrize("value", [2**63, -(2**63) - 1, 2**64])
async def test_integer_outside_int64_is_refused_at_encrypt(server, value):
    with pytest.raises(SopsError, match="64-bit range"):
        server.encryptor.encrypt({"A": value}, _domain(server))


# A stored integral float outside int64, which sops' JSON writes as a bare
# integer: what #77 made of the external value "012345678901234567890".
_STORED_BIG = 1.2345678901234567e19


async def test_stored_big_float_survives_an_update_of_another_key(server):
    domain = _domain(server)
    created = await server._create_secrets({
        "secrets": [
            {"key_name": "PIN", "source": "external", "value": "x"},
            {"key_name": "OTHER", "source": "external", "value": "x"},
        ]
    })
    values = server.encryptor.decrypt(created[0].text, domain)
    values["PIN"] = _STORED_BIG
    content = server.encryptor.encrypt(values, domain)

    updated = await server._update_external({
        "encrypted_content": content, "key_name": "OTHER", "value": "y",
    })
    after = server.encryptor.decrypt(updated[0].text, domain)
    assert after["OTHER"] == "y"
    assert after["PIN"] == _STORED_BIG
    assert type(after["PIN"]) is float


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


async def test_cli_file_with_a_big_integer_can_still_be_added_to(
    server, tmp_path
):
    # Written by the sops CLI, which stores 99999999999999999999 as the
    # float64 1e+20.
    domain = _domain(server)
    content = _sops_cli_encrypt(
        "BIG: 99999999999999999999\nOTHER: x\n", domain, tmp_path
    )
    before = server.encryptor.decrypt(content, domain)["BIG"]
    assert before == 1e20

    # No metadata block, so add a key rather than update one.
    updated = await server._add_secrets({
        "encrypted_content": content,
        "secrets": [{"key_name": "NEW", "source": "external", "value": "y"}],
    })
    after = server.encryptor.decrypt(updated[0].text, domain)
    assert after["NEW"] == "y"
    assert after["OTHER"] == "x"
    assert after["BIG"] == before
    assert type(after["BIG"]) is float


async def test_new_integer_outside_int64_is_still_refused_with_a_stored_one(
    server,
):
    # Stored values pass through; an integer the caller adds does not.
    domain = _domain(server)
    content = server.encryptor.encrypt({"PIN": _STORED_BIG}, domain)
    values = server.encryptor.decrypt(content, domain)
    values["NEW"] = 2**63
    with pytest.raises(SopsError, match="64-bit range"):
        server.encryptor.encrypt(values, domain)


async def test_unreadable_nonfinite_is_still_a_clear_decrypt_error(
    server, monkeypatch
):
    # If the YAML retry fails too, the old message still explains it.
    domain = _domain(server)
    content = server.encryptor.encrypt({"A": math.inf}, domain)
    real = SopsEncryptor._run_decrypt

    def json_only(self, config, path, env, output_type):
        result = real(self, config, path, env, output_type)
        if output_type == "yaml":
            result.returncode = 1
        return result

    monkeypatch.setattr(SopsEncryptor, "_run_decrypt", json_only)
    with pytest.raises(SopsError, match="infinite or NaN"):
        server.encryptor.decrypt(content, domain)


def test_non_ascii_round_trips_in_an_ascii_locale(age_keys, tmp_path):
    # Run in a child with the C locale and no UTF-8 mode, where open()
    # and subprocess text default to ASCII.
    script = tmp_path / "roundtrip.py"
    script.write_text(
        "import sys\n"
        "from sops_mcp.domains import load_domains\n"
        "from sops_mcp.sops import SopsEncryptor\n"
        "domain = load_domains()['default']\n"
        "enc = SopsEncryptor()\n"
        "data = {'A': 'caf\\u00e9 \\u2603',\n"
        "        '_meta_unencrypted': {'note': 'caf\\u00e9'}}\n"
        "out = enc.decrypt(enc.encrypt(data, domain), domain)\n"
        "assert out == data, out\n"
    )
    env = {**os.environ, "LC_ALL": "C", "LANG": "C",
           "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
    result = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True, text=True, env=env, check=False,
    )
    assert result.returncode == 0, result.stderr


async def test_null_exclude_chars_means_no_exclusions(server):
    domain = _domain(server)
    created = await server._create_secrets({
        "secrets": [{"key_name": "S", "source": "generated", "length": 8}]
    })
    values = server.encryptor.decrypt(created[0].text, domain)
    values["_meta_unencrypted"]["secrets"]["S"]["generation"][
        "exclude_chars"
    ] = None
    content = server.encryptor.encrypt(values, domain)
    rotated = await server._rotate_generated({"encrypted_content": content})
    assert len(server.encryptor.decrypt(rotated[0].text, domain)["S"]) == 8


# --- Values the sops CLI writes that sops-mcp itself never does (#85, #86) ---


def _typed(value):
    """A value with every leaf's type made part of it, for exact equality."""
    if isinstance(value, dict):
        return {k: _typed(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_typed(v) for v in value]
    if isinstance(value, float):
        return ("float", repr(value))  # repr keeps -0.0 and nan apart
    return (type(value).__name__, value)


async def test_merge_key_is_an_ordinary_key(server, tmp_path):
    domain = _domain(server)
    content = _sops_cli_encrypt(
        'NESTED:\n  "<<": x\n  y: 1\nLIST:\n  - "<<": z\nOTHER: o\n',
        domain, tmp_path,
    )
    assert "!!merge <<:" in content  # how sops writes the key
    assert sops_module.recipients_of(content) == (domain.age_argument,)
    values = server.encryptor.decrypt(content, domain)
    assert values["NESTED"] == {"<<": "x", "y": 1}

    listed = await server._list_secrets({"encrypted_content": content})
    assert "NESTED" in listed[0].text
    updated = await server._add_secrets({
        "encrypted_content": content,
        "secrets": [{"key_name": "NEW", "source": "external", "value": "n"}],
    })
    after = server.encryptor.decrypt(updated[0].text, domain)
    assert after["NESTED"] == {"<<": "x", "y": 1}
    assert after["LIST"] == [{"<<": "z"}]
    assert after["NEW"] == "n"


async def test_cli_file_with_nonfinite_numbers_is_readable_and_editable(
    server, tmp_path
):
    domain = _domain(server)
    content = _sops_cli_encrypt(
        "POS: .inf\nNEG: -.inf\nNAN: .nan\nDEEP:\n  - .inf\n  - 2\n"
        "TEXT: '.inf'\nNUM: '0189'\nOTHER: x\n",
        domain, tmp_path,
    )
    expected = {
        "POS": math.inf, "NEG": -math.inf, "NAN": math.nan,
        "DEEP": [math.inf, 2], "TEXT": ".inf", "NUM": "0189", "OTHER": "x",
    }
    assert _typed(server.encryptor.decrypt(content, domain)) == _typed(
        expected
    )

    listed = await server._list_secrets({"encrypted_content": content})
    assert "POS" in listed[0].text
    updated = await server._add_secrets({
        "encrypted_content": content,
        "secrets": [{"key_name": "NEW", "source": "external", "value": "n"}],
    })
    after = server.encryptor.decrypt(updated[0].text, domain)
    after.pop("_meta_unencrypted")  # add_secrets starts a metadata block
    assert _typed(after) == _typed({**expected, "NEW": "n"})


async def test_integral_floats_keep_their_type(server, tmp_path):
    domain = _domain(server)
    content = _sops_cli_encrypt(
        "F: 5.0\nZ: -0.0\nP: 8080.0\nI: 3\nNZ: -0\nL:\n  - 1.0\n  - 2\n"
        "M:\n  r: 0.5\n  w: 2.0\n"
        "_meta_unencrypted:\n  n: 7\n",
        domain, tmp_path,
    )
    expected = {
        "F": 5.0, "Z": -0.0, "P": 8080.0, "I": 3, "NZ": 0, "L": [1.0, 2],
        "M": {"r": 0.5, "w": 2.0}, "_meta_unencrypted": {"n": 7},
    }
    assert _typed(server.encryptor.decrypt(content, domain)) == _typed(
        expected
    )

    # Re-encrypted, each float is stored as type:float again.
    again = server.encryptor.encrypt(
        server.encryptor.decrypt(content, domain), domain
    )
    stored = sops_module.load_sops_yaml(again)
    for key in ("F", "Z", "P"):
        assert stored[key].endswith(",type:float]"), key
    assert stored["I"].endswith(",type:int]")
    assert stored["L"][0].endswith(",type:float]")
    assert stored["L"][1].endswith(",type:int]")
    assert _typed(server.encryptor.decrypt(again, domain)) == _typed(expected)


def _main_decrypt(content, domain, tmp_path):
    """Decrypt as main did before #85/#86: JSON, with ints read as int64."""
    path = tmp_path / "main.enc.yaml"
    path.write_text(content)
    config = tmp_path / "empty-sops-config.yaml"
    config.write_text("")
    env = {k: v for k, v in os.environ.items() if not k.startswith("SOPS_AGE")}
    env["SOPS_AGE_KEY"] = "\n".join(domain.keys)
    out = subprocess.run(
        ["sops", "--config", str(config), "decrypt", "--input-type", "yaml",
         "--output-type", "json", str(path)],
        capture_output=True, text=True, check=True, env=env,
    ).stdout

    def parse_int(text):
        value = int(text)
        return value if -(2**63) <= value < 2**63 else float(text)

    return json.loads(out, parse_int=parse_int) or {}


async def test_ordinary_files_decrypt_exactly_as_before(server, tmp_path):
    # Backward compatibility: for a file with no `<<` key, no infinite or
    # NaN number and no integral float, decrypt (and so every tool built on
    # it) gives what main gave, types included, before and after an edit.
    domain = _domain(server)
    created = await server._create_secrets({
        "secrets": [
            {"key_name": "GEN", "source": "generated", "length": 16},
            {"key_name": "EXT", "source": "external", "value": "0189"},
        ]
    })
    cli = _sops_cli_encrypt(
        "S: text\nI: 42\nNEG: -7\nR: 0.25\nE: 1.5e-3\nB: true\n"
        "NUL: null\nBIG: 99999999999999999999\nQ: '5.0'\n"
        "NEST:\n  l: [1, 'a', 2.5, false]\n  d: {k: v}\n",
        domain, tmp_path,
    )
    for content in (created[0].text, cli):
        assert _typed(server.encryptor.decrypt(content, domain)) == _typed(
            _main_decrypt(content, domain, tmp_path)
        )
        updated = await server._add_secrets({
            "encrypted_content": content,
            "secrets": [
                {"key_name": "NEW", "source": "external", "value": "n"}
            ],
        })
        assert _typed(
            server.encryptor.decrypt(updated[0].text, domain)
        ) == _typed(_main_decrypt(updated[0].text, domain, tmp_path))

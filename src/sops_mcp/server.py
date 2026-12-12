"""MCP server for SOPS-encrypted secrets management."""

import asyncio
import json
import logging
import os
import re
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, cast

import yaml
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Mount, Route

from . import __version__
from .domains import (
    DEFAULT_DOMAIN,
    Domain,
    DomainConfigError,
    load_domains,
    require_explicit_domain,
)
from .secrets_derive import (
    TRANSFORMS,
    VALID_TRANSFORMS,
    dependents_of,
    derivation_holds,
    derive_secret,
    topological_order,
)
from .secrets_generator import CHARSETS, entropy_warning, generate_secret
from .sops import (
    K8S_ENCRYPTED_REGEX,
    KEY_NAME_PATTERN,
    META_KEY,
    SopsEncryptor,
    SopsError,
    encryption_mode_features_of,
    envelope_from,
    key_features_of,
    load_sops_yaml,
    recipients_from,
    recipients_of,
    unsupported_key_features,
)

logger = logging.getLogger(__name__)


VALID_SOURCES = ("generated", "external", "derived")

def _rename_hint(names: Any) -> str:
    """Where to send keys whose names no metadata entry can take (#72).

    sops_rename_secret carries every other root key through, '_'-prefixed
    ones included (#67), but can't take a non-string one, so it is offered
    only when every name is a string.
    """
    if all(isinstance(n, str) for n in names):
        return "with sops_rename_secret"
    return "with the sops CLI"
VALID_CHARSETS = tuple(CHARSETS.keys())


def _validate_key_name(name: str) -> None:
    # fullmatch, not match: `$` also matches before a trailing newline, so
    # .match() would let 'DB_PASSWORD\n' through.
    if not isinstance(name, str) or not KEY_NAME_PATTERN.fullmatch(name):
        raise ValueError(
            f"Invalid key name {name!r}. "
            "Must match ^[A-Z][A-Z0-9_]*$ (e.g. DB_PASSWORD)"
        )


# --- Kubernetes Secret manifests -----------------------------------------

# The annotation that carries what a flat file keeps in _meta_unencrypted.
# It cannot go at the root: kubectl's default --validate=strict rejects an
# unknown root field once the manifest is decrypted. It holds the domain
# and per-secret source/generation/derivation, never a value.
K8S_META_ANNOTATION = "sops-mcp.privacyplaybook.com/meta"

# Kubernetes' own rules (apimachinery validation), so a manifest this
# server returns is one the API server accepts. Always applied with
# fullmatch: Python's `$` also matches before a trailing newline, so
# .match() would let 'web\n' through.
_K8S_SECRET_KEY = re.compile(r"^[-._a-zA-Z0-9]+$")
_DNS_SUBDOMAIN_MAX = 253
_DNS_LABEL_MAX = 63
_DNS_LABEL = r"[a-z0-9]([-a-z0-9]*[a-z0-9])?"
_DNS_SUBDOMAIN = re.compile(rf"^{_DNS_LABEL}(\.{_DNS_LABEL})*$")
_DNS_LABEL_RE = re.compile(rf"^{_DNS_LABEL}$")
_QUALIFIED_NAME_PART = re.compile(r"^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$")
_SECRET_TYPE = re.compile(r"^[A-Za-z0-9]([-A-Za-z0-9_./]*[A-Za-z0-9])?$")

# Keys K8S_ENCRYPTED_REGEX matches. sops applies the regex at every depth,
# so a label or annotation with one of these keys would be encrypted, and
# the manifest's metadata would no longer be readable before decryption.
_K8S_ENCRYPTED_KEYS = re.compile(K8S_ENCRYPTED_REGEX)


def _validate_k8s_key_name(name: str) -> None:
    """A Secret data key: what Kubernetes accepts, not the env-var rule.

    Typed Secrets need keys like ``tls.crt`` or ``.dockerconfigjson``, which
    ``^[A-Z][A-Z0-9_]*$`` would refuse.
    """
    if (
        not isinstance(name, str)
        or len(name) > _DNS_SUBDOMAIN_MAX
        or not _K8S_SECRET_KEY.fullmatch(name)
        or name in {".", ".."}
        or name.startswith("..")
    ):
        raise ValueError(
            f"Invalid Secret key {name!r}. Kubernetes requires at most 253 "
            "characters from [-._a-zA-Z0-9], not '.' or '..', and not "
            "starting with '..' (e.g. DB_PASSWORD, tls.crt)."
        )


def _validate_dns_subdomain(value: Any, what: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) > _DNS_SUBDOMAIN_MAX
        or not _DNS_SUBDOMAIN.fullmatch(value)
    ):
        raise ValueError(
            f"Invalid {what} {value!r}: must be a lowercase RFC 1123 DNS "
            "subdomain (letters, digits, '-' and '.', at most 253 "
            "characters, starting and ending with a letter or digit)."
        )
    return value


def _validate_qualified_name(key: Any, what: str) -> str:
    """A label or annotation key: an optional DNS-subdomain prefix and '/'."""
    if not isinstance(key, str) or not key:
        raise ValueError(f"Invalid {what} key {key!r}: must be a non-empty string.")
    prefix, _, name = key.rpartition("/")
    if "/" in key and not prefix:
        raise ValueError(f"Invalid {what} key {key!r}: empty prefix before '/'.")
    if prefix:
        _validate_dns_subdomain(prefix, f"{what} key prefix")
    if len(name) > _DNS_LABEL_MAX or not _QUALIFIED_NAME_PART.fullmatch(name):
        raise ValueError(
            f"Invalid {what} key {key!r}: the name part must be at most 63 "
            "characters from [-A-Za-z0-9_.], starting and ending with a "
            "letter or digit."
        )
    # search, not fullmatch: sops applies the regex with Go's MatchString,
    # which searches, so this agrees with sops even if the regex is ever
    # loosened. (Newlines never reach here: the name check refuses them.)
    if _K8S_ENCRYPTED_KEYS.search(key):
        raise ValueError(
            f"{what.capitalize()} key {key!r} is not allowed: sops would "
            "encrypt it along with the secret values, so the manifest's "
            "metadata would no longer be readable without decrypting it."
        )
    return key


def _validate_string_map(value: Any, what: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"'{what}s' must be an object of string values.")
    for key, item in value.items():
        _validate_qualified_name(key, what)
        if not isinstance(item, str):
            raise ValueError(
                f"{what.capitalize()} {key!r} must have a string value."
            )
    return dict(value)


def _validate_labels(value: Any) -> dict[str, str]:
    labels = _validate_string_map(value, "label")
    for key, item in labels.items():
        too_long = len(item) > _DNS_LABEL_MAX
        if item and (too_long or not _QUALIFIED_NAME_PART.fullmatch(item)):
            raise ValueError(
                f"Invalid value for label {key!r}: at most 63 characters "
                "from [-A-Za-z0-9_.], starting and ending with a letter or "
                "digit, or empty."
            )
    return labels


def _is_k8s_secret_layout(parsed: Any) -> bool:
    """A v1 Secret encrypted under data/stringData, judged without decrypting.

    That is how this server's manifests are laid out, and also how Flux's
    docs tell people to encrypt Secrets by hand. Either way the secrets are
    the keys under data/stringData, which is what sops_list_secrets needs.
    """
    if not isinstance(parsed, dict):
        return False
    envelope = parsed.get("sops")
    return (
        isinstance(envelope, dict)
        and envelope.get("encrypted_regex") == K8S_ENCRYPTED_REGEX
        and parsed.get("apiVersion") == "v1"
        and parsed.get("kind") == "Secret"
    )


def _is_k8s_secret_manifest(parsed: Any) -> bool:
    """A manifest sops_create_k8s_secret wrote: the layout plus our annotation.

    The layout alone is not enough to tell someone to re-create the file
    with this tool, since a hand-made Flux Secret has it too. This picks
    wording only; both kinds are refused by every mutation.
    """
    if not _is_k8s_secret_layout(parsed):
        return False
    metadata = parsed.get("metadata")
    annotations = (
        metadata.get("annotations") if isinstance(metadata, dict) else None
    )
    return isinstance(annotations, dict) and K8S_META_ANNOTATION in annotations


def _k8s_meta(parsed: dict) -> dict:
    """The metadata block a manifest carries in its annotation, or {}.

    Like _meta_unencrypted it is a hint, never an authority: a malformed
    annotation reads as no metadata rather than as an error.
    """
    metadata = parsed.get("metadata")
    if not isinstance(metadata, dict):
        return {}
    annotations = metadata.get("annotations")
    if not isinstance(annotations, dict):
        return {}
    raw = annotations.get(K8S_META_ANNOTATION)
    if not isinstance(raw, str):
        return {}
    try:
        meta = json.loads(raw)
    except ValueError:
        return {}
    return meta if isinstance(meta, dict) else {}


SECRET_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "key_name": {
            "type": "string",
            "description": (
                "Environment variable name (e.g. DB_PASSWORD). "
                "Must match ^[A-Z][A-Z0-9_]*$"
            ),
        },
        "source": {
            "type": "string",
            "enum": list(VALID_SOURCES),
            "description": (
                "'generated' (random), 'external' (user-provided), "
                "or 'derived' (computed from another key via a transform)"
            ),
        },
        "value": {
            "type": "string",
            "description": "Plaintext value (required for external secrets)",
        },
        "length": {
            "type": "integer",
            "default": 32,
            "description": "Length for generated secrets (1-1024)",
        },
        "charset": {
            "type": "string",
            "enum": list(VALID_CHARSETS),
            "default": "alphanumeric",
            "description": (
                "Character set for generated secrets. 'base64' is a "
                "64-character alphabet (letters, digits, '+', '/'), not "
                "base64 encoding; 'urlsafe' is the same size with '-' and "
                "'_' instead, safe in URLs. A secret under 64 bits of "
                "entropy (length x log2(charset size)) is still created, "
                "with a warning in the response."
            ),
        },
        "exclude_chars": {
            "type": "string",
            "description": "Characters to exclude from generation",
        },
        "transform": {
            "type": "string",
            "enum": list(VALID_TRANSFORMS),
            "description": (
                "Transform name for derived secrets. "
                "Available: " + ", ".join(
                    f"{name} ({spec['description']})"
                    for name, spec in TRANSFORMS.items()
                )
            ),
        },
        "from": {
            "type": "string",
            "description": (
                "Source key name for derived secrets. Must reference "
                "another key in this file (not itself a derived secret "
                "that depends on this one)."
            ),
        },
        "description": {
            "type": "string",
            "description": "Human-readable note",
        },
    },
    "required": ["key_name", "source"],
}


K8S_SECRET_ITEM_SCHEMA: dict[str, Any] = {
    **SECRET_ITEM_SCHEMA,
    "properties": {
        **SECRET_ITEM_SCHEMA["properties"],
        "key_name": {
            "type": "string",
            "description": (
                "Key under stringData (e.g. DB_PASSWORD, tls.crt). "
                "Kubernetes' rule: [-._a-zA-Z0-9]+, at most 253 characters."
            ),
        },
    },
}


def _validate_secret_spec(
    spec: dict,
    known_keys: set[str],
    validate_key: Callable[[str], None] = _validate_key_name,
) -> None:
    """Validate a single secret spec. `known_keys` must include all keys that
    will exist in the final file (existing + newly added in this batch), so
    derived `from` references can be resolved."""
    key_name = spec["key_name"]
    source = spec["source"]
    validate_key(key_name)
    if source not in VALID_SOURCES:
        raise ValueError(
            f"Invalid source {source!r} for {key_name}. "
            f"Must be one of: {', '.join(VALID_SOURCES)}"
        )
    if source == "external" and not spec.get("value"):
        raise ValueError(
            f"External secret {key_name} requires a 'value'"
        )
    if source == "derived":
        transform = spec.get("transform")
        if not transform:
            raise ValueError(
                f"Derived secret {key_name} requires 'transform'"
            )
        if transform not in VALID_TRANSFORMS:
            raise ValueError(
                f"Unknown transform {transform!r} for {key_name}. "
                f"Valid options: {', '.join(sorted(VALID_TRANSFORMS))}"
            )
        from_key = spec.get("from")
        if not from_key:
            raise ValueError(
                f"Derived secret {key_name} requires 'from'"
            )
        if from_key == key_name:
            raise ValueError(
                f"Derived secret {key_name} cannot reference itself"
            )
        if from_key not in known_keys:
            raise ValueError(
                f"Derived secret {key_name}: source key "
                f"{from_key!r} does not exist"
            )


def _build_meta_entry(spec: dict, now: str) -> dict[str, Any]:
    """Build the _meta_unencrypted entry for a newly-added secret."""
    source = spec["source"]
    entry: dict[str, Any] = {"source": source}
    if spec.get("description"):
        entry["description"] = spec["description"]
    if source == "generated":
        entry["generation"] = {
            "length": spec.get("length", 32),
            "charset": spec.get("charset", "alphanumeric"),
        }
        if spec.get("exclude_chars"):
            entry["generation"]["exclude_chars"] = spec["exclude_chars"]
        entry["last_rotated"] = now
    elif source == "derived":
        entry["derivation"] = {
            "transform": spec["transform"],
            "from": spec["from"],
        }
        entry["last_rotated"] = now
    return entry


def _compute_value(spec: dict, resolved: dict[str, str]) -> str:
    """Compute the plaintext value for a secret spec.

    For derived secrets, `resolved` must already contain the source value.
    """
    source = spec["source"]
    if source == "external":
        return spec["value"]
    if source == "generated":
        return generate_secret(
            spec.get("length", 32),
            spec.get("charset", "alphanumeric"),
            spec.get("exclude_chars", ""),
        )
    if source == "derived":
        return derive_secret(resolved[spec["from"]], spec["transform"])
    raise ValueError(f"Unknown source {source!r}")


def _validate_spec_shapes(specs: Any) -> None:
    """Refuse a secrets list whose specs lack the fields read before validation.

    The MCP input schema requires `key_name` and `source`, but a handler
    called directly gets no schema check, and indexing a missing field
    raised KeyError, which reached the client only as "Internal error".
    """
    if not isinstance(specs, list):
        raise ValueError("'secrets' must be a list of secret specs")
    for position, spec in enumerate(specs, 1):
        if not isinstance(spec, dict):
            raise ValueError(f"Secret {position} is not an object")
        for field in ("key_name", "source"):
            value = spec.get(field)
            if not isinstance(value, str):
                raise ValueError(
                    f"Secret {position} needs a '{field}' string"
                )
        # Only the fields each source reads, and only where a wrong type
        # used to crash (`from` as a set member) or reach generate_secret:
        # a field the source ignores is still ignored.
        if spec["source"] == "derived":
            for field in ("from", "transform"):
                value = spec.get(field)
                if value is not None and not isinstance(value, str):
                    raise ValueError(
                        f"Secret {position}: '{field}' must be a string"
                    )
        elif spec["source"] == "generated" and "length" in spec:
            length = spec["length"]
            if not isinstance(length, int) or isinstance(length, bool):
                raise ValueError(
                    f"Secret {position}: 'length' must be an integer"
                )


def _reject_duplicate_names(names: list[Any]) -> None:
    """Refuse a batch naming one key twice.

    Without this the later spec silently wins (spec_by_key in
    _process_batch), and the caller is told nothing about the value it
    lost. Callers that decrypt run it before decrypting too, so the answer
    does not depend on holding a key.
    """
    duplicates = sorted(
        str(name) for name, count in Counter(names).items() if count > 1
    )
    if duplicates:
        raise ValueError(
            f"Duplicate key names in one call: {', '.join(duplicates)}"
        )


def _process_batch(
    specs: list[dict],
    existing_values: dict[str, str],
    existing_meta: dict[str, dict],
    now: str,
    validate_key: Callable[[str], None] = _validate_key_name,
) -> tuple[dict[str, str], dict[str, dict], list[str], list[str]]:
    """Process a batch of new secret specs.

    Validates the specs, orders derived ones topologically, computes values
    against a combined pool of existing + newly-added values, and returns
    (merged_values, merged_meta, generated_summary_lines, derived_plaintexts).

    `derived_plaintexts` is a list of "KEY = value" lines for each derived
    secret in this batch, so callers can surface them to the user.
    """
    _validate_spec_shapes(specs)
    names = [s["key_name"] for s in specs]
    _reject_duplicate_names(names)
    new_keys = set(names)
    known_keys = set(existing_values.keys()) | new_keys

    for spec in specs:
        _validate_secret_spec(spec, known_keys, validate_key)

    spec_by_key = {s["key_name"]: s for s in specs}

    # Build a topological order of keys in this batch: generated/external
    # first, then derived, ordered so each derived key's source precedes it.
    ordered: list[str] = []
    pending_derived: dict[str, str] = {}
    resolved: dict[str, str] = dict(existing_values)

    ordered.extend(
        spec["key_name"] for spec in specs if spec["source"] != "derived"
    )

    for spec in specs:
        if spec["source"] == "derived":
            pending_derived[spec["key_name"]] = spec["from"]

    # Compute non-derived values first.
    for key in ordered:
        resolved[key] = _compute_value(spec_by_key[key], resolved)

    # Iteratively resolve derived values.
    while pending_derived:
        progressed = False
        for key in list(pending_derived):
            src = pending_derived[key]
            if src in resolved:
                resolved[key] = _compute_value(spec_by_key[key], resolved)
                ordered.append(key)
                del pending_derived[key]
                progressed = True
        if not progressed:
            raise ValueError(
                "Circular or unresolvable derivations in batch: "
                + ", ".join(f"{k}->{src}" for k, src in pending_derived.items())
            )

    merged_meta = dict(existing_meta)
    for spec in specs:
        merged_meta[spec["key_name"]] = _build_meta_entry(spec, now)

    summary: list[str] = []
    derived_plaintexts: list[str] = []
    for spec in specs:
        key = spec["key_name"]
        meta = merged_meta[key]
        source = meta["source"]
        desc = meta.get("description", "")
        desc_str = f" - {desc}" if desc else ""
        if source == "generated":
            gen = meta["generation"]
            summary.append(
                f"  {key}: generated "
                f"({gen['length']} chars, {gen['charset']}){desc_str}"
            )
            warning = entropy_warning(
                gen["length"], gen["charset"], gen.get("exclude_chars", "")
            )
            if warning:
                summary.append(f"    {warning}")
        elif source == "derived":
            deriv = meta["derivation"]
            summary.append(
                f"  {key}: derived "
                f"({deriv['transform']} of {deriv['from']}){desc_str}"
            )
            derived_plaintexts.append(f"{key} = {resolved[key]}")
        else:
            summary.append(f"  {key}: external{desc_str}")

    return resolved, merged_meta, summary, derived_plaintexts


_DERIVED_HEADINGS = {
    "new": (
        "Derived plaintexts (copy these into your application config if "
        "needed):"
    ),
    "changed": (
        "Derived plaintexts (update any config files that reference these):"
    ),
}


def _mutation_response(
    encrypted_yaml: str,
    summary_lines: list[str],
    derived_plaintexts: list[str],
    kind: Literal["new", "changed"],
) -> list[TextContent]:
    """The response of every tool that can produce derived values.

    Derived values are the one plaintext allowed across the MCP boundary,
    so they are surfaced from this one place: ``kind`` is "new" for a
    created or added secret and "changed" for a recomputed one. Tools that
    never derive a value (rekey, delete, rename, add_metadata) return the
    file and a summary without it.
    """
    responses = [
        TextContent(type="text", text=encrypted_yaml),
        TextContent(type="text", text="\n".join(summary_lines)),
    ]
    if derived_plaintexts:
        responses.append(
            TextContent(
                type="text",
                text="\n".join([_DERIVED_HEADINGS[kind], *derived_plaintexts]),
            )
        )
    return responses


DOMAIN_SCHEMA_PROPERTY = {
    "type": "string",
    "description": (
        "Name of the key domain to encrypt to / decrypt with. Optional. "
        "Defaults to the domain recorded in the file's _meta_unencrypted "
        "block, and failing that to 'default'. Call sops_list_domains to "
        "see what this server has configured."
    ),
}


class SopsMcpServer:
    """MCP server that creates and manages SOPS-encrypted secrets."""

    def __init__(
        self,
        encryptor: SopsEncryptor,
        domains: dict[str, Domain],
        require_domain: bool = False,
    ):
        if not domains:
            raise ValueError("at least one domain must be configured")
        self.encryptor = encryptor
        self.domains = domains
        self.require_domain = require_domain
        self.server = Server("sops-mcp", version=__version__)
        self._setup_handlers()

    def _domain_names(self) -> str:
        return ", ".join(sorted(self.domains))

    def _resolve_domain(
        self, arguments: dict[str, Any], meta: Any = None
    ) -> Domain:
        """Pick the domain for one call.

        Precedence: the explicit argument, then the name recorded in the
        file's metadata, then 'default'. The recorded name is only a hint —
        :meth:`_check_recipients` is what makes trusting it safe.
        """
        requested = str(arguments.get("domain") or "").strip()
        source = "the 'domain' argument"

        # Checked before the file's hint, not after: the point of the flag
        # is that the caller names the domain, and a hint read out of
        # client-supplied content is not the caller naming it.
        if not requested and self.require_domain:
            raise ValueError(
                "No domain given and SOPS_MCP_REQUIRE_DOMAIN is set, so "
                "every call must name its domain rather than inheriting one "
                "from the file or falling back to "
                f"'{DEFAULT_DOMAIN}'. Configured domains: "
                f"{self._domain_names()}."
            )

        if not requested and isinstance(meta, dict):
            recorded = meta.get("domain")
            if isinstance(recorded, str) and recorded.strip():
                requested = recorded.strip()
                source = "the file's _meta_unencrypted block"

        if not requested:
            requested = DEFAULT_DOMAIN
            source = "the default fallback"

        domain = self.domains.get(requested)
        if domain is None:
            raise ValueError(
                f"Unknown domain '{requested}' (from {source}). "
                f"Configured domains: {self._domain_names()}."
            )
        return domain

    @staticmethod
    def _reject_unsupported_envelope(parsed: Any) -> None:
        """Refuse a file this server cannot re-encrypt faithfully.

        It re-encrypts with a flat age recipient list, so a PGP or KMS
        holder would be dropped and an n-of-m Shamir threshold would be
        flattened into a list any single holder could open. Both are silent
        downgrades — the same failure the recipient check exists to
        prevent. And it re-encrypts with the `_unencrypted` suffix rule, so
        a file under another encryption mode would come back with different
        values in the clear. Use the sops CLI for those files.
        """
        envelope = envelope_from(parsed)
        modes = encryption_mode_features_of(envelope)
        if modes:
            if _is_k8s_secret_manifest(parsed):
                raise ValueError(
                    "This is a Kubernetes Secret manifest made by "
                    "sops_create_k8s_secret. Those files are create-only: "
                    "no tool changes them in place, because re-encrypting "
                    "would encrypt the manifest's apiVersion, kind and "
                    "metadata. To change or rotate anything, create the "
                    "whole manifest again with sops_create_k8s_secret, "
                    "supplying any external values again."
                )
            raise ValueError(
                f"File chooses which values sops encrypts "
                f"({', '.join(modes)}). This server re-encrypts with "
                "--unencrypted-suffix _unencrypted, which would change "
                "which values are left in the clear. Manage it with the "
                "sops CLI instead."
            )
        features = key_features_of(envelope)
        if features:
            raise ValueError(
                f"File uses sops features this server cannot reproduce: "
                f"{', '.join(features)}. It re-encrypts to a flat age "
                "recipient list, which would drop other master keys or "
                "collapse a Shamir threshold, silently weakening the file. "
                "Manage it with the sops CLI instead."
            )

    def _parse_for_mutation(self, content: str) -> dict:
        """Parse a file a mutation tool was handed, refusing it if it must be.

        Every mutation tool parses its input through here, so the envelope
        refusals run before any tool-specific check: a file no mutation
        may touch gets that answer, rather than a misleading one about its
        keys (a Kubernetes manifest has no root-level secrets, so "key not
        found" would come first). _check_recipients runs them again right
        before re-encrypting. Content with no sops block is left to the
        later checks, which already report it.

        A root key that isn't a string (an unquoted `123:`, `true:` or
        `~:`) is refused here: sops itself refuses to decrypt such a file,
        and the tools used to fail on it with an internal error (#67).
        """
        try:
            parsed = load_sops_yaml(content)
        except yaml.YAMLError as exc:
            # Not echoed: a parser error quotes the offending line, and
            # this content may be a decrypted file pasted by mistake.
            raise ValueError("Content is not valid YAML") from exc
        if not isinstance(parsed, dict):
            raise ValueError("Content is not valid YAML")
        if isinstance(parsed.get("sops"), dict):
            self._reject_unsupported_envelope(parsed)
        odd = [repr(k) for k in parsed if not isinstance(k, str)]
        if odd:
            raise ValueError(
                f"File has {len(odd)} root key(s) that YAML reads as "
                f"something other than a string: {', '.join(odd)}. sops "
                "only supports string keys and refuses to decrypt such a "
                "file. If they are meant as strings, quote them (for "
                "example \"123\": instead of 123:) with the sops CLI; "
                "nothing was changed."
            )
        return parsed

    def _check_recipients(self, parsed: dict, domain: Domain) -> None:
        """Refuse to re-encrypt a file onto a different recipient set.

        Takes the document :meth:`_parse_for_mutation` returned, so the
        content isn't parsed again (#35). Counts rather than lists the
        recipients: a wrong domain name should not turn this into a way to
        enumerate another domain's keys.
        """
        self._reject_unsupported_envelope(parsed)
        actual = set(recipients_from(envelope_from(parsed)))
        expected = set(domain.recipients)
        if actual != expected:
            raise ValueError(
                f"File is encrypted to {len(actual)} recipient(s) that do "
                f"not match domain '{domain.name}' ({len(expected)} "
                "configured). Refusing to re-encrypt because that would "
                "change who can read the file. Run sops_rekey to move the "
                "file onto the domain's current recipient list."
            )

    @staticmethod
    def _meta_block(meta_secrets: dict, domain: Domain, version: Any = 1) -> dict:
        """Assemble the _meta_unencrypted block, stamped with its domain."""
        return {
            "version": version,
            "domain": domain.name,
            "secrets": meta_secrets,
        }

    def _setup_handlers(self) -> None:
        @self.server.list_tools()
        async def list_tools() -> list[Tool]:
            tools = [
                Tool(
                    name="sops_create_secrets",
                    description=(
                        "Generate and encrypt secrets as SOPS YAML. "
                        "Returns encrypted content for the client to write "
                        "to disk. Supports three sources: 'generated' "
                        "(cryptographic randomness), 'external' "
                        "(user-provided values), and 'derived' (computed "
                        "from another key in the same file via a transform "
                        "such as pbkdf2_sha512_authelia). Derived secret "
                        "plaintexts are returned in the response so they "
                        "can be copied into config files."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "secrets": {
                                "type": "array",
                                "description": "List of secrets to create",
                                "items": SECRET_ITEM_SCHEMA,
                            },
                        },
                        "required": ["secrets"],
                    },
                ),
                Tool(
                    name="sops_list_secrets",
                    description=(
                        "List key names and metadata from a SOPS-encrypted file. "
                        "No decryption needed — reads key names from encrypted "
                        "YAML and metadata from the _meta_unencrypted block."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "encrypted_content": {
                                "type": "string",
                                "description": (
                                    "Contents of a secrets.enc.yaml file"
                                ),
                            },
                        },
                        "required": ["encrypted_content"],
                    },
                ),
                Tool(
                    name="sops_rotate_generated",
                    description=(
                        "Re-generate 'generated' secrets with new random values "
                        "while preserving 'external' secrets. Requires "
                        "a private key for the target domain."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "encrypted_content": {
                                "type": "string",
                                "description": (
                                    "Contents of an existing secrets.enc.yaml file"
                                ),
                            },
                        },
                        "required": ["encrypted_content"],
                    },
                ),
                Tool(
                    name="sops_add_secrets",
                    description=(
                        "Add new secrets to an existing SOPS-encrypted file. "
                        "Decrypts the file, merges in new secrets, and "
                        "re-encrypts — preserving all existing values and "
                        "metadata. Rejects keys that already exist in the "
                        "file. Supports generated, external, and derived "
                        "sources. Requires a private key for the target domain."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "encrypted_content": {
                                "type": "string",
                                "description": (
                                    "Contents of an existing secrets.enc.yaml file"
                                ),
                            },
                            "secrets": {
                                "type": "array",
                                "description": "New secrets to add",
                                "items": SECRET_ITEM_SCHEMA,
                            },
                        },
                        "required": ["encrypted_content", "secrets"],
                    },
                ),
                Tool(
                    name="sops_add_metadata",
                    description=(
                        "Add _meta_unencrypted metadata to an existing "
                        "SOPS-encrypted file that lacks it, or describe the "
                        "keys a partial block leaves out. secret_metadata "
                        "must name exactly the keys the block doesn't "
                        "describe (every key, for a file with no block); "
                        "existing entries are kept and never replaced. "
                        "Decrypts the file, adds metadata, and re-encrypts "
                        "preserving original plaintext values. Requires a "
                        "private key for the target domain."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "encrypted_content": {
                                "type": "string",
                                "description": (
                                    "Contents of a secrets.enc.yaml file"
                                ),
                            },
                            "secret_metadata": {
                                "type": "object",
                                "description": (
                                    "Mapping of key names to metadata. "
                                    "Each value has 'source' "
                                    "('generated', 'external', or "
                                    "'derived') and optional "
                                    "'description'. For 'derived', also "
                                    "provide 'transform' and 'from'."
                                ),
                                "additionalProperties": {
                                    "type": "object",
                                    "properties": {
                                        "source": {
                                            "type": "string",
                                            "enum": list(VALID_SOURCES),
                                        },
                                        "description": {
                                            "type": "string",
                                        },
                                        "transform": {
                                            "type": "string",
                                            "enum": list(VALID_TRANSFORMS),
                                        },
                                        "from": {
                                            "type": "string",
                                        },
                                    },
                                    "required": ["source"],
                                },
                            },
                        },
                        "required": ["encrypted_content", "secret_metadata"],
                    },
                ),
                Tool(
                    name="sops_delete_secrets",
                    description=(
                        "Delete one or more keys from an existing "
                        "SOPS-encrypted file. Removes both the encrypted "
                        "value and the _meta_unencrypted entry. Rejects "
                        "deletion of keys that other derived secrets "
                        "depend on unless those dependents are also in "
                        "the delete list. Requires a private key for the domain."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "encrypted_content": {
                                "type": "string",
                                "description": (
                                    "Contents of an existing "
                                    "secrets.enc.yaml file"
                                ),
                            },
                            "key_names": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Keys to delete",
                            },
                        },
                        "required": ["encrypted_content", "key_names"],
                    },
                ),
                Tool(
                    name="sops_rename_secret",
                    description=(
                        "Rename a key in an existing SOPS-encrypted "
                        "file. Preserves the value, source type, and "
                        "metadata. Updates 'from' references in any "
                        "derived secrets that depend on the renamed "
                        "key. Requires a private key for the target domain."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "encrypted_content": {
                                "type": "string",
                                "description": (
                                    "Contents of an existing "
                                    "secrets.enc.yaml file"
                                ),
                            },
                            "old_name": {
                                "type": "string",
                                "description": "Current key name",
                            },
                            "new_name": {
                                "type": "string",
                                "description": (
                                    "New key name (must match "
                                    "^[A-Z][A-Z0-9_]*$ and not collide "
                                    "with an existing key)"
                                ),
                            },
                        },
                        "required": [
                            "encrypted_content", "old_name", "new_name",
                        ],
                    },
                ),
                Tool(
                    name="sops_update_external",
                    description=(
                        "Replace the value of an 'external' secret "
                        "(e.g. after the user rotated an upstream API "
                        "key). Rejects attempts to update 'generated' "
                        "or 'derived' secrets — use sops_rotate_generated "
                        "for those. Recomputes any derived secrets that "
                        "reference this key. Requires a private key for the domain."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "encrypted_content": {
                                "type": "string",
                                "description": (
                                    "Contents of an existing "
                                    "secrets.enc.yaml file"
                                ),
                            },
                            "key_name": {
                                "type": "string",
                                "description": "Key to update",
                            },
                            "value": {
                                "type": "string",
                                "description": "New plaintext value",
                            },
                        },
                        "required": [
                            "encrypted_content", "key_name", "value",
                        ],
                    },
                ),
                Tool(
                    name="sops_create_oidc_secret",
                    description=(
                        "Convenience tool: create an Authelia-compatible "
                        "OIDC client secret. Generates KEY_NAME as a "
                        "64-char alphanumeric 'generated' secret AND "
                        "KEY_NAME_HASH as a 'derived' PBKDF2-SHA512 hash "
                        "of it, stored together in a new encrypted file. "
                        "The hash is returned in the response for pasting "
                        "into Authelia's configuration.yml. Equivalent to "
                        "calling sops_create_secrets with one generated "
                        "and one derived (pbkdf2_sha512_authelia) entry."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "key_name": {
                                "type": "string",
                                "description": (
                                    "Base name for the plaintext secret "
                                    "(e.g. GRAFANA_OIDC_CLIENT_SECRET). "
                                    "The hash will be stored as "
                                    "KEY_NAME_HASH. Must match "
                                    "^[A-Z][A-Z0-9_]*$."
                                ),
                            },
                            "description": {
                                "type": "string",
                                "description": (
                                    "Human-readable note "
                                    "(e.g. 'OIDC client secret for Grafana')"
                                ),
                            },
                        },
                        "required": ["key_name"],
                    },
                ),
                Tool(
                    name="sops_create_k8s_secret",
                    description=(
                        "Create a Kubernetes Secret manifest (apiVersion v1, "
                        "kind Secret) with its values under stringData, "
                        "SOPS-encrypted so that only data/stringData is "
                        "ciphertext and apiVersion, kind, metadata and type "
                        "stay readable. The result decrypts with sops -d, "
                        "ksops or Flux straight into an applyable manifest; "
                        "commit it exactly as returned. Secrets take the "
                        "same sources as sops_create_secrets. The file is "
                        "create-only: every other mutation tool refuses it, "
                        "so to change or rotate anything, call this tool "
                        "again with the full set. Metadata (domain, sources, "
                        "generation parameters, never a value) goes in the "
                        f"{K8S_META_ANNOTATION} annotation."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "name": {
                                "type": "string",
                                "description": (
                                    "metadata.name: a lowercase RFC 1123 "
                                    "DNS subdomain"
                                ),
                            },
                            "namespace": {
                                "type": "string",
                                "description": (
                                    "metadata.namespace (optional): a "
                                    "lowercase RFC 1123 DNS label"
                                ),
                            },
                            "labels": {
                                "type": "object",
                                "additionalProperties": {"type": "string"},
                                "description": "metadata.labels (optional)",
                            },
                            "annotations": {
                                "type": "object",
                                "additionalProperties": {"type": "string"},
                                "description": (
                                    "metadata.annotations (optional). "
                                    f"{K8S_META_ANNOTATION} is reserved."
                                ),
                            },
                            "type": {
                                "type": "string",
                                "default": "Opaque",
                                "description": (
                                    "Secret type, e.g. Opaque or "
                                    "kubernetes.io/tls"
                                ),
                            },
                            "secrets": {
                                "type": "array",
                                "description": (
                                    "Secrets to place under stringData"
                                ),
                                "items": K8S_SECRET_ITEM_SCHEMA,
                            },
                        },
                        "required": ["name", "secrets"],
                    },
                ),
                Tool(
                    name="sops_list_domains",
                    description=(
                        "List the key domains this server is configured "
                        "with: their names, age recipients (public keys), "
                        "how many private keys the server holds for each, "
                        "and whether the domain can decrypt or only "
                        "encrypt. Never returns private key material."
                    ),
                    inputSchema={"type": "object", "properties": {}},
                ),
                Tool(
                    name="sops_rekey",
                    description=(
                        "Re-encrypt a SOPS file onto the current recipient "
                        "list of the named domain, updating its recorded "
                        "domain. This is the tool to run after a domain's "
                        "recipients change, and the way to clear the "
                        "'recipients do not match' refusal from the other "
                        "mutation tools. It changes who can read the file, "
                        "so 'domain' is required rather than inferred. "
                        "Requires a private key for that domain."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "encrypted_content": {
                                "type": "string",
                                "description": (
                                    "Contents of a secrets.enc.yaml file"
                                ),
                            },
                            "domain": {
                                "type": "string",
                                "description": (
                                    "Required. The domain whose current "
                                    "recipient list the file is re-encrypted "
                                    "to. This changes who can read the file, "
                                    "so it is never inferred from the file "
                                    "or defaulted. Call sops_list_domains to "
                                    "see the options."
                                ),
                            },
                        },
                        "required": ["encrypted_content", "domain"],
                    },
                ),
            ]

            # Every tool but the domain listing takes an optional domain.
            # Injecting it here rather than repeating it in nine schemas
            # means a tool added later cannot silently miss it.
            for tool in tools:
                if tool.name == "sops_list_domains":
                    continue
                properties = tool.inputSchema.setdefault("properties", {})
                properties.setdefault("domain", dict(DOMAIN_SCHEMA_PROPERTY))

            return tools

        @self.server.call_tool()
        async def call_tool(
            name: str, arguments: dict[str, Any]
        ) -> Sequence[TextContent]:
            try:
                if name == "sops_create_secrets":
                    return await self._create_secrets(arguments)
                if name == "sops_list_secrets":
                    return await self._list_secrets(arguments)
                if name == "sops_rotate_generated":
                    return await self._rotate_generated(arguments)
                if name == "sops_add_secrets":
                    return await self._add_secrets(arguments)
                if name == "sops_add_metadata":
                    return await self._add_metadata(arguments)
                if name == "sops_delete_secrets":
                    return await self._delete_secrets(arguments)
                if name == "sops_rename_secret":
                    return await self._rename_secret(arguments)
                if name == "sops_update_external":
                    return await self._update_external(arguments)
                if name == "sops_create_oidc_secret":
                    return await self._create_oidc_secret(arguments)
                if name == "sops_create_k8s_secret":
                    return await self._create_k8s_secret(arguments)
                if name == "sops_list_domains":
                    return await self._list_domains(arguments)
                if name == "sops_rekey":
                    return await self._rekey(arguments)
                return [TextContent(type="text", text=f"Unknown tool: {name}")]
            except (ValueError, SopsError) as e:
                return [TextContent(type="text", text=f"Error: {e}")]
            except Exception:
                # Don't echo the exception text back to the client — a
                # raised exception from deep in the encrypt/yaml/subprocess
                # path could in principle include secret-bearing context.
                # Detail goes to the server log only.
                logger.exception("Unexpected error handling %s", name)
                return [
                    TextContent(
                        type="text",
                        text="Internal error — check the server log.",
                    )
                ]

    async def _create_secrets(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        secrets_list = arguments.get("secrets", [])
        if not secrets_list:
            raise ValueError("No secrets provided")

        domain = self._resolve_domain(arguments)

        now = datetime.now(UTC).isoformat()
        resolved, meta_secrets, summary, derived_plaintexts = _process_batch(
            secrets_list,
            existing_values={},
            existing_meta={},
            now=now,
        )

        data: dict[str, Any] = dict(resolved.items())
        data["_meta_unencrypted"] = self._meta_block(meta_secrets, domain)

        encrypted_yaml = self.encryptor.encrypt(data, domain)

        summary_lines = ["Created secrets:", *summary]
        return _mutation_response(
            encrypted_yaml, summary_lines, derived_plaintexts, "new"
        )

    async def _create_k8s_secret(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        """Create a Kubernetes Secret manifest, encrypted under stringData.

        Everything the manifest carries in the clear is an argument,
        because the MAC covers plaintext too: nothing can be edited after
        the fact without breaking decryption.
        """
        name = _validate_dns_subdomain(arguments.get("name"), "Secret name")
        namespace = arguments.get("namespace")
        if namespace not in (None, "") and (
            not isinstance(namespace, str)
            or len(namespace) > _DNS_LABEL_MAX
            or not _DNS_LABEL_RE.fullmatch(namespace)
        ):
            raise ValueError(
                f"Invalid namespace {namespace!r}: must be a lowercase "
                "RFC 1123 DNS label (letters, digits and '-', at most 63 "
                "characters)."
            )
        labels = _validate_labels(arguments.get("labels"))
        annotations = _validate_string_map(
            arguments.get("annotations"), "annotation"
        )
        if K8S_META_ANNOTATION in annotations:
            raise ValueError(
                f"Annotation {K8S_META_ANNOTATION!r} is reserved: this tool "
                "writes the file's metadata there."
            )
        secret_type = arguments.get("type") or "Opaque"
        if (
            not isinstance(secret_type, str)
            or len(secret_type) > _DNS_SUBDOMAIN_MAX
            or not _SECRET_TYPE.fullmatch(secret_type)
        ):
            raise ValueError(f"Invalid Secret type {secret_type!r}.")

        secrets_list = arguments.get("secrets", [])
        if not secrets_list:
            raise ValueError("No secrets provided")
        _validate_spec_shapes(secrets_list)
        key_names = [spec["key_name"] for spec in secrets_list]
        _reject_duplicate_names(key_names)

        domain = self._resolve_domain(arguments)

        now = datetime.now(UTC).isoformat()
        resolved, meta_secrets, summary, derived_plaintexts = _process_batch(
            secrets_list,
            existing_values={},
            existing_meta={},
            now=now,
            validate_key=_validate_k8s_key_name,
        )

        metadata: dict[str, Any] = {"name": name}
        if namespace:
            metadata["namespace"] = namespace
        if labels:
            metadata["labels"] = labels
        metadata["annotations"] = {
            **annotations,
            K8S_META_ANNOTATION: json.dumps(
                self._meta_block(meta_secrets, domain),
                separators=(",", ":"),
            ),
        }
        manifest: dict[str, Any] = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": metadata,
            "type": secret_type,
            "stringData": {key: resolved[key] for key in key_names},
        }

        encrypted_yaml = self.encryptor.encrypt(
            manifest, domain, encrypted_regex=K8S_ENCRYPTED_REGEX
        )

        where = f"{namespace}/{name}" if namespace else name
        summary_lines = [
            f"Created Kubernetes Secret {where} (type: {secret_type}):",
            *summary,
            (
                "Commit it exactly as returned. It is create-only: to change "
                "anything, call sops_create_k8s_secret again with every "
                "secret."
            ),
        ]
        return _mutation_response(
            encrypted_yaml, summary_lines, derived_plaintexts, "new"
        )

    async def _list_secrets(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        content = arguments.get("encrypted_content", "")
        if not content:
            raise ValueError("No encrypted content provided")

        parsed = load_sops_yaml(content)
        if not isinstance(parsed, dict):
            raise ValueError("Content is not valid YAML")

        k8s = _is_k8s_secret_manifest(parsed)
        lines: list[str] = []
        if _is_k8s_secret_layout(parsed):
            meta: Any = _k8s_meta(parsed)
            secret_keys = [
                str(k)
                for field in ("stringData", "data")
                if isinstance(parsed.get(field), dict)
                for k in parsed[field]
            ]
            metadata = parsed.get("metadata")
            metadata = metadata if isinstance(metadata, dict) else {}
            where = (
                f"{metadata['namespace']}/" if metadata.get("namespace") else ""
            ) + str(metadata.get("name", "?"))
            lines.append(
                f"Kubernetes Secret {where} "
                f"(type: {parsed.get('type', 'Opaque')})"
            )
            lines.append(
                "Create-only: to change or rotate anything, create it again "
                "with sops_create_k8s_secret."
                if k8s
                else "Not made by sops_create_k8s_secret: manage it with the "
                "sops CLI."
            )
            lines.append("")
        else:
            meta = parsed.get("_meta_unencrypted", {})
            # A non-string key (an unquoted 123:) is listed, not crashed on.
            secret_keys = [
                k for k in parsed
                if k != "sops"
                and not (isinstance(k, str) and k.startswith("_"))
            ]
        meta_secrets = meta.get("secrets", {}) if isinstance(meta, dict) else {}
        if not isinstance(meta_secrets, dict):
            meta_secrets = {}

        lines.append("Secrets in file:")
        lines.append(f"{'Key':<30} {'Source':<12} {'Description'}")
        lines.append("-" * 70)

        for key in secret_keys:
            info = meta_secrets.get(key, {})
            if not isinstance(info, dict):
                info = {}
            # Read without decrypting, so the MAC has not vouched for any
            # of this: a field of the wrong type reads as absent.
            source = info.get("source")
            if not isinstance(source, str):
                source = "unknown"
            desc = info.get("description")
            if not isinstance(desc, str):
                desc = ""
            shown = key if isinstance(key, str) else repr(key)
            lines.append(f"{shown:<30} {source:<12} {desc}")

        if not secret_keys:
            lines.append("  (no secret keys found)")

        requested = str(arguments.get("domain") or "").strip()
        if requested:
            # Validate it so an unknown name is an error rather than a
            # confusing report about some other domain.
            self._resolve_domain(arguments)
        lines.extend(
            self._domain_report(content, meta, requested or None, k8s=k8s)
        )

        return [TextContent(type="text", text="\n".join(lines))]

    def _domain_report(
        self,
        content: str,
        meta: Any,
        requested: str | None = None,
        *,
        k8s: bool = False,
    ) -> list[str]:
        """Describe a file's domain binding for sops_list_secrets.

        Surfaces a recipient mismatch here so it can be seen before a
        mutation refuses, and never needs a private key to do it.

        ``requested`` is the caller's explicit ``domain`` argument. When
        given it is what the file is compared against, so the answer is
        about the domain that was asked about rather than the one the file
        happens to name.
        """
        recorded = None
        if isinstance(meta, dict) and isinstance(meta.get("domain"), str):
            recorded = meta["domain"].strip() or None

        try:
            actual = recipients_of(content)
            unsupported = unsupported_key_features(content)
        except SopsError:
            return ["", "Domain: (file has no readable sops metadata block)"]

        lines = ["", f"Recipients: {len(actual)}"]
        if k8s:
            # Ours, and refused by every mutation on purpose (create-only),
            # not because of a feature the server cannot reproduce, so the
            # regex is not reported as one. Anything else still is. The
            # recipient comparison below tells the reader whether the
            # domain has moved on since the manifest was made.
            unsupported = tuple(f for f in unsupported if f != "encrypted_regex")
        if unsupported:
            lines.append(
                f"  WARNING: this file uses {', '.join(unsupported)}, which "
                "this server cannot reproduce. Mutations will be refused; "
                "use the sops CLI."
            )
            if not actual:
                lines.append(
                    "  (its recipients are not a flat age list, so the "
                    "count above is not meaningful)"
                )

        if recorded is None:
            lines.append(
                "Domain: not recorded (pre-domains file; treated as "
                f"'{DEFAULT_DOMAIN}')"
            )
        else:
            lines.append(f"Domain: {recorded}")

        if requested:
            name = requested
            lines.append(f"Compared against the requested domain: {name}")
        else:
            name = recorded or DEFAULT_DOMAIN

        domain = self.domains.get(name)
        if unsupported:
            # Said already, above. Adding a recipient mismatch here would
            # only send the reader to sops_rekey, which refuses this file.
            return lines
        if domain is None:
            lines.append(
                f"  WARNING: domain '{name}' is not configured on this "
                f"server. Configured: {self._domain_names()}."
            )
        elif set(domain.recipients) != set(actual):
            remedy = (
                "Create the manifest again with sops_create_k8s_secret to "
                "move it onto the current list."
                if k8s
                else "Mutations will be refused; run sops_rekey to reconcile."
            )
            lines.append(
                f"  WARNING: the file's recipients do not match domain "
                f"'{name}' ({len(domain.recipients)} configured). {remedy}"
            )
        else:
            lines.append("  Recipients match the configured domain.")
        return lines

    async def _list_domains(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        """List configured domains. Public keys only — never key material."""
        lines = ["Configured domains:"]
        for name in sorted(self.domains):
            # public_summary is the single place that decides what is safe
            # to put in a response; render from it rather than reaching
            # into the Domain and risking a field it deliberately omits.
            summary = self.domains[name].public_summary()
            role = (
                "encrypt-only" if summary["encrypt_only"] else "encrypt+decrypt"
            )
            lines.append("")
            lines.append(f"{summary['name']}  ({role})")
            lines.append(f"  private keys held: {summary['key_count']}")
            lines.append(f"  recipients ({summary['recipient_count']}):")
            lines.extend(f"    - {r}" for r in summary["recipients"])
        return [TextContent(type="text", text="\n".join(lines))]

    async def _rekey(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        """Re-encrypt a file onto its domain's current recipient list.

        The one tool exempt from the recipient check, because changing the
        recipient set is its purpose. It still cannot move a file between
        domains: the keys offered to sops are the target domain's own, so a
        file this domain cannot read is a file this tool cannot rekey.
        """
        content = arguments.get("encrypted_content", "")
        if not content:
            raise ValueError("No encrypted content provided")

        if not str(arguments.get("domain") or "").strip():
            raise ValueError(
                "sops_rekey requires an explicit 'domain' — it changes who "
                "can read the file, so the target must be named rather than "
                f"inferred. Configured domains: {self._domain_names()}."
            )

        parsed = self._parse_for_mutation(content)

        # Rekey is exempt from the recipient check — changing the recipient
        # set is its purpose — but not from the envelope refusals, which
        # _parse_for_mutation above has run: it cannot reproduce a non-age
        # master key, a Shamir threshold or another encryption mode any
        # more than the other tools can.
        domain = self._resolve_domain(arguments)

        had_meta = "_meta_unencrypted" in parsed
        meta_block = parsed.get("_meta_unencrypted")
        recorded = None
        if isinstance(meta_block, dict) and isinstance(
            meta_block.get("domain"), str
        ):
            recorded = meta_block["domain"].strip() or None

        before = set(recipients_from(envelope_from(parsed)))

        # Rekey re-encrypts a file onto its own domain's current recipient
        # list. It is not a way to move a file into a different domain:
        # that reads with one key set and writes to another, which is the
        # one operation this design deliberately makes hard. Two domains
        # sharing a private key would otherwise let it happen quietly.
        if recorded is not None and recorded != domain.name:
            raise ValueError(
                f"File belongs to domain '{recorded}', not '{domain.name}'. "
                "sops_rekey re-encrypts a file onto its own domain's "
                "current recipient list; it does not move files between "
                "domains. To move it deliberately, decrypt with the sops "
                "CLI and create it afresh in the target domain."
            )

        # A file with no recorded domain still belongs somewhere, and the
        # guard above is dead for every file an older version has
        # round-tripped — which the mixed-version notes call routine. Fall
        # back to what the recipients say, but only where it matters and
        # only where it is unambiguous:
        #
        #   * the rekey would revoke a reader the file currently has, and
        #   * some other domain's recipients are exactly the file's.
        #
        # Widening never revokes anyone, so it stays allowed even when
        # another domain happens to share the file's current list. And a
        # rotation-era file, whose old recipient matches no configured
        # domain, still rekeys onto the new list.
        revokes = not before <= set(domain.recipients)
        if recorded is None and revokes:
            owner = next(
                (
                    other.name
                    for other in self.domains.values()
                    if other.name != domain.name
                    and set(other.recipients) == before
                ),
                None,
            )
            if owner is not None:
                raise ValueError(
                    f"File records no domain, but its recipients are exactly "
                    f"those of domain '{owner}', and rekeying to "
                    f"'{domain.name}' would revoke access for "
                    f"{len(before - set(domain.recipients))} of them. "
                    f"Pass domain '{owner}' to re-apply its current "
                    "recipient list, or use the sops CLI to move the file "
                    "deliberately."
                )
        meta = parsed.get("_meta_unencrypted", {})
        meta_secrets = meta.get("secrets", {}) if isinstance(meta, dict) else {}

        decrypted = self.encryptor.decrypt(content, domain)

        # Every root key but the block is carried through unchanged,
        # '_'-prefixed ones included: they used to be dropped (#67).
        new_data: dict[str, Any] = {
            key: value
            for key, value in decrypted.items()
            if key != META_KEY
        }
        # A legacy file has no metadata block, and stamping an empty one on
        # would lock out sops_add_metadata (which refuses a file that
        # already has a block) while sops_rotate_generated still refuses a
        # block with no secrets. Leave it legacy so the retrofit path stays
        # open; the recipient check, not the recorded name, is what guards
        # the next mutation.
        if had_meta:
            new_data["_meta_unencrypted"] = self._meta_block(
                meta_secrets,
                domain,
                meta.get("version", 1) if isinstance(meta, dict) else 1,
            )

        encrypted_yaml = self.encryptor.encrypt(
            new_data, domain, carried=decrypted
        )

        after = set(domain.recipients)
        added = len(after - before)
        removed = len(before - after)
        summary = [
            f"Rekeyed onto domain '{domain.name}'.",
            (
                f"Recipients: {len(before)} -> {len(after)} "
                f"({added} added, {removed} removed)."
            ),
        ]
        if removed:
            summary.append(
                f"{removed} recipient(s) can no longer read this file once "
                "you write it back."
            )
        if not had_meta:
            summary.append(
                "This file has no _meta_unencrypted block, so the domain "
                "was not recorded in it. Run sops_add_metadata to retrofit "
                "one, or pass 'domain' explicitly on later calls."
            )
        return [
            TextContent(type="text", text=encrypted_yaml),
            TextContent(type="text", text="\n".join(summary)),
        ]

    async def _rotate_generated(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        content = arguments.get("encrypted_content", "")
        if not content:
            raise ValueError("No encrypted content provided")

        parsed = self._parse_for_mutation(content)

        meta = parsed.get("_meta_unencrypted", {})
        meta_secrets = meta.get("secrets", {}) if isinstance(meta, dict) else {}

        if not meta_secrets:
            raise ValueError(
                "No _meta_unencrypted block found. "
                "Cannot determine which secrets to rotate."
            )
        if not isinstance(meta_secrets, dict):
            raise ValueError(
                "The file's _meta_unencrypted block is malformed (its "
                "'secrets' is not a mapping). Fix it with the sops CLI; "
                "nothing was changed."
            )

        domain = self._resolve_domain(arguments, meta)
        self._check_recipients(parsed, domain)

        decrypted = self.encryptor.decrypt(content, domain)

        # Keys the block doesn't describe are carried through unchanged
        # and never rotated (#67, operator decision on #67). They used to
        # be refused (#46), and before that dropped: sops_add_secrets on a
        # legacy file writes a block listing only the new keys, and the
        # sops CLI can add '_'-prefixed keys no entry may describe. An
        # entry that isn't a mapping doesn't describe its key either:
        # topological_order skips it. Only names are reported, never values.
        def _described(key: Any) -> bool:
            return isinstance(meta_secrets, dict) and isinstance(
                meta_secrets.get(key), dict
            )

        undescribed = [
            key
            for key in decrypted
            if key != META_KEY and not _described(key)
        ]

        now = datetime.now(UTC).isoformat()
        new_data: dict[str, Any] = {}
        rotated: list[str] = []
        recomputed: list[str] = []
        preserved: list[str] = []
        derived_plaintexts: list[str] = []
        weak: list[str] = []

        # An undescribed key counts as an unchanging source, so a derived
        # entry built on one is kept rather than called dangling.
        order = topological_order({
            **meta_secrets,
            **{key: {"source": "external"} for key in undescribed},
        })
        changed: set[str] = set()

        for key in order:
            if key in undescribed:
                continue
            info = meta_secrets.get(key, {})
            source = info.get("source")
            if source == "generated":
                gen = info.get("generation", {})
                length = gen.get("length", 32)
                charset = gen.get("charset", "alphanumeric")
                exclude_chars = gen.get("exclude_chars", "")
                new_data[key] = generate_secret(length, charset, exclude_chars)
                info["last_rotated"] = now
                rotated.append(key)
                warning = entropy_warning(length, charset, exclude_chars)
                if warning:
                    weak.append(f"    {key}: {warning}")
                changed.add(key)
            elif source == "derived":
                derivation = info.get("derivation", {})
                transform = derivation.get("transform")
                source_key = derivation.get("from")
                if not transform or not source_key:
                    raise ValueError(
                        f"Derived secret {key!r} has incomplete derivation "
                        "metadata"
                    )
                if source_key in changed:
                    if source_key not in new_data:
                        raise ValueError(
                            f"Derived secret {key!r} references missing "
                            f"source {source_key!r}"
                        )
                    new_data[key] = derive_secret(
                        new_data[source_key], transform
                    )
                    info["last_rotated"] = now
                    recomputed.append(key)
                    changed.add(key)
                    derived_plaintexts.append(f"{key} = {new_data[key]}")
                else:
                    if key not in decrypted:
                        raise ValueError(
                            f"Derived secret {key!r} is in metadata but "
                            "missing from encrypted file"
                        )
                    new_data[key] = decrypted[key]
                    preserved.append(key)
            else:
                if key not in decrypted:
                    raise ValueError(
                        f"External secret {key!r} is in metadata but "
                        "missing from encrypted file"
                    )
                new_data[key] = decrypted[key]
                preserved.append(key)

        for key in undescribed:
            new_data[key] = decrypted[key]

        new_data["_meta_unencrypted"] = self._meta_block(
            meta_secrets, domain, meta.get("version", 1)
        )

        encrypted_yaml = self.encryptor.encrypt(
            new_data, domain, carried=decrypted
        )

        summary_lines = ["Rotation complete:"]
        if rotated:
            summary_lines.append(f"  Rotated: {', '.join(rotated)}")
            summary_lines.extend(weak)
        if recomputed:
            summary_lines.append(f"  Recomputed (derived): {', '.join(recomputed)}")
        if preserved:
            summary_lines.append(f"  Preserved: {', '.join(preserved)}")
        if undescribed:
            summary_lines.append(
                "  Kept unchanged (not described by the _meta_unencrypted "
                f"block, so never rotated): {', '.join(undescribed)}"
            )

        return _mutation_response(
            encrypted_yaml, summary_lines, derived_plaintexts, "changed"
        )

    async def _add_secrets(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        content = arguments.get("encrypted_content", "")
        if not content:
            raise ValueError("No encrypted content provided")

        secrets_list = arguments.get("secrets", [])
        if not secrets_list:
            raise ValueError("No secrets provided")

        parsed = self._parse_for_mutation(content)

        meta = parsed.get("_meta_unencrypted", {})
        meta_secrets = meta.get("secrets", {}) if isinstance(meta, dict) else {}

        existing_keys = {k for k in parsed if k not in ("sops", META_KEY)}

        _validate_spec_shapes(secrets_list)
        new_key_names = [s["key_name"] for s in secrets_list]
        _reject_duplicate_names(new_key_names)
        collisions = set(new_key_names) & existing_keys
        if collisions:
            raise ValueError(
                f"Keys already exist in file: {', '.join(sorted(collisions))}. "
                "Use sops_rotate_generated or sops_update_external to change "
                "existing secrets."
            )

        domain = self._resolve_domain(arguments, meta)
        self._check_recipients(parsed, domain)

        decrypted = self.encryptor.decrypt(content, domain)

        # '_'-prefixed keys are carried through too: they used to be
        # dropped (#67, #83).
        existing_values = {
            k: v for k, v in decrypted.items() if k != META_KEY
        }
        preserved = list(existing_values.keys())

        now = datetime.now(UTC).isoformat()
        resolved, merged_meta, summary, derived_plaintexts = _process_batch(
            secrets_list,
            existing_values=existing_values,
            existing_meta=dict(meta_secrets),
            now=now,
        )

        new_data: dict[str, Any] = dict(resolved.items())
        new_data["_meta_unencrypted"] = self._meta_block(
            merged_meta,
            domain,
            meta.get("version", 1) if isinstance(meta, dict) else 1,
        )

        encrypted_yaml = self.encryptor.encrypt(
            new_data, domain, carried=decrypted
        )

        summary_lines = ["Secrets added:", *summary]
        if preserved:
            summary_lines.append(f"Preserved: {', '.join(preserved)}")
        # A legacy file (no block, or a partial one) comes back with a block
        # that leaves its older keys out, and sops_rotate_generated refuses
        # such a file (#46). Say so now, and how to repair it (#72).
        undescribed = sorted(
            str(k)
            for k in resolved
            if not isinstance(merged_meta.get(k), dict)
        )
        if undescribed:
            summary_lines.append(
                "Note: the _meta_unencrypted block does not describe "
                f"{len(undescribed)} key(s): {', '.join(undescribed)}. "
                "sops_rotate_generated keeps them unchanged and never "
                "rotates them; to record how they rotate, describe them "
                "with sops_add_metadata (rename any whose name doesn't "
                "match ^[A-Z][A-Z0-9_]*$ first, "
                f"{_rename_hint(decrypted)})."
            )

        return _mutation_response(
            encrypted_yaml, summary_lines, derived_plaintexts, "new"
        )

    async def _add_metadata(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        content = arguments.get("encrypted_content", "")
        if not content:
            raise ValueError("No encrypted content provided")

        secret_metadata = arguments.get("secret_metadata", {})
        if not secret_metadata:
            raise ValueError("No secret_metadata provided")
        if not isinstance(secret_metadata, dict):
            raise ValueError("secret_metadata must be an object")

        parsed = self._parse_for_mutation(content)

        # Two cases (#72). A legacy file has no block: describe every key.
        # A file with a partial block (sops_add_secrets on a legacy file
        # writes one) gets entries for the keys the block doesn't describe,
        # and only those: an entry already there is never replaced, so this
        # can't be used to change how a described key rotates. "Described"
        # means what sops_rotate_generated's guard means: a mapping entry.
        has_block = "_meta_unencrypted" in parsed
        meta = parsed.get("_meta_unencrypted")
        existing: dict = {}
        if has_block:
            existing_secrets = (
                meta.get("secrets", {}) if isinstance(meta, dict) else None
            )
            if not isinstance(existing_secrets, dict):
                raise ValueError(
                    "The file's _meta_unencrypted block is malformed (it, or "
                    "its 'secrets', is not a mapping). Fix it with the sops "
                    "CLI; nothing was changed."
                )
            existing = existing_secrets

        file_keys = [
            k for k in parsed if k not in ("sops", "_meta_unencrypted")
        ]
        # The file is rebuilt from its decrypted keys, and a key no entry
        # can describe (entries need ^[A-Z][A-Z0-9_]*$) would either be
        # dropped or left for sops_rotate_generated to refuse. Refuse here
        # instead, naming it (never its value).
        indescribable = sorted(
            str(k)
            for k in file_keys
            if not isinstance(k, str) or not KEY_NAME_PATTERN.fullmatch(k)
        )
        if indescribable:
            raise ValueError(
                f"File has {len(indescribable)} root key(s) that no "
                f"metadata entry can describe: {', '.join(indescribable)}. "
                "Entries need names matching ^[A-Z][A-Z0-9_]*$. Rename them "
                f"first, {_rename_hint(file_keys)}; nothing was changed."
            )

        described = sorted(
            k for k in file_keys if isinstance(existing.get(k), dict)
        )
        undescribed = sorted(k for k in file_keys if k not in described)
        if has_block and not undescribed:
            raise ValueError(
                "The file's _meta_unencrypted block already describes every "
                "key. Use sops_rotate_generated, sops_add_secrets or "
                "sops_update_external instead."
            )

        already = sorted(set(secret_metadata) & set(described))
        if already:
            raise ValueError(
                "The _meta_unencrypted block already describes "
                f"{', '.join(already)}. sops_add_metadata only adds entries "
                "for keys the block doesn't describe, and never replaces "
                "one; leave these out."
            )

        meta_keys = sorted(secret_metadata.keys())
        if undescribed != meta_keys:
            missing_from_meta = set(undescribed) - set(meta_keys)
            extra_in_meta = set(meta_keys) - set(file_keys)
            parts = []
            if missing_from_meta:
                parts.append(
                    f"Keys in file but not in metadata: "
                    f"{', '.join(sorted(missing_from_meta))}"
                )
            if extra_in_meta:
                parts.append(
                    f"Keys in metadata but not in file: "
                    f"{', '.join(sorted(extra_in_meta))}"
                )
            raise ValueError(
                f"Key mismatch between file and metadata. {'; '.join(parts)}"
            )

        # A derived entry may build on any key in the file: one the block
        # already describes, or one described in this call.
        known_keys = set(file_keys)
        for key_name, spec in secret_metadata.items():
            _validate_key_name(key_name)
            if not isinstance(spec, dict):
                raise ValueError(
                    f"Metadata for {key_name} must be an object"
                )
            source = spec.get("source")
            if source not in VALID_SOURCES:
                raise ValueError(
                    f"Invalid source {source!r} for {key_name}. "
                    f"Must be one of: {', '.join(VALID_SOURCES)}"
                )
            if source == "derived":
                transform = spec.get("transform")
                from_key = spec.get("from")
                if not transform:
                    raise ValueError(
                        f"Derived metadata for {key_name} requires 'transform'"
                    )
                if transform not in VALID_TRANSFORMS:
                    raise ValueError(
                        f"Unknown transform {transform!r} for {key_name}"
                    )
                if not from_key:
                    raise ValueError(
                        f"Derived metadata for {key_name} requires 'from'"
                    )
                if not isinstance(from_key, str):
                    raise ValueError(
                        f"Derived metadata for {key_name}: 'from' must be "
                        "a string"
                    )
                if from_key == key_name:
                    raise ValueError(
                        f"Derived secret {key_name} cannot reference itself"
                    )
                if from_key not in known_keys:
                    raise ValueError(
                        f"Derived metadata for {key_name}: source "
                        f"{from_key!r} is not in the file"
                    )

        now = datetime.now(UTC).isoformat()
        new_entries: dict[str, Any] = {}
        for key_name, meta_in in secret_metadata.items():
            source = meta_in["source"]
            entry: dict[str, Any] = {"source": source}
            if meta_in.get("description"):
                entry["description"] = meta_in["description"]
            if source == "generated":
                entry["generation"] = {
                    "length": 32,
                    "charset": "alphanumeric",
                }
                entry["last_rotated"] = now
            elif source == "derived":
                entry["derivation"] = {
                    "transform": meta_in["transform"],
                    "from": meta_in["from"],
                }
                entry["last_rotated"] = now
            new_entries[key_name] = entry

        # Existing entries are kept as they are, including any for a key
        # not in the file; an undescribed key's non-mapping entry (a bare
        # name, say) is replaced by its new one.
        meta_secrets = {**existing, **new_entries}
        # Refuse a derivation cycle this call would create (a new entry
        # deriving from a key whose entry derives from it, or two new ones
        # from each other): rotation would refuse the result. A problem the
        # existing block already had isn't this call's; it is only named.
        # The baseline counts the keys described here as present (a partial
        # block's derived entry may name one), but not as deriving.
        try:
            topological_order({
                **existing,
                **{k: {"source": "external"} for k in new_entries},
            })
            existing_problem = ""
        except ValueError as exc:
            existing_problem = str(exc)
        if not existing_problem:
            try:
                topological_order(meta_secrets)
            except ValueError as exc:
                raise ValueError(
                    f"The resulting metadata would not rotate: {exc}. "
                    "Nothing was changed."
                ) from exc
        # A legacy file has no block to read a domain hint from, so its
        # domain comes from the argument or the default. A partial block's
        # hint is used like any other tool's: _check_recipients is what
        # makes trusting it safe.
        domain = self._resolve_domain(arguments, meta if has_block else None)
        self._check_recipients(parsed, domain)

        decrypted = self.encryptor.decrypt(content, domain)

        stale = sorted(str(k) for k in existing if k not in file_keys)

        # A derived entry claims the key's value is derive(from). Warn, not
        # refuse, where the value in the file doesn't bear that out (#83):
        # it would not hold until `from` changes and the key is recomputed.
        # Names only, never values.
        # A salted check runs PBKDF2, so it runs off the event loop.
        derived_entries = [
            (key_name, entry["derivation"])
            for key_name, entry in new_entries.items()
            if entry["source"] == "derived"
        ]
        verdicts = await asyncio.to_thread(
            lambda: [
                derivation_holds(
                    decrypted.get(derivation["from"]),
                    derivation["transform"],
                    decrypted.get(key_name),
                )
                for key_name, derivation in derived_entries
            ]
        )
        mismatched: list[str] = []
        unverified: list[str] = []
        for (key_name, derivation), holds in zip(
            derived_entries, verdicts, strict=True
        ):
            if holds is False:
                mismatched.append(
                    f"{key_name} (from {derivation['from']}, "
                    f"{derivation['transform']})"
                )
            elif holds is None:
                unverified.append(key_name)

        new_data = {
            key: value
            for key, value in decrypted.items()
            if key != "_meta_unencrypted"
        }

        new_data["_meta_unencrypted"] = self._meta_block(
            meta_secrets,
            domain,
            meta.get("version", 1) if isinstance(meta, dict) else 1,
        )

        encrypted_yaml = self.encryptor.encrypt(
            new_data, domain, carried=decrypted
        )

        summary_lines = ["Added metadata:"]
        for key_name, entry in new_entries.items():
            source = entry["source"]
            desc = entry.get("description", "")
            desc_str = f" - {desc}" if desc else ""
            summary_lines.append(f"  {key_name}: {source}{desc_str}")
        if described:
            summary_lines.append(
                f"Kept existing entries: {', '.join(described)}"
            )
        if mismatched:
            summary_lines.append(
                "Warning: the current value of "
                f"{', '.join(mismatched)} is not what its transform makes "
                "of its source, so the recorded derivation does not hold "
                "yet. It is recomputed when its source changes "
                "(sops_rotate_generated, or sops_update_external on an "
                "external source). If the key isn't meant to follow its "
                "source, describe it as 'external' instead."
            )
        if unverified:
            summary_lines.append(
                "Note: could not check that the current value of "
                f"{', '.join(unverified)} matches its derivation (its hash "
                "is not in the form this server writes)."
            )
        if stale:
            summary_lines.append(
                "Note: the block also has entries for key(s) not in the "
                f"file: {', '.join(stale)}. They were kept. "
                "sops_rotate_generated refuses an 'external' one, re-creates "
                "a 'generated' one, and re-creates a 'derived' one when its "
                "source rotates (refusing it otherwise); remove any you "
                "don't want with the sops CLI."
            )
        if existing_problem:
            summary_lines.append(
                "Note: the existing metadata already fails rotation's "
                f"derivation check ({existing_problem}); fix it with the "
                "sops CLI."
            )

        return [
            TextContent(type="text", text=encrypted_yaml),
            TextContent(type="text", text="\n".join(summary_lines)),
        ]

    async def _create_oidc_secret(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        key_name = arguments.get("key_name", "")
        if not key_name:
            raise ValueError("key_name is required")
        _validate_key_name(key_name)

        description = arguments.get("description", "")
        hash_key = f"{key_name}_HASH"

        base_spec: dict[str, Any] = {
            "key_name": key_name,
            "source": "generated",
            "length": 64,
            "charset": "alphanumeric",
        }
        hash_spec: dict[str, Any] = {
            "key_name": hash_key,
            "source": "derived",
            "transform": "pbkdf2_sha512_authelia",
            "from": key_name,
        }
        if description:
            base_spec["description"] = description
            hash_spec["description"] = f"{description} (Authelia hash)"

        return await self._create_secrets(
            {
                "secrets": [base_spec, hash_spec],
                "domain": arguments.get("domain"),
            }
        )

    async def _delete_secrets(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        content = arguments.get("encrypted_content", "")
        if not content:
            raise ValueError("No encrypted content provided")

        key_names = arguments.get("key_names") or []
        if not key_names:
            raise ValueError("No key_names provided")

        parsed = self._parse_for_mutation(content)

        existing_keys = {k for k in parsed if k not in ("sops", META_KEY)}
        missing = [k for k in key_names if k not in existing_keys]
        if missing:
            raise ValueError(
                f"Keys not found in file: {', '.join(sorted(missing))}"
            )

        meta = parsed.get("_meta_unencrypted", {})
        meta_secrets = meta.get("secrets", {}) if isinstance(meta, dict) else {}

        to_delete = set(key_names)
        for key in key_names:
            dependents = dependents_of(meta_secrets, key)
            unresolved = [d for d in dependents if d not in to_delete]
            if unresolved:
                raise ValueError(
                    f"Cannot delete {key!r}: derived secret(s) "
                    f"{', '.join(sorted(unresolved))} depend on it. "
                    "Delete them in the same call or drop the derivation "
                    "first."
                )

        domain = self._resolve_domain(arguments, meta)
        self._check_recipients(parsed, domain)

        decrypted = self.encryptor.decrypt(content, domain)

        # Every other root key is carried through, '_'-prefixed ones
        # included (#67).
        new_data: dict[str, Any] = {
            key: value
            for key, value in decrypted.items()
            if key != META_KEY and key not in to_delete
        }

        # Written only where the file had one, as sops_rekey does: a block
        # stamped onto a legacy file says nothing (#67).
        if META_KEY in parsed:
            new_meta = {
                k: v for k, v in meta_secrets.items() if k not in to_delete
            }
            new_data[META_KEY] = self._meta_block(
                new_meta,
                domain,
                meta.get("version", 1) if isinstance(meta, dict) else 1,
            )

        encrypted_yaml = self.encryptor.encrypt(
            new_data, domain, carried=decrypted
        )

        summary = f"Deleted: {', '.join(sorted(to_delete))}"
        return [
            TextContent(type="text", text=encrypted_yaml),
            TextContent(type="text", text=summary),
        ]

    async def _rename_secret(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        content = arguments.get("encrypted_content", "")
        if not content:
            raise ValueError("No encrypted content provided")

        old_name = arguments.get("old_name", "")
        new_name = arguments.get("new_name", "")
        if not old_name or not new_name:
            raise ValueError("old_name and new_name are required")
        _validate_key_name(new_name)
        if old_name == new_name:
            raise ValueError("old_name and new_name are identical")

        parsed = self._parse_for_mutation(content)

        existing_keys = {k for k in parsed if k not in ("sops", META_KEY)}
        if old_name not in existing_keys:
            raise ValueError(f"Key {old_name!r} not found in file")
        if new_name in existing_keys:
            raise ValueError(
                f"Key {new_name!r} already exists in file"
            )

        meta = parsed.get("_meta_unencrypted", {})
        meta_secrets = meta.get("secrets", {}) if isinstance(meta, dict) else {}

        domain = self._resolve_domain(arguments, meta)
        self._check_recipients(parsed, domain)

        decrypted = self.encryptor.decrypt(content, domain)

        # Every other root key is carried through, '_'-prefixed ones
        # included (#67).
        new_data: dict[str, Any] = {}
        for key, value in decrypted.items():
            if key == META_KEY:
                continue
            target_key = new_name if key == old_name else key
            new_data[target_key] = value

        new_meta: dict[str, Any] = {}
        dependents_updated: list[str] = []
        for key, entry in meta_secrets.items():
            target_key = new_name if key == old_name else key
            if (
                isinstance(entry, dict)
                and entry.get("source") == "derived"
                and (entry.get("derivation") or {}).get("from") == old_name
            ):
                updated = dict(entry)
                updated["derivation"] = dict(entry["derivation"])
                updated["derivation"]["from"] = new_name
                new_meta[target_key] = updated
                if target_key != old_name:
                    dependents_updated.append(target_key)
            else:
                new_meta[target_key] = entry

        # Written only where the file had one, as sops_rekey does (#67).
        if META_KEY in parsed:
            new_data[META_KEY] = self._meta_block(
                new_meta,
                domain,
                meta.get("version", 1) if isinstance(meta, dict) else 1,
            )

        encrypted_yaml = self.encryptor.encrypt(
            new_data, domain, carried=decrypted
        )

        summary_lines = [f"Renamed {old_name} -> {new_name}"]
        if dependents_updated:
            summary_lines.append(
                "Updated derivation references in: "
                + ", ".join(sorted(dependents_updated))
            )

        return [
            TextContent(type="text", text=encrypted_yaml),
            TextContent(type="text", text="\n".join(summary_lines)),
        ]

    async def _update_external(
        self, arguments: dict[str, Any]
    ) -> Sequence[TextContent]:
        content = arguments.get("encrypted_content", "")
        if not content:
            raise ValueError("No encrypted content provided")

        key_name = arguments.get("key_name", "")
        if not key_name:
            raise ValueError("key_name is required")
        new_value = arguments.get("value")
        if new_value is None or new_value == "":
            raise ValueError("value is required")

        parsed = self._parse_for_mutation(content)

        existing_keys = {k for k in parsed if k not in ("sops", META_KEY)}
        if key_name not in existing_keys:
            raise ValueError(f"Key {key_name!r} not found in file")

        meta = parsed.get("_meta_unencrypted", {})
        meta_secrets = meta.get("secrets", {}) if isinstance(meta, dict) else {}
        info = meta_secrets.get(key_name, {})
        source = info.get("source") if isinstance(info, dict) else None

        if source != "external":
            raise ValueError(
                f"Cannot update {key_name!r}: source is {source!r}, "
                "not 'external'. Use sops_rotate_generated for generated "
                "or derived secrets."
            )

        domain = self._resolve_domain(arguments, meta)
        self._check_recipients(parsed, domain)

        decrypted = self.encryptor.decrypt(content, domain)

        now = datetime.now(UTC).isoformat()
        # Every other root key is carried through, '_'-prefixed ones
        # included (#67). The block is always rewritten: an 'external'
        # entry for key_name was required above, so the file has one.
        new_data: dict[str, Any] = {}
        for key, value in decrypted.items():
            if key == META_KEY:
                continue
            new_data[key] = new_value if key == key_name else value

        info = dict(info)
        info["last_rotated"] = now
        meta_secrets = dict(meta_secrets)
        meta_secrets[key_name] = info

        recomputed: list[str] = []
        derived_plaintexts: list[str] = []
        order = topological_order(meta_secrets)
        changed = {key_name}
        for k in order:
            entry = meta_secrets.get(k, {})
            if not isinstance(entry, dict) or entry.get("source") != "derived":
                continue
            derivation = entry.get("derivation") or {}
            # topological_order() above has already raised for any derived
            # entry whose `from` is missing, None or empty, so by here it is
            # a str. Stated with a cast rather than re-checked: a second
            # runtime guard would be unreachable, and would read as live
            # error-handling to the next person.
            src = cast(str, derivation.get("from"))
            if src in changed:
                transform = derivation.get("transform")
                if not transform:
                    raise ValueError(
                        f"Derived secret {k!r} missing transform"
                    )
                new_data[k] = derive_secret(new_data[src], transform)
                entry = dict(entry)
                entry["last_rotated"] = now
                meta_secrets[k] = entry
                changed.add(k)
                recomputed.append(k)
                derived_plaintexts.append(f"{k} = {new_data[k]}")

        new_data["_meta_unencrypted"] = self._meta_block(
            meta_secrets,
            domain,
            meta.get("version", 1) if isinstance(meta, dict) else 1,
        )

        encrypted_yaml = self.encryptor.encrypt(
            new_data, domain, carried=decrypted
        )

        summary_lines = [f"Updated external secret: {key_name}"]
        if recomputed:
            summary_lines.append(
                "Recomputed (derived): " + ", ".join(recomputed)
            )

        return _mutation_response(
            encrypted_yaml, summary_lines, derived_plaintexts, "changed"
        )

    async def run(self) -> None:
        """Run the server with stdio transport."""
        async with stdio_server() as (read_stream, write_stream):
            await self.server.run(
                read_stream,
                write_stream,
                self.server.create_initialization_options(),
            )

    def _build_sse_app(
        self,
        allowed_hosts: list[str] | None = None,
    ) -> Starlette:
        """Build the Starlette app used by the SSE transport.

        Exposed as a separate method so the wired-up app — including the
        DNS-rebinding middleware inside SseServerTransport — can be exercised
        from tests without spinning up uvicorn.
        """
        # Imported lazily: the stdio transport must not pull in the HTTP
        # server stack just to start.
        from mcp.server.sse import SseServerTransport  # noqa: PLC0415
        from mcp.server.transport_security import (  # noqa: PLC0415
            TransportSecuritySettings,
        )

        if allowed_hosts is None:
            allowed_hosts = [
                "127.0.0.1", "127.0.0.1:*", "localhost", "localhost:*",
            ]
        security_settings = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
            allowed_origins=[],
        )
        sse = SseServerTransport(
            "/messages/", security_settings=security_settings,
        )
        api_token = os.environ.get("SOPS_MCP_API_TOKEN")

        class _ResponseAlreadySent(Response):
            """Return this from a Starlette endpoint when the underlying
            ASGI response has already been written directly via send() —
            e.g. by MCP's transport-security middleware. Its __call__ is
            a no-op, so Starlette won't try to double-send."""

            def __init__(self) -> None:
                super().__init__(b"")

            async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
                return

        async def handle_sse(request: Request) -> Response:
            if api_token and request.headers.get(
                "authorization"
            ) != f"Bearer {api_token}":
                return PlainTextResponse("Unauthorized", status_code=401)
            try:
                async with sse.connect_sse(
                    # request._send is how MCP's SSE transport expects to
                    # be handed the raw ASGI send callable.
                    request.scope, request.receive, request._send,  # noqa: SLF001
                ) as (read_stream, write_stream):
                    await self.server.run(
                        read_stream,
                        write_stream,
                        self.server.create_initialization_options(),
                        stateless=True,
                    )
            except ValueError:
                # SseServerTransport raises ValueError AFTER the transport-
                # security middleware has already written a 4xx response
                # (bad Host, bad Content-Type). Starlette would otherwise
                # convert it to a 500 and try to double-send.
                return _ResponseAlreadySent()
            # After a normal SSE lifecycle, the stream has already been
            # fully written — same "don't double-send" rule applies.
            return _ResponseAlreadySent()

        async def handle_messages(
            scope: Any, receive: Any, send: Any
        ) -> None:
            if api_token:
                from starlette.datastructures import Headers  # noqa: PLC0415

                headers = Headers(scope=scope)
                if headers.get("authorization") != f"Bearer {api_token}":
                    response = PlainTextResponse(
                        "Unauthorized", status_code=401
                    )
                    await response(scope, receive, send)
                    return
            await sse.handle_post_message(scope, receive, send)

        async def health(request: Request) -> PlainTextResponse:
            return PlainTextResponse("ok")

        return Starlette(
            routes=[
                Route("/health", health, methods=["GET"]),
                Route("/sse", handle_sse, methods=["GET"]),
                Mount("/messages/", app=handle_messages),
            ],
        )

    async def run_sse(
        self,
        host: str = "127.0.0.1",
        port: int = 55090,
        allowed_hosts: list[str] | None = None,
    ) -> None:
        """Run the server with SSE transport over HTTP.

        DNS rebinding protection is always enabled: the underlying
        SseServerTransport is constructed with TransportSecuritySettings
        that validate the Host header against `allowed_hosts`. When
        `allowed_hosts` is None, the default is loopback only.
        """
        # Imported lazily so the stdio transport never pays for uvicorn.
        import uvicorn  # noqa: PLC0415

        app = self._build_sse_app(allowed_hosts=allowed_hosts)
        config = uvicorn.Config(app, host=host, port=port, log_level="info")
        server = uvicorn.Server(config)
        await server.serve()


def create_server() -> SopsMcpServer:
    """Create a server from environment variables.

    The v1 variables (SOPS_MCP_AGE_PUBLIC_KEY / SOPS_AGE_RECIPIENTS, plus
    SOPS_AGE_KEY) become the 'default' domain, so an existing deployment
    needs no configuration change. SOPS_MCP_DOMAINS_FILE adds named
    domains alongside it.
    """
    try:
        domains = load_domains()
    except DomainConfigError as exc:
        raise RuntimeError(str(exc)) from exc

    sops_binary = os.environ.get("SOPS_MCP_SOPS_BINARY", "sops")
    encryptor = SopsEncryptor(sops_binary)

    for name in sorted(domains):
        domain = domains[name]
        logger.info(
            "domain %r: %d recipient(s), %d private key(s)%s",
            name,
            len(domain.recipients),
            len(domain.keys),
            " (encrypt-only)" if domain.encrypt_only else "",
        )

    return SopsMcpServer(
        encryptor, domains, require_domain=require_explicit_domain()
    )


def main() -> None:
    """Entry point."""
    transport = os.environ.get("SOPS_MCP_TRANSPORT", "stdio")
    log_level = os.environ.get("SOPS_MCP_LOG_LEVEL", "WARNING")
    logging.basicConfig(
        level=getattr(logging, log_level.upper(), logging.WARNING),
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )

    server = create_server()

    if transport == "sse":
        host = os.environ.get("SOPS_MCP_HOST", "127.0.0.1")
        port = int(os.environ.get("SOPS_MCP_PORT", "55090"))
        api_token = os.environ.get("SOPS_MCP_API_TOKEN")
        if host == "0.0.0.0" and not api_token:  # noqa: S104 - the refusal
            raise RuntimeError(
                "Refusing to bind the SSE transport to 0.0.0.0 without "
                "SOPS_MCP_API_TOKEN. Either set the token, bind to "
                "127.0.0.1, or place the server behind an authenticating "
                "reverse proxy."
            )
        allowed_hosts_env = os.environ.get("SOPS_MCP_ALLOWED_HOSTS", "").strip()
        allowed_hosts: list[str] | None = None
        if allowed_hosts_env:
            allowed_hosts = [
                h.strip() for h in allowed_hosts_env.split(",") if h.strip()
            ]
        elif host != "127.0.0.1":
            logger.warning(
                "SOPS_MCP_HOST=%s but SOPS_MCP_ALLOWED_HOSTS is unset; "
                "falling back to loopback-only allowed_hosts. Clients whose "
                "Host header is not 127.0.0.1/localhost will be rejected. "
                "Set SOPS_MCP_ALLOWED_HOSTS (comma-separated) to match your "
                "deployment's expected Host header(s).",
                host,
            )
        asyncio.run(
            server.run_sse(host=host, port=port, allowed_hosts=allowed_hosts)
        )
    else:
        asyncio.run(server.run())

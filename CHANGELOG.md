# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.12.3] - 2026-12-27

### Changed

- **`lib/pin_base_images.py` writes nothing when an image fails.** If a
  tag fails to resolve or an image doesn't verify against its pinned
  signer, it no longer rewrites the `Dockerfile` and
  `base-images.lock.json` before exiting 1: it leaves both as they were,
  prints a diff of what it would have changed, and exits 1 (#82).
- **CI lints and type-checks `lib/`** (#93). ruff and mypy covered only
  `src/` and `tests/`; they now also cover the build-time guards and
  supply-chain scripts in `lib/`, with the findings fixed or exempted with
  reasons in `pyproject.toml`. Internal only; no behaviour change.

### Fixed

- **Mutation tools keep root keys they don't manage (#67, #83).**
  `sops_add_secrets`, `sops_delete_secrets`, `sops_rename_secret`,
  `sops_update_external`, `sops_rekey` and `sops_rotate_generated` used to
  drop `_`-prefixed root keys silently; they now carry them through
  unchanged, and `sops_delete_secrets` and `sops_rename_secret` can name
  one. A `*_unencrypted` key the file held in the clear is written back in
  the clear with its value unchanged; a new value for one is still refused.
- **`sops_rotate_generated` keeps keys its metadata doesn't describe**,
  unchanged and never rotated, and names them in the summary, instead of
  refusing the file (#46). A derived entry built on such a key is kept.
- **A non-string root key is a clear error.** A file with an unquoted
  `123:`, `true:` or `~:` root key (which sops itself can't decrypt) used to
  fail with "Internal error"; every mutation tool now refuses it naming the
  key, and `sops_list_secrets` lists it.
- **No empty metadata block on a legacy file.** `sops_delete_secrets` and
  `sops_rename_secret` no longer stamp an empty `_meta_unencrypted` block
  onto a file that had none, as `sops_rekey` already didn't.
- **`sops_add_metadata` checks a `derived` entry against the file**: if the
  key's current value isn't what the transform makes of its source, the
  entry is still recorded, with a warning naming it (never its value).
- **Authelia hashes with long salts are checked.** The check of a
  `pbkdf2_sha512_authelia` value accepted salts of at most 64 bytes, so a
  real Authelia hash made with a larger salt got "could not check" instead
  of being verified. The cap is now 1024 bytes: PBKDF2 reads the salt once
  per output block, so its length doesn't multiply the work. The fixed
  64-byte hash length and the iteration cap are unchanged (#98).
- **Spec field types.** A derived spec whose `from` or `transform` isn't a
  string, or a generated spec whose `length` isn't an integer, is refused
  with a clear error instead of an internal one (direct handler calls only:
  the input schema already types these fields).
- Each mutation parses the file once less (#35).
- **One FROM-line parser for both base image scripts.**
  `lib/verify_base_images.py` and `lib/pin_base_images.py` now share
  `iter_from_refs()`, so a `FROM --platform=… <image>` line is read as
  `<image>` (the verifier used to report `--platform=…` as an unpinned
  image, and the pinner skipped the line), and both take the image of a
  malformed digest as everything before the `@`. The verifier reads the
  lock once and passes it to the cosign check (#54).

The next three affect only files written with the sops CLI: sops-mcp
itself stores strings.

- **A key named `<<` no longer makes a file unreadable** (#85). sops writes
  it as `!!merge <<:`, which was read as a YAML merge and refused as
  invalid YAML by every tool. It is now an ordinary key named `"<<"`; sops
  applies no merges either.
- **An infinite or NaN number no longer blocks the whole file** (#85).
  sops can't write those as JSON, so decrypt now retries with YAML output
  when that is the failure, and every tool can read and edit the file. The
  value is kept as it is (a `type:float`) when the file is re-encrypted,
  and encrypt no longer refuses one. The old error remains for the case
  where the retry fails too.
- **Whole-number floats keep their type** (#86). sops decrypts `5.0`,
  `8080.0` or `-0.0` stored as `type:float` to `5`, `8080`, `-0`, so an
  edit of any other key re-stored them as `type:int` (and `-0.0` as `0`).
  Decrypt now takes the type back from each value's `ENC[...,type:float]`
  tag.

### Security

- **glibc 2.44-r39 in the image** (#99). Both Chainguard Python base
  digests are re-pinned and cosign-verified: glibc, its POSIX locale and
  `ld-linux` go from 2.44-r32 (v0.12.2) to 2.44-r39, fixing the High
  CVE-2026-136270, CVE-2026-146838 (fixed in 2.44-r34) and CVE-2026-146837
  (fixed in 2.44-r38) that the daily scan of `:latest` found. The same
  bases move OpenSSL from the 4.0.4 release to Wolfi's
  `4.0.5_git20261222-r0`, a snapshot of the upstream 4.0 branch (commit
  62c81d6) that is not a tagged OpenSSL release: Wolfi builds `openssl-4.0`
  from branch snapshots since 22 Dec 2026, so every current base carries
  one. `lib/check_openssl.py` accepts it as at or above the 4.0.4 floor.

## [0.12.2]

### Security

- **OpenSSL 4.0.4 or later everywhere in the image.** Both Chainguard
  Python base digests (runtime and `-dev` build stage) are re-pinned and
  cosign-verified: the runtime base's `openssl-4.0-libcrypto` and
  `openssl-4.0-libssl` go from 4.0.3-r8 (v0.12.1) to 4.0.4-r0, fixing the
  Chainguard advisories (CGA-*) against 4.0.3-r8. `cryptography` goes from
  50.0.2 to 51.0.1, because 50.0.2's wheel statically links its own
  OpenSSL 4.0.3; 51.0.1 bundles 4.1.1. A new build-time check,
  `lib/check_openssl.py`, fails the build if the base's OpenSSL packages,
  the libssl the `ssl` module loads, or `cryptography`'s bundled OpenSSL is
  older than 4.0.4, missing, or unparseable.

## [0.12.1]

### Added

- **A `urlsafe` charset for generated secrets**: letters, digits, `-` and
  `_` (the RFC 4648 URL-safe alphabet). Same 6 bits per character as
  `base64`, without the `+` and `/` that break in URLs (#62). It is
  forward-only: a file whose metadata records `charset: urlsafe` can be
  rotated only by this version or later; older builds refuse it with
  `Unknown charset 'urlsafe'`.
- **Weak generated secrets come back with a warning.** When a generated
  secret's effective entropy (length × log2(charset size, after
  `exclude_chars`)) is under 64 bits, `sops_create_secrets`,
  `sops_add_secrets`, `sops_create_k8s_secret` and `sops_rotate_generated`
  add a `WARNING` line to their summary naming the key and its parameters,
  never its value. Nothing is refused: existing callers keep working (#62).
- **The published `:latest` image is re-scanned daily.** A scheduled
  workflow (`rescan-latest.yml`) runs the same Grype scan, threshold and
  allowlist as the build-time gate against `ghcr.io/privacyplaybook/sops-mcp:latest`,
  and opens or updates a single `scheduled-image-scan` issue on a finding;
  a clean scan closes it (#61). The scanner job holds no write token; only
  the issue job has `issues: write`.

### Documentation

- **`base64` is documented as what it is**: a 64-character alphabet, not
  base64 encoding (no padding, any length). It keeps working unchanged.
  The README gains a charsets table (#62).

### Changed

- **The base-image signature check pins Chainguard's signer and fails the
  build.** `lib/verify_base_images.py` and `lib/pin_base_images.py` ran
  `cosign verify` with `--certificate-identity-regexp .*` and
  `--certificate-oidc-issuer-regexp .*`, which any Sigstore signature
  passes, and the `verify` job didn't install cosign, so the check only
  ever warned. Now `cgr.dev/chainguard/*` images must be signed by
  `https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main`
  via `https://token.actions.githubusercontent.com`, other registries are
  refused, a lock entry recorded as unsigned is an error, and a missing,
  failed or timed-out verification fails the job. cosign 3.1.4 is
  installed, version- and SHA-256-pinned, by a new
  `.github/actions/install-cosign` action in `supply-chain.yml` and in
  `publish.yml`'s `verify-supply-chain` job (#66).
- **The image scan refuses unknown keys in a `.grype.yaml` rule.** Grype
  ignores a key it doesn't know, so a misspelled `pacakge:` left a rule
  that silenced its CVE in every package, and the check passed it. Each
  rule key must now be one Grype supports, with the expected shape
  (strings, `include-aliases` a boolean, `fix-state`, `match-type` and the
  VEX fields from Grype's own values, `package` a non-empty mapping of
  known keys), and a key repeated in one mapping is refused. The checks
  moved from inline Python in the action to `lib/verify_grype_config.py`,
  with tests in `tests/test_verify_grype_config.py` (#60).
- **CI fails when the Dockerfile's base image digests and
  `base-images.lock.json` disagree.** The `verify` job checked only that
  each `FROM` line was digest-pinned, so a Dependabot base-image PR went
  green with a stale lock, and the cosign check vouched for the lock's old
  digests. It now fails, naming `lib/pin_base_images.py` as the fix. The
  lock is regenerated for the digests already on `main`.
- **The Docker image runs Python 3.15** (was 3.14). Both Chainguard Wolfi
  bases are re-pinned to current digests, which upstream has moved to
  Python 3.15.2. `requirements.lock.txt` is recompiled for 3.15 with
  `--upgrade` (pydantic-core 2.46.5 had no cp315 wheel; 2.50.4 does).
  PyYAML 6.0.3 has no cp315 wheel yet, so the build stage compiles it from
  its hash-pinned sdist, without libyaml (the pure-Python loader; sops-mcp
  only uses the pure-Python `SafeLoader` and `SafeDumper`). Python 3.15 is added to the CI matrix
  and the package classifiers.
- **Build tools are hash-pinned too.** A new `requirements-build.lock.txt`
  (hatchling, setuptools, Cython) is installed hash-checked, sdists build
  with `--no-build-isolation` against it, and the tools are removed before
  the venv is copied. Previously pip's build isolation fetched the newest
  build backend from PyPI unpinned. The dependency scan covers both
  lockfiles.
- **Pull requests now build and smoke-test the Docker image** (without
  pushing it), so a base or lockfile change is proven to build, pass the
  trust-store check and import, before it merges rather than after.
- The README no longer claims `sops` and `age` are pinned by the base image
  digest: `apk` installs the newest at build time.
- **The Docker image is scanned for vulnerabilities** with Grype 0.121.1
  (pinned by SHA-256): the Wolfi OS packages, the venv's Python packages and
  the Go binaries `sops`, `age` and `age-keygen`. A fixable vulnerability of
  severity high or above fails the PR image build and stops `publish.yml`
  before anything is pushed. `publish.yml` now builds once to an OCI archive,
  scans it in a job with no credentials, checks the archive is the one
  scanned, pushes it to each tag with `skopeo` (checking each tag lands at
  the scanned digest), then signs it. Accepted findings go in
  `.grype.yaml`, one `vulnerability:` and `reason:` per rule.

### Fixed

- **Secret values that look like numbers keep their type.** A string such as
  `0189`, `0123456789`, `1e3` or `0o17`, a generated all-digit secret
  included, could come back from sops as a number and lose its leading zero,
  because PyYAML (YAML 1.1) left it unquoted and sops (YAML 1.2) read it as
  one. Plaintext now goes to sops with every string quoted and comes back
  as JSON, and sops' YAML is read with YAML 1.2 rules. Wrong-typed
  `charset`, `exclude_chars` or `length` metadata is now a clear
  `ValueError`, not a `TypeError` (#77). Numbers sops can't store exactly
  (infinity, NaN, integers outside 64 bits) are refused when they are new
  input. A whole-number float beyond the 64-bit integer range already in
  a file, which sops hands back as a big integer, is written back as the
  same float, so files #77 already changed can still be edited. Smaller
  whole-number floats (`1.0`, `8080.0`) are written back as integers, as
  before. A
  file the sops CLI wrote with an infinite or NaN value can't be decrypted
  any more: quote it with `sops edit`. Plaintext is now read and written
  as UTF-8 whatever the locale.

- **`initialize` reports sops-mcp's own version.** `serverInfo.version`
  was the `mcp` SDK's version (0.12.0 reported 1.30.0), because the server
  was built without one. It now passes `sops_mcp.__version__`, read from
  the package metadata, so a client or operator can tell which release is
  running (#37).
- **`sops_rotate_generated` no longer drops keys its metadata block
  doesn't describe** (#46). It rebuilds the file from the
  `_meta_unencrypted` block, so any other key was silently left out of the
  file it returned. `sops_add_secrets` on a legacy file makes exactly such
  a file: its new block lists only the added keys. Rotation now refuses
  such a file and names the undescribed keys (never their values);
  describe them with `sops_add_metadata` (below) or delete them, then
  rotate.
- **`sops_add_metadata` repairs a partial metadata block** (#72). It used
  to refuse any file that already had a `_meta_unencrypted` block, so a
  legacy file given one by `sops_add_secrets` could be made rotatable again
  only with the sops CLI. It now also accepts a block that leaves keys out:
  `secret_metadata` must name exactly the undescribed keys, existing entries
  are kept as they are and never replaced, and a block that already
  describes every key is still refused. `sops_add_secrets` now says when
  the file it returns has keys its block doesn't describe.
  It also refuses metadata whose derivations would form a cycle, which
  rotation would refuse anyway.
- **`sops_add_metadata` no longer drops `_`-prefixed root keys.** No entry
  can describe such a key, and the file used to come back without it. It
  now refuses the file and names the key, as it does any key whose name an
  entry can't take; rename it first (`sops_rename_secret`, or the sops CLI
  for a `_`-prefixed key).

### Security

- **Base images re-pinned past open Wolfi advisories**, to the
  2026-11-20 Wolfi builds (`python:latest` `sha256:f6e5c2e0…`,
  `python:latest-dev` `sha256:c047e6d1…`; both signatures checked by hand
  against Chainguard's release workflow identity). Compared with 0.12.0's
  runtime base, this clears python-3.14 3.14.4-r3 (about 43 CVEs/GHSAs; the
  image now runs Python 3.15.2), glibc 2.43-r6 (6; now 2.44-r24), zlib
  1.3.2-r2 (2; now 1.4), and the py3-pip-wheel 26.0.1 and libexpat1 2.8.0
  findings in the nightly scan of the deployed 0.12.0 image. libffi (3.8.1),
  sqlite-libs, xz and ncurses are rebuilt too. `sops` and `age` still come
  from `apk add` at build time, so their versions follow the build date, not
  the base digest.
- **The build-time trust-store guard fails on a directory it can't list**
  instead of skipping it as if empty. It runs in the runtime stage as
  nonroot, so a restricted directory in a future base could otherwise have
  hidden a distrusted bundle while the build passed (#43). It now also
  **follows symlinked directories**, walking each real directory once so a
  link loop or a venv's `lib64 -> lib` ends; before, a bundle reachable only
  through a directory symlink was never scanned (#42 item 3).
- **A tag push releases only once its Docker image is published.** The PyPI
  upload and the GitHub Release (and so the MCP registry entry) now wait
  for a cosign signature from `publish.yml` on the tag's image, at the
  tag's commit, which `publish.yml` adds only after the image passes its
  supply-chain checks and the Grype scan. Before, a tag whose image failed
  the scan still reached PyPI and the Release, and a failed package build
  let the Release through as well. `publish-pypi.yml` no longer uploads
  when dispatched on a branch. A Release made by hand (dispatching
  `create-release.yml`, or in the UI) is not gated.
- **`latest` can't move back to an older image.** `publish.yml` moves it in
  its own job, after signing, one move at a time (a `concurrency:` group
  that queues rather than cancels), to `main`'s head when that commit's
  image is signed, and only when the commit `latest` holds is an ancestor
  of the one it moves to. Two publishes finishing out of
  order, or a re-run of an old one, used to be able to move it back.
- **Key and domain names with a trailing newline are refused** (#58). Both
  patterns were applied with `.match()`, and Python's `$` also matches
  before a final `\n`, so `DB_PASSWORD\n` passed as a key name and
  `prod\n` as a domain name. Both now use `fullmatch`.
- **`SopsEncryptor.encrypt()` checks a flat file's root keys itself** (#58),
  as a last guard behind each tool's input validation: a new root key that
  doesn't match `^[A-Z][A-Z0-9_]*$`, other than `_meta_unencrypted`, is
  refused before sops runs. Keys carried over from the file being
  re-encrypted pass as they are, so a legacy file made with the sops CLI
  (`db_user`, say) can still be rekeyed, renamed or trimmed. A root key
  ending in `_unencrypted`, which sops would leave in plaintext, is always
  refused (an incompatible change: see the upgrade note below).
- **A secret spec without `key_name` or `source` gets a validation error**
  (#58), not "Internal error". The tools' input schema already requires
  both, so this reached only a handler called directly.

### Upgrade note

- **Incompatible change: files with an `*_unencrypted` root key can no
  longer be edited** (#58). An existing file with a root key ending in
  `_unencrypted`, other than `_meta_unencrypted`, is refused by every edit
  tool (add, delete, rename, rotate, update, rekey and add_metadata), since
  sops would store a new value for that key in plaintext. Rename such keys
  with the sops CLI first (`sops edit <file>`), then manage the file here
  as before.

## [0.12.0]

### Added

- **`sops_create_k8s_secret`** (#22): creates a Kubernetes Secret manifest
  with each value under `stringData`, encrypted with
  `--encrypted-regex '^(data|stringData)$'` so `apiVersion`, `kind`,
  `metadata` and `type` stay plaintext. `sops decrypt`, ksops or Flux give
  an applyable manifest with no reshaping. Name, namespace, labels,
  annotations and type are arguments, since the MAC covers them. The
  metadata `_meta_unencrypted` holds for flat files goes in a
  `sops-mcp.privacyplaybook.com/meta` annotation as JSON, never holding a
  value. Secret keys follow Kubernetes' rule, so `tls.crt` works.
- `sops_list_secrets` reads these manifests: keys under `stringData`, their
  sources from the annotation, and the domain.

### Changed

- **Every mutation tool refuses a file whose envelope sets another
  encryption mode**: `encrypted_regex`, `unencrypted_regex`,
  `encrypted_suffix`, either comment regex, or an `unencrypted_suffix`
  other than `_unencrypted`. Re-encrypting such a file with this server's
  suffix rule would change which values are in the clear. This covers the
  new manifests, which are create-only, and also any older file made with
  an `encrypted_regex` `.sops.yaml` rule, which mutations used to
  re-encrypt in suffix mode.
- **`sops_create_secrets` and `sops_add_secrets` refuse a batch that names
  the same key twice.** Previously the last occurrence silently won.

### Security

- **PyJWT 2.13.0 → 2.15.1** (#31), clearing all 13 open Dependabot alerts
  against it (one critical). PyJWT arrives through `mcp`; `requirements.in`
  now sets a `pyjwt>=2.15.0` floor. sops-mcp itself never imports `jwt`.
- **The image no longer trusts emSign ECC Root CA - G3** (#40,
  [GHSA-6q48-6c7w-9gw2](https://github.com/certifi/python-certifi/security/advisories/GHSA-6q48-6c7w-9gw2)):
  eight intermediates under it had their private keys recovered. certifi
  2026.7.22 → 2026.10.19; the Wolfi `ca-certificates-bundle` is upgraded
  in the build stage and copied into the runtime image; pip, which vendors
  its own certifi bundle, is removed from the runtime venv; and the build
  now fails if any trust store in the image still holds the root.

### Upgrade note

- **Kubernetes manifests need this version or later on every server that
  touches them.** 0.11.0 and earlier have no guard: a mutation there
  rewrites the manifest as a flat file (encrypting `kind:` and `metadata:`).
  The values still decrypt, but the manifest is no longer applyable.

## [0.11.0]

### Fixed (post-merge)

- **Lockfile moved off two versions with published advisories.**
  `cryptography` 49.0.0 (PYSEC-2026-3552) and `mcp` 1.28.0
  (PYSEC-2026-3483) are now 50.0.1 and 1.30.0. Both pins predate this
  release; they surfaced when the publish workflow's audit ran on `main`.
- **The dependency audit now runs on pull requests.** It lived only in the
  publish workflow, which runs on pushes to `main` and on tags, so a
  lockfile with a known advisory could merge unseen and fail only after
  landing. `supply-chain.yml` runs the same gate on every pull request.
- **`lib/compile_requirements.sh` takes `--upgrade`.** Without it
  `pip-compile` keeps every pin it already finds, which is why
  regenerating the lockfile never moved these two forward.

Adds **key domains**: a named set of age recipients plus the private keys
the server holds for them. One server process can now serve several
independent recipient sets, and — the reason this is a minor rather than a
patch — mutations no longer silently change who can read a file.

Existing single-recipient deployments need no configuration change. The
v1 environment variables become a domain called `default`.

### Fixed

- **Re-encryption no longer drops recipients.** Every mutation decrypts,
  changes and re-encrypts; re-encryption used the server's configured
  recipients, so a file encrypted to two parties handled by a server that
  knew about one came back readable by one, with no error. Mutations now
  compare the file's actual recipients against the resolved domain and
  refuse on any difference, pointing at `sops_rekey`.
- **Private keys no longer leak between key sets.** sops inherited
  `SOPS_AGE_KEY` from the server process and fell back to
  `~/.config/sops/age/keys.txt`. Each invocation now gets an environment
  carrying only the keys of the domain for that call, with every other age
  key variable stripped and `HOME` / `XDG_CONFIG_HOME` pointed at an empty
  directory.

### Documentation

- **Explained what `version:` means in a domains document.** It appeared
  only as a bare `version: 1` line in the examples, with nothing saying
  what it versioned. In a block named `domains` that holds recipients and
  keys, and alongside a `sops_rekey` tool, the natural reading is "version
  of this key set" -- and acting on that guess by bumping it during a
  recipient rotation stops the server dead, because a domain config error
  is fatal at startup. The README now states that it is the schema version
  of the configuration document, that rotating recipients does not change
  it, that it is optional, and that the `version` in a file's
  `_meta_unencrypted` block is an unrelated number. The startup error says
  the same thing, since that is where anyone who guessed wrong ends up.

### Added

- `SOPS_MCP_DOMAINS` — the same domains document inline, as YAML or
  compact JSON, for domains that hold no private key. A domains file is
  the only place key material may live, because it is the only source
  that can be permission-checked; that is a poor fit for a public
  recipient set, and deployments that cannot easily write a file (a
  distroless image with no shell, an orchestrator with no inline-file
  primitive) had to mount a volume to deliver two lines of public key
  material. A domain defined here may not set `keys` or `key_file` and
  the server refuses to start if one does — an environment variable is
  visible to `docker inspect` and `/proc/<pid>/environ` and carries none
  of a file's ownership and mode checks. The two sources are merged, so
  key-holding domains can stay in a file while public ones live inline;
  a name defined by more than one source is fatal rather than silently
  resolved.
- `SOPS_MCP_DOMAINS_FILE` — YAML defining named domains, each with
  `recipients` and optional `keys` / `key_file`. A domain with no keys can
  encrypt but never decrypt. Files holding key material must be mode 0600
  and owned by the server's user.
- `SOPS_MCP_REQUIRE_DOMAIN` — require every call to name its domain
  instead of falling back to `default`.
- `sops_list_domains` — report configured domains, their recipients, and
  whether each can decrypt. Never returns private key material.
- `sops_rekey` — re-encrypt a file onto its domain's current recipient
  list. This is the `sops updatekeys` workflow, and the way to clear the
  new mismatch refusal. Requires an explicit `domain`; it cannot move a
  file between domains.
- Every other tool takes an optional `domain` argument.
- `_meta_unencrypted.domain` records which domain a file belongs to. It is
  a hint for resolution, not an authority — the recipient check is what
  makes trusting it safe. Files without it resolve to `default`.
- `sops_list_secrets` reports the domain, recipient count, and any
  mismatch, still without needing a private key.
- Startup validates every recipient and private key, and rejects a domain
  whose private key does not belong to it.
- `docs/design/domains.md` — design, threat model, and the deferred phase 2
  (binding SSE bearer tokens to domains for real tenant isolation).

### Changed

- **Lint coverage widened.** ruff now runs bugbear, bandit, pylint,
  pyupgrade, simplify, perf, logging and pytest rule families instead of
  its small default set, with the deliberate patterns in this codebase
  (`/dev/shm` temp files, fixed-argv subprocess calls, long linear tool
  handlers) exempted with reasons in `pyproject.toml`. Internal only; no
  behaviour change.
- **Python 3.14 is supported and tested.** Added to the CI matrix and the
  package classifiers. The published Docker image still runs 3.13; that is
  tracked separately.
- **An unmatched private key no longer stops the server booting.** A key
  whose public half is not in its domain's recipient list is the normal
  state mid recipient-rotation, and it still opens files encrypted before
  the change. It is now a warning, and `sops_rekey` migrates those files.
- **`SOPS_MCP_REQUIRE_DOMAIN` now means what its name says.** It was
  checked only after the file's recorded domain, so a call omitting
  `domain` still succeeded whenever the client-supplied content named
  one. The flag now requires the caller to name the domain.
- **Key-file permission rules fit container secrets.** A file holding
  private keys may be group-readable, with a warning, and may be owned by
  root as well as by the server's user. World-readable and group-writable
  remain fatal. The previous rules rejected the Docker secret path the
  README documents.
- **`sops_list_secrets` honours its `domain` argument.** It advertised one
  and ignored it, reporting a mismatch against `default` for a file the
  caller had asked about under another domain.
- **Behaviour change.** A file whose recipients do not match the resolved
  domain is now refused rather than silently re-encrypted. This is the bug
  fix above; the only way to hit it is a configuration that was already
  losing recipients. Run `sops_rekey` to reconcile.
- `cryptography` is now a direct dependency (it was already present
  transitively via `mcp`). It is used to derive an age recipient from an
  identity during startup validation.
- `SopsEncryptor(age_public_key, sops_binary)` is now
  `SopsEncryptor(sops_binary)`, with `encrypt` / `decrypt` taking a
  `Domain`. `SopsMcpServer` takes a domain mapping.

### Security

- **Files with `mac_only_encrypted` are refused.** That option makes sops
  MAC the ciphertext alone, leaving the plaintext `_meta_unencrypted`
  block unauthenticated — so a file's recorded domain, and each secret's
  `source`, could be rewritten by anyone able to edit the file. Since
  `source` decides whether a value may be overwritten in place, a forged
  one would let `sops_update_external` overwrite a generated secret.
- **Every sops invocation is pinned to an empty `--config`.** sops
  discovers a `.sops.yaml` by walking up from its working directory,
  which is this server's — typically the user's project, where a sops
  user very likely keeps one. Its creation rules could break every
  encrypt: a `path_regex` that misses the temp file fails the call, and
  an `encrypted_regex` collides with the `--unencrypted-suffix` this
  server relies on. Recipients were never at risk, since `--age` wins.
- **`sops_rekey`'s cross-domain guard now covers unlabelled files.** It
  fired only when the file recorded a domain, so it was dead for any file
  an older version had round-tripped. Where a rekey would revoke a reader
  and another domain's recipients match the file exactly, it is refused.
- **Files this server cannot faithfully re-encrypt are refused.** It
  always re-encrypts to a flat age recipient list, so a file carrying
  another master key (`pgp`, `kms`, `gcp_kms`, `azure_kv`, `hc_vault`)
  would come back with that holder dropped, and a Shamir file
  (`key_groups` + `shamir_threshold`) would have its n-of-m threshold
  flattened into a list any single holder could open. Both are silent
  downgrades. Mutations refuse them and `sops_list_secrets` flags them.
- **`sops_rekey` refuses to move a file between domains.** Two domains
  sharing a private key would otherwise let a file be moved quietly,
  dropping the recipients the target domain does not have — decryption
  succeeds, so nothing else catches it.
- **The domains file is integrity-checked even without inline keys.** It
  decides which recipients everything is encrypted to, so a
  group-writable one let a local attacker add their own recipient. The
  server now refuses to start on a domains file writable by group or
  other, or owned by a third party, regardless of whether it holds key
  material.
- **Private keys reach the sops subprocess only when decrypting.**
  Encryption takes its recipients from the command line, so an encrypt
  call no longer carries an identity in the child environment where
  `/proc/<pid>/environ` would expose it.
- Domains separate key sets, not callers. On the SSE transport one API
  token still reaches every domain the server holds; two mutually
  distrusting parties need separate processes. Documented in SECURITY.md.
- Corrected a prior audit note: SOPS's MAC *does* cover unencrypted
  values, so a tampered `_meta_unencrypted` block fails to decrypt. Pinned
  by a test so `--mac-only-encrypted` cannot be introduced silently. Paths
  that read metadata without decrypting remain unverified, which is why
  recipients are checked independently.

## [0.10.1]

Dependency / security maintenance release. Regenerates `requirements.lock.txt`
to move every transitive dependency flagged by Dependabot onto a patched
release, clearing all 17 open alerts. No changes to the tool surface, the
metadata schema, or the "no plaintext crosses the MCP boundary" property.

Most of the flagged code was never on a path sops-mcp executes — the alerts
came from `mcp`'s hard requirement on its HTTP-server + `pyjwt[crypto]` auth
stack, while sops-mcp uses stdio plus a thin SSE transport with a static
bearer-token compare (no JWT verification, no multipart form parsing). The
bump removes the noise regardless.

### Security

- **Upgraded locked dependencies to patched versions** (via `pip-compile
  --upgrade`): `starlette` 0.52.1 → 1.3.1, `pyjwt` 2.12.1 → 2.13.0,
  `python-multipart` 0.0.27 → 0.0.32, `cryptography` 46.0.7 → 49.0.0,
  `pydantic-settings` 2.13.1 → 2.14.2, `idna` 3.11 → 3.18. Also pulls
  `mcp` 1.27 → 1.28 plus `uvicorn`, `sse-starlette`, and `anyio`. Full
  test suite (incl. transport-security) green and the supply-chain lock
  gate verifies under the upgraded stack.

## [0.10.0]

Supply-chain hardening release. Migrates the published Docker image to a
Chainguard / Wolfi Python base for a signed origin and a distroless
runtime. Python 3.13 minimum runtime in the published image; the library
itself still supports 3.11+. No changes to the tool surface or to the
"no plaintext crosses the MCP boundary" property.

### Changed

- **Base image switched to `cgr.dev/chainguard/python`** (Wolfi). The
  build stage uses `:latest-dev` (with apk + shell + build toolchain);
  the runtime stage uses `:latest` (distroless: no shell, no apk, no
  package manager). Both are digest-pinned in `base-images.lock.json`
  and cosign-verified by the supply-chain workflow. Wins: signed origin
  via Chainguard's release identity, smaller surface, glibc-based (so
  no Alpine/musl gotchas).
- **Container runs as Chainguard's built-in `nonroot` user (uid 65532)**
  instead of a custom uid 10001. No bind mounts in the supported
  deployment, so this is documentation-only for most users; deployments
  that mount host directories into the container will need to chown.
- **`sops` and `age` binaries now come from Wolfi's apk repo** (signed
  by Chainguard) rather than separately curl-downloaded with pinned
  checksums. They are pinned transitively by the digest of the build
  base image — re-pinning the base also re-pins these binaries.
- **Published image runtime is Python 3.13.** The library's
  `requires-python` is unchanged (`>=3.11`); only the Docker runtime
  bumped. CI matrix expanded to test 3.11, 3.12, and 3.13.
- **CMD → ENTRYPOINT.** The container now uses an ENTRYPOINT pointing
  at the venv-installed console script for clearer container semantics.

### Added

- **`cgr.dev` registry support in `lib/pin_base_images.py`** so the
  digest-pin/cosign-verify pipeline works for Chainguard images.

## [0.9.1]

Security hardening release. Fixes two transitive CVEs and tightens defaults
for the SSE-over-HTTP transport. No changes to the core tool surface or to
the "no plaintext crosses the MCP boundary" property.

### Security

- **Upgrade `mcp` to >=1.23.0** (GHSA — DNS rebinding protection not enabled
  by default in earlier versions of the MCP Python SDK). The low-level
  `SseServerTransport` in this server is now constructed with explicit
  `TransportSecuritySettings` that validate the `Host` header on every
  request.
- **Upgrade `python-multipart` to >=0.0.26** (GHSA — DoS via inefficient
  parsing of crafted multipart preamble/epilogue data).
- **Refuse to bind SSE transport to `0.0.0.0` without `SOPS_MCP_API_TOKEN`.**
  The server now raises `RuntimeError` at startup rather than silently
  exposing an unauthenticated interface on all network interfaces.
- **Flip `SOPS_MCP_HOST` default from `0.0.0.0` to `127.0.0.1`** for the
  direct `python -m sops_mcp` entrypoint. The published container still
  binds `0.0.0.0` (because that's what makes a container reachable), which
  combined with the above refusal means containerized deployments must now
  set `SOPS_MCP_API_TOKEN`.
- **Non-root Dockerfile.** The container runs as a dedicated UID (10001)
  instead of root. Shrinks the blast radius of any remote-code-execution
  class bug inside the server.

### Added

- `SOPS_MCP_ALLOWED_HOSTS` env var (comma-separated) to configure the
  `Host`-header allowlist for the SSE transport. Defaults to loopback only;
  deployments behind a reverse proxy or with non-loopback binds must set
  this explicitly.

## [0.9.0]

Release candidate for the first open-source release. Adds a third secret source
type and per-key CRUD tools that preserve the existing "no plaintext crosses the
MCP boundary" security property. Promotes to 1.0.0 after a verification period.

### Added

- **`derived` source type** — A secret computed from another key in the same
  file via a named transform. Initial transforms: `pbkdf2_sha512_authelia` and
  `sha256_hex`. Rotating a generated source automatically recomputes derived
  values in topological order; renaming a source updates `from:` references;
  deleting a source is rejected while dependents still exist.
- **`sops_delete_secrets`** — Remove one or more keys from a file. Enforces
  derivation dependencies (a source cannot be deleted while a derived secret
  references it, unless both are deleted together).
- **`sops_rename_secret`** — Rename a key while preserving its value, source
  type, and metadata. Updates `from:` references in any dependent derived
  secrets.
- **`sops_update_external`** — Replace the value of an `external` secret (for
  when the user has rotated an upstream credential). Rejects attempts to update
  `generated` or `derived` secrets. Triggers a cascade recompute of any derived
  secrets that reference the updated key.
- **End-to-end integration tests** exercising the real `sops` binary with a
  throwaway age keypair. Test count: 29 (was 12).
- `Apache-2.0` LICENSE.

### Changed

- **`sops_create_oidc_secret`** is now a thin convenience wrapper around
  `sops_create_secrets` with a `generated` + `derived` pair. The encrypted file
  now contains both `KEY_NAME` and `KEY_NAME_HASH`; the hash is still returned
  in the response for pasting into Authelia's `configuration.yml`. Rotation of
  the base secret automatically refreshes the hash.
- `sops_add_metadata` now accepts `derived` entries (with `transform` and
  `from` fields) for retrofitting metadata onto legacy files.
- `sops_add_secrets` now supports adding `derived` secrets that reference
  either newly-added or existing keys.

## [0.1.0]

Initial release (internal).

### Added

- `sops_create_secrets` — Create a new encrypted file with `generated` and/or
  `external` secrets. Stores a `_meta_unencrypted` block alongside the
  encrypted values for decryption-free metadata access.
- `sops_list_secrets` — List keys and metadata without decrypting.
- `sops_rotate_generated` — Regenerate all `generated` secrets in a file while
  preserving `external` values.
- `sops_add_secrets` — Append new secrets to an existing file (rejects
  collisions).
- `sops_add_metadata` — Retrofit `_meta_unencrypted` onto legacy files.
- `sops_create_oidc_secret` — Authelia-specific OIDC client secret with
  PBKDF2-SHA512 hash generation.
- Supply-chain protections: Docker base image digest pinning, binary checksum
  verification, Python dependency hash locking, CI verification gate.
- SSE-over-HTTP transport with optional bearer-token auth.
- stdio transport for direct Claude Code integration.

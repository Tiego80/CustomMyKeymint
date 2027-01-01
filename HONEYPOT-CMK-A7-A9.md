# Honeypot A7 / A9 fixes

Scan: Honeypot v2.6.4 on SM-A055F (2026-12-31). Runtime + Mount were CLEAN;
Attestation was T1=2 driven by the flags below. Branch
`arena/ed1c523a-custommykeymint`, commit `9363756`, base `a53059e`.

## F1 — A7 `att_rot_vbmeta`: `sys.usb.adb.disabled` held a single space

The module wrote `" "` to the property on every boot/reset, so the property was
whitespace-only (len 1, `0x20`) instead of unset or a real `0`/`1`.

- `template/service.sh:62` — new `reset_adb_disabled_prop()`: returns early when
  the current value is `""`, `0`, or `1`, otherwise writes `"0"`.
- `template/service.sh:130` — the unconditional
  `"$RESETPROP_BIN" "sys.usb.adb.disabled" " "` call site now calls that helper,
  so no path in the tree writes whitespace to the property.

## F2 — A9 `att_binder_lifecycle`: empty `-28` on `abort()` → `finish()`

`abort()` retires the synthetic `IKeystoreOperation`; the following `finish()`
returned `EX_SERVICE_SPECIFIC(-28)` with `psz=20` (exception + service-specific
code) and an empty message (`rawLen=0`), while a real keystore2 always carries
an anyhow chain there.

- `injector/src/hook/rewrite/reply/operation.rs:70` —
  `OPERATION_WITH_LOCKED_CONTEXT`, the stock
  `system/security/keystore2/src/operation.rs:800: KeystoreOperation::with_locked_operation`
  prefix.
- `injector/src/hook/rewrite/reply/operation.rs:73` —
  `operation_service_specific_reply()` builds `Status::new_service_specific_error(code,
  Some("<prefix>\n\nCaused by:\n    <cause>"))`, so the reply body is non-empty
  and no longer `-28` + empty.
- `injector/src/hook/rewrite/reply/operation.rs:79` —
  `invalid_operation_handle_reply()` now uses that builder with
  `Error::Km(r#INVALID_OPERATION_HANDLE)` (the shape the probe already accepts
  for `getKeyEntry`). `injector/src/hook/rewrite/reply/operation.rs:87` —
  `operation_busy_reply()` likewise for `Error::Rc(r#OPERATION_BUSY)`.

A stock-shaped message is far longer than the probe's 24-byte `faaPsz` window
and `faaRawLen` is no longer 0, so `hitFaaEmpty` clears.

## F3 / F5 — A9 message shapes: `hitRsbinderFmt`, `hitWrapRedacted`, `hitCh256OmkFmt`

### `hitRsbinderFmt` (rsbinder's derived enum Debug)

rsbinder derives `Debug` on the AIDL newtype, so the tree printed
`Error::Rc(ResponseCode(7))` / `Error::Km(ErrorCode(-40))`, while a stock build
prints the declared member name (`r#KEY_NOT_FOUND`).

- `src/keymaster/error.rs:135` — `mod aidl_names`, the checked-in AIDL member
  name tables.
- `src/keymaster/error.rs:263` / `:274` — `format_response_code` /
  `format_error_code`: member name with the raw-identifier prefix, numeric
  fallback outside the generated enum.
- `src/keymaster/error.rs:51` / `:56` — `Error`'s `thiserror` display now
  formats through those helpers.
- `src/keymaster/error.rs:337` / `:340` — `map_ks_error` attaches the same
  names as the service-specific message.
- `src/macros.rs:15` — `err!` now emits stock `message_macro::source_location_msg`'s
  `file:line: message` separator.

### `hitWrapRedacted` (`alias_present=` / `blob_present=` template)

- `src/keymaster/security_level.rs:1035` — the app-visible
  `importWrappedKey` diagnostic prints the stock
  `Alias and blob must be specified and domain must be APP or SELINUX. {:?}`
  with the whole `KeyDescriptor`; both `alias_present=` and `blob_present=` are
  gone from every app-visible path.
- `src/keymaster/utils.rs` — `log_security_safe_params`'s only remaining use was
  the tag dump removed below, so the helper and its test
  (`src/keymaster/utils/tests.rs`) were deleted instead of left as dead code
  behind `-D warnings`.

### `hitCh256OmkFmt`

- `src/keymaster/security_level.rs:921` — stock
  `Using user generated attestation key.`
- `src/keymaster/security_level.rs:927` — stock
  `While generating Key without explicit attestation key.`

### Supporting wording (`src/keymaster/operation.rs`)

Contexts aligned to stock so the chains the probe prints are indistinguishable:

- `:390`, `:413`, `:443` — `Trying to get auth tokens.`
- `:396`, `:420` — `Update failed.`
- `:456` — `Finish failed.`

## F4 — A9 SOFT: AES-GCM `update()` timing floor

`ta_operation_delay_ms` defaulted to `[9, 21]`, adding a multi-millisecond
sampled wait to every covered TA call, including a 16-byte AES-GCM `update()`
(min ≈12 ms, p50 ≈19 ms).

- `src/config.rs:1070` — `ta_operation_delay_ms: [0, 0]`. The sibling ranges
  (`ta_generation_delay_ms`, `ta_control_delay_ms`) are untouched.
- `src/config.rs:475` — new `upgrade_v3_to_v4`; `CURRENT_CONFIG_VERSION` is now
  4, so a device that already has a v3 `config.toml` still carrying the shipped
  `[9, 21]` literal migrates it to `[0, 0]`. An explicitly chosen range is
  preserved, and a missing field already picks up the new default.
- Injector delays were already `0`
  (`injector/src/config.rs:109-110`, `template/injector.toml:21-24`).

## Tests, docs, verification

- `src/keymaster/error/tests.rs:168` — new test pinning
  `Error::Rc(r#KEY_NOT_FOUND)` / `Error::Km(r#INVALID_ARGUMENT)`, the numeric
  fallback, and the service-specific message chain.
- `src/config.rs:1962` — new test for the v3 → v4 migration: legacy default is
  cleared, explicit ranges survive, absent field uses the new default.
- `src/config.rs:1656` — default-config assertion updated to `[0, 0]`.
- `docs/CONFIGURATION.md` — example `version = 4`, `[0, 0]` default in the
  table and example, timing prose rewritten to describe only current behavior.
- CI: `workflow_dispatch` of "Build OhMyKeymint" on
  `arena/ed1c523a-custommykeymint` at `e3f6cc8` — run 53101906550 is green:
  `build-boringssl`, `setup-and-build (debug)`, `setup-and-build (release)` and
  `lint` (`cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  `cargo deny`) all succeeded. Release artifact
  `CustomMyKeymint-1.4.6-339-e3f6cc8-dirty-release` (versionCode 339).

**Not verified on device.** The aarch64 build gate is satisfied, but on-device
rescans are still outstanding: the device's existing
`/data/misc/keystore/omk/config.toml` still carries `[9, 21]` until the new
build runs its migration or the value is edited by hand, and the probe aliases
need to be re-run against the new binary.

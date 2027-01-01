# CustomMyKeymint — post-CLEAN Q1 / Q2

Reference build: branch `arena/ed1c523a-custommykeymint`, commit `e3f6cc8`
(versionCode 339, run 53101906550 — the build on the device). Answers below are
derived only from this fork's source and its documented config behavior; no
new feature work was done. Line numbers are from that commit.

---

## Q1 — verifiedBootHash (VBH)

### Q1.1 Does the module rewrite RoT fields, or pass them through?

**It rewrites them — but from the device's own values, not from the keybox or
from anything hardcoded.**

In the mode you are running (`[trust]` defaults: `vb_key = "auto"`,
`vb_hash = "auto"`, `verified_boot_state = true`, `device_locked = true`), the
attestation `RootOfTrust` extension is built by the AOSP kmr TA
(`ta/src/cert.rs:1378-1403`, `From<&BootInfo>`) out of whatever the module hands
it in `SetBootInfo`:

- `src/keymaster/keymint_device.rs:1402-1408` — every KeyMint TA instance gets
  `verified_boot_state`, `verified_boot_hash = config.trust.vb_hash`,
  `verified_boot_key = config.trust.vb_key`, `device_boot_locked`,
  `boot_patchlevel`. This is the *only* writer of those fields; the module does
  not call the system TEE for attestation at all (it is a complete software
  KeyMint TA, `soft::Keys` + BoringSSL crypto at
  `src/keymaster/keymint_device.rs:1330-1390`).
- So the leaf certificate you see is **not** a TEE-issued leaf that is passed
  through. It is signed by the module's keybox (`src/keybox.rs`
  `KeyboxManager::signing_info` / `RetrieveCertSigningInfo`) with the RoT fields
  the module injected. That is why the chain still anchors at the Google
  hardware root and why A7 reports CLEAN: the injected values *are* the real
  ones.

`resolved` values come from `bootstrap_vbmeta()` (`src/plat/vbmeta.rs:96-155`),
log line `Resolved vbmeta trust: vb_key=… source=… vb_hash=… source=…`
(`:134-140`):

### Q1.2 Sources for each field (the `[trust]` field reference)

`vb_hash` (`docs/CONFIGURATION.md:975-990`, code `src/plat/vbmeta.rs:245-265`):

| mode | resolution order |
| --- | --- |
| `"auto"` | `ro.boot.vbmeta.digest` property → if absent, **probe the original system TEE**: generate a `Domain::BLOB` attested EC key on the *system* keystore and read `RootOfTrust.verifiedBootHash` out of its leaf (`probe_original_verified_boot_hash_inner`, `:936-959`; if `Domain::BLOB` is refused it retries with a temporary APP alias and deletes it) → if that also fails, a random 32-byte value, which is **pinned into `config.toml`** as an exact hex `vb_hash` (`pin_random_fallback_values`, `:267-282`) so it is stable afterwards |
| `"random"` | fresh 32 bytes on every keymint start |
| 64-hex | exactly that value |

`vb_key` (`docs/CONFIGURATION.md:940-973`, code `:166-243`): `"auto"` reuses
`/data/misc/keystore/omk/data/vbmeta_state.toml` (public digest snapshot,
persisted on first start), else `ro.boot.vbmeta.public_key_digest`, else the
computed AVB public-key digest of the active top-level vbmeta; `"random"` per
start; or pinned hex.

**Nothing here reads `keybox.xml` or `security_patch.txt` for VBH/VBK.** The
keybox supplies only the attestation signing key and chain; the patch-level
files supply `os/vendor/boot_patchlevel`. The `[trust]` block is the only
source of RoT digest values.

Under a *target-list* mode (the `?` leaf-hack vs `!` generate distinction from
TrickyStore): **this fork has no such file or mode.** `injector.toml` has only
`scoop` (which apps use OMK), `[filter]`, `[intercept]`, `[main]`. There is no
`target.txt` and no per-package attestation mode selector in this tree — the
user-facing selector is the WebUI package list, which edits `scoop`
(`injector/src/config.rs:413-450`). Attestation leaf generation is always the
same path described above. (`injector/src/config/tests.rs:173` only compares
the *scoop* line syntax to TrickyStore's `target.txt` for convenience.)

Side effect worth knowing: when `vb_hash` was *not* taken from the property,
`sync_sysprops_if_needed` (`src/plat/vbmeta.rs:503-515`, gate at `:533-543`)
writes `ro.boot.vbmeta.digest`, and `template/post-fs-data.sh:190-243` mirrors a
hex `vb_hash` from `config.toml` into `ro.boot.vbmeta.digest` at boot. Your
scan shows `propVbmetaDigest == verifiedBootHash == 372974b5…`, i.e. **the
module's value and the property agree**, so the `"auto"` path read the property
(or the TEE probe returned the same value) and nothing was spoofed over it.

### Q1.3 Can VBH legitimately differ between Key Attestation and Honeypot on the same boot?

Yes, in several ways — none of which is a module bug:

1. **A key created *before* the module was installed / before a `[trust]`
   change.** RoT is bound into the attestation extension **at key generation
   time** (and `vb_key`/`device_locked`/`verified_boot_state` are additionally
   bound into the keyblob KEK, `ta/src/lib.rs:669`, `common/src/keyblob.rs:272`).
   An existing key's attestation certificate forever shows the values that were
   current when it was created. If the user ever had `vb_hash = "random"` (or an
   earlier pinned hex, or a different ROM/OTA), keys minted then show that other
   digest even though a key generated today shows `372974b5…`.
2. **System-keystore keys vs OMK keys.** Only apps in `scoop` (default list
   `injector/src/config.rs:90-102`: Key Attestation
   `io.github.vvb2060.keyattestation`, GSF, GMS, Play Store, Duck Detector,
   Oplus EngineerMode) are routed to OMK. Any other app — including one not in
   your `scoop` — attests against the **real system TEE** and reports the true
   vbmeta digest, which for a locked device normally *equals* the property.
   A difference of that kind means "this app is on System", not a bug.
3. **Security level.** TEE and StrongBox share the same `vb_key`/`vb_hash`
   (`docs/CONFIGURATION.md:953-956`), so StrongBox vs TEE is not a source of
   difference — but an app that attests at StrongBox (not present/masked on this
   device: `StrongBox Supported=false`) or a wrapped-key import
   (`importKey` also calls SetBootInfo-derived state) can show other non-RoT
   differences.
4. **A key created with a different `vb_hash` mode in the past.** If the config
   ever had `vb_hash = "random"`, the RoT digest changes every keymint start;
   only keys created after the last start show the current value.
5. **Cache.** Key Attestation app caches the alias/purpose you ask it about; if
   you re-inspect an old alias you re-read the old certificate. Generating a
   **fresh** alias with an attestation challenge is the right comparison.
6. **Not a difference source:** different app requesting attestation carries no
   per-app RoT variation here — `vb_hash`/`vb_key` are global for OMK. Per-app
   variance exists only for patch levels (`app_patch_levels`,
   `docs/CONFIGURATION.md:99-127`).

So: legitimately different values are either (a) an old key, (b) a non-scooped
app on the system TEE, or (c) a past `"random"` mode. Same-boot, freshly
generated, scooped app must show exactly `config.trust.vb_hash`.

### Q1.4 What to compare on-device

```sh
# what the module resolved (and where it came from)
cat /data/misc/keystore/omk/config.toml | sed -n '/^\[trust\]/,/^\[/p'
ls -l /data/misc/keystore/omk/data/vbmeta_state.toml   # persisted auto vb_key
grep -a "Resolved vbmeta trust" /data/misc/keystore/omk/logs/keymint.log | tail -1
grep -a "original verified boot hash\|Saved auto vb_key" /data/misc/keystore/omk/logs/keymint.log | tail -3

# what the bootloader/property says
getprop ro.boot.vbmeta.digest          # should equal the module's vb_hash
getprop ro.boot.vbmeta.public_key_digest
getprop ro.boot.vbmeta.device_state    # "locked"
getprop ro.boot.verifiedbootstate      # "green"
getprop ro.boot.slot_suffix            # a/b slot used for vbmeta digest computation

# the real TEE answer, independent of any module
# (Key Attestation app → make a NEW attestation key, or Honeypot's VBH line)
```

Interpretation:

- `vb_hash` in `config.toml` = `ro.boot.vbmeta.digest` = `verifiedBootHash` in a
  **freshly generated** key from a **scooped** app = Honeypot's `VBH (TEE)`:
  module is reporting the real TEE hash. **This is your state
  (`372974b5…` in the property, in config, in the attested leaf, and in the
  scan).**
- A different hash only on an *old* alias ⇒ that key was minted under different
  RoT values; regenerate the key.
- A different hash from a *non-scooped* app ⇒ that app is talking to the system
  TEE; add it to `scoop` if you want OMK attestation for it.
- `config.toml` has a 64-hex `vb_hash` that differs from
  `ro.boot.vbmeta.digest` ⇒ the module is pinning/overriding (either the TEE
  probe failed once and the random fallback got pinned, or it was set by hand).
  That is the "module-spoofed RoT" case: real TEE hash is then whatever the
  property/`Key Attestation` on a system-routed app says.
- `vb_hash = "random"` ⇒ every keymint restart changes RoT for new keys; not
  recommended if you want stable attestation.

### Q1.5 Explicit answer

**No.** This build does **not** intentionally change verifiedBootHash
*visibility* to apps: it does not hide, zero, or mask `verifiedBootHash`, and it
does not inject a synthetic value when a real one is available. It feeds the
device's own `ro.boot.vbmeta.digest` (or, failing that, the system TEE's own
attested hash) into its software TA so the value an app sees matches the
bootloader's. The only way the module can *differ* from the real TEE is the
explicit, documented opt-ins in `[trust]`: a pinned hex `vb_hash`, `"random"`,
or a pinned hex `vb_key` (and the one-time random fallback that gets pinned in
`config.toml` if both the property and the TEE probe were unavailable). Your
scan shows no such override in effect.

---

## Q2 — kknd Detector "Hardware" WARNs

Observed: Key Attestation (TEE) WARN `Could not complete the key attestation
check` / `EC P-256: ProviderException: Failed to generate key pair` /
`RSA 2048: ProviderException: Failed to generate key pair`; Attestation Root
Trust WARN with the same two `ProviderException`s. Meanwhile Duck CLEAR and
Honeypot CLEAR (with a full key matrix on the same device).

### Q2.1 App-side or module regression?

**App-side / probe limitation (verdict A), high confidence.** The reasoning from
this module's interception rules:

- `ProviderException: Failed to generate key pair` is the *Android framework*
  exception raised by `AndroidKeyStoreSpi`/`KeyGenerator` when the keystore
  call behind it returns a failure it cannot map — i.e. the failure surfaces
  **before** any certificate exists to inspect, so it is a
  `generateKey`/`createOperation` result, not an attestation-parse result.
- The module is proven working for exactly this API on this device *in the same
  boot*: Key Attestation app and Honeypot both do `KeyPairGenerator` + attest
  on EC P-256 and RSA-2048, unscoped, and both succeed (scan: Key Matrix TEE
  EC=`true`, TEE RSA=`true`, Hardware domain CLEAN, all 14 checks passed,
  A2 `att_chain_root` clean at 34.9 ms, A9 223.3 ms). A regression that made
  `generateKey` fail would fail those too.
- Honeypot's scan ran as `UID=10278` — a third-party app — and completed its
  own attest matrix, so the path "untrusted_app → keystore2 → OMK" works.
- The only module-side filters that can turn a generate*call* into an error for
  a *plain* `KeyPairGenerator` are documented, global and would hit every app
  equally (`block_android_package` is UID<10000 only; `deny_packages` default
  empty; per-UID key cap 200 000 / 50 000 on SDK37+, `security_level.rs:84-87,
  706-754`) — none of them is app-specific.

What kknd most likely does differently (all outside this module's control):

- reuses a **fixed alias** it already created earlier (possibly before the
  module was installed, or created under a different `[trust]`/keybox) and then
  treats `KEY_NOT_FOUND`/`INVALID_ARGUMENT`/`UNKNOWN_ERROR` as "could not
  complete the check" → its own generic `ProviderException`;
- or asks for parameters this KeyMint rejects (e.g. a deprecated/forbidden
  combination, `setIsStrongBoxBacked(true)` on a device with StrongBox
  unavailable/`mask_strongbox_feature`, `setAttestationChallenge` with
  `INCLUDE_UNIQUE_ID` or device-ID tags it lacks Android permissions for —
  `security_level.rs:648-676` returns `Error::perm()`, which the framework
  reports as `ProviderException`);
- or runs its probe from a **non-app context** where AAID resolution fails
  (`security_level.rs:632-639` returns
  `GET_ATTESTATION_APPLICATION_ID_FAILED` when the AAID provider cannot be
  reached from keystore2's side; the injector logs
  `event=aaid_resolve`/`failed to resolve attestation application id`;
  Honeypot's own run does not depend on that path for its matrix) — this is the
  candidate I would check first in the logs, because it is the one path that
  *this module* can fail for one app and not another;
- or it uses a **keystore key created by a different process/UID** (e.g. from
  its privileged helper or a previous install of the app with another UID) —
  key ownership in keystore2 is per-UID, so that lookup fails with
  `KEY_NOT_FOUND`.

### Q2.2 Which generate/attest paths does the module intercept for third-party apps?

Routing is decided per **Binder transaction**, in
`injector/src/hook/rewrite/request.rs` (`handle_keystore_transaction`):

- `IKeystoreService` methods (`getSecurityLevel`, `getKeyEntry`,
  `listEntries`, `deleteKey`, `grant`, `ungrant`, …) — routed to OMK only if
  the caller is **allowed by the filter** (`evaluate_caller`,
  `injector/src/filter.rs:30-96`: package in `scoop`, not in `deny_packages`,
  not an `android.*` package, package resolvable) **and** the method's
  `[intercept]` switch is on (defaults all `true`).
- `IKeystoreSecurityLevel` methods: `createOperation`, `generateKey`,
  `importKey`, `importWrappedKey`, `deleteKey`. Crucially
  (`request.rs:95-104`): "an allowed caller keeps using OMK **only on the
  synthetic carriers OMK handed out**; every real carrier belongs to System"
  (`security_level_route`). So a scooped app's `generateKey` goes to OMK only
  because its `getSecurityLevel` already returned an OMK carrier. A non-scooped
  app's `getSecurityLevel` returns the real carrier and every subsequent call
  goes to the real keystore2 — the module does not touch it.
- `IKeystoreOperation` (`update`/`finish`/`abort`/`updateAad`): only on OMK-
  owned operation carriers; everything else is passed through untouched.
- Unknown/unparseable transactions and non-keystore interfaces are passed
  through (`return false`) — the module never substitutes a generic error for
  a call it does not own, except in the two defensive paths below.

There is **no denylist and no per-app mode file** in this fork: `target.txt`
does not exist; the equivalent is the `scoop` array in
`/data/misc/keystore/omk/injector.toml` (`docs/CONFIGURATION.md`,
`[scoop]` targets are `package`, `package@user`, `uid:<full uid>`).

**Does kknd need to be listed?** Only if you want it to get OMK's attestation.
If it is *not* in `scoop`, it should transact with the real system TEE and
behave exactly as on a stock device — which is the cleanest A/B experiment.

Failure modes in the module that *can* return a generic error for a plain
`KeyPairGenerator` (all defensive, all logged with `warn!` under tag
`CustomMyKeymint`):

- if `keystore2` cannot parse a transaction or the AIDL interface identity is
  not ready, the module answers `SYSTEM_ERROR` instead of forwarding
  (`request.rs:114-146`, `block_unverified_interface`), logged as
  `event=interface registered Binder identity not ready …` — a startup-race
  symptom, not steady-state.
- `omk_level.r#generateKey(...)` returning a `Status` is turned into an OMK
  status reply (`reply.rs:519-533`, logged
  `event=reply OMK generateKey failed for uid=… pid=…: …; returning OMK error`).
- AAID lookup failing surfaces as
  `GET_ATTESTATION_APPLICATION_ID_FAILED` (`security_level.rs:632-639`).
- `check_key_counts` returning `TOO_MANY_APP_KEYS` — only at ≥50 000/200 000
  keys for one UID, unlikely for a fresh app but worth eyeing if kknd generates
  in a loop.

### Q2.3 Logcat / file logs to capture while reproducing

Both daemons log to Android logcat with the same tag **`CustomMyKeymint`**
(`src/logging.rs:22`, `injector/src/logging.rs:30`) and to
`/data/misc/keystore/omk/logs/{keymint.log,injector.log}`:

```sh
# live, while you trigger the kknd check
logcat -v time -s CustomMyKeymint keystore2 AndroidRuntime KeyStore \
       KeyPairGenerator_CustomMyKeymint 2>&1 | tee /sdcard/kknd.logcat

# injector routing decision for kknd's UID (grep the event=decision lines)
grep -a "event=decision" /data/misc/keystore/omk/logs/injector.log | tail -40
grep -a "event=route"   /data/misc/keystore/omk/logs/injector.log | tail -40
grep -a "event=reply OMK .* failed" /data/misc/keystore/omk/logs/injector.log | tail
grep -a "event=aaid"    /data/misc/keystore/omk/logs/injector.log | tail -20

# keymint side, if the request did reach OMK
grep -a "Resolved vbmeta trust" /data/misc/keystore/omk/logs/keymint.log | tail -1
grep -ai "generateKey\|attest\|error\|AAID\|keybox" /data/misc/keystore/omk/logs/keymint.log | tail -40

# the package UID you are matching on
dumpsys package <kknd package> | grep -E "userId=|codePath="
```

The decisive lines are the injector's `event=decision … packages=[…] allowed=…
reason=…`: they tell you whether kknd was in scope at all
(`reason=RejectedNotInScope` / `RejectedUnknownPackage` vs `allowed=true`), and
if `allowed=true`, the following `event=reply OMK generateKey failed …` shows
the exact `Status` the framework translated into
`ProviderException: Failed to generate key pair`.

### Q2.4 Recommended A/B

1. **Baseline (module untouched):** note kknd's UID, capture the `event=decision`
   lines for it while reproducing. If `allowed=false, reason=RejectedNotInScope`
   → the module is not involved in the failing call at all → verdict A is
   confirmed by construction.
2. **Module disabled:** disable the module (or set `[main] enabled = false` in
   `injector.toml` — no reboot, applied to new requests) and re-run kknd. If
   the same `ProviderException` appears, it is app-side. Re-enable afterwards.
3. **kknd only vs Key Attestation:** open Key Attestation → generate a **new**
   EC P-256 attested key and an RSA-2048 attested key (both unscoped). If both
   succeed while kknd fails in the same minute, the module's `generateKey` path
   is healthy and the difference is in kknd's own request.
4. **Scoop A/B:** add kknd's package to `scoop` (WebUI package list, or the
   `scoop = [...]` array; takes effect on the next request, then reopen the
   app). Two outcomes:
   - it starts working → kknd was building keys against the system TEE whose
     behaviour it dislikes (e.g. it requires an attestation field the real
     keystore2 on this device does not provide) — then keeping it in `scoop` is
     a config choice, not a fix to the module;
   - it still fails → the failure is in kknd's parameters/aliases.
   Then remove it again if you want the device to behave stock for that app.
5. **Check `[main] mask_strongbox_feature`** (default `false`) and kknd's
   StrongBox usage: if kknd calls `setIsStrongBoxBacked(true)`, the device has
   no StrongBox (`StrongBox Supported=false`) and OMK's StrongBox level returns
   `HARDWARE_TYPE_UNAVAILABLE` (`keymint_device.rs:1017-1025`), which the
   framework turns into `ProviderException` — a normal, stock-identical
   outcome on this hardware.
6. Do **not** need to list kknd in any `target.txt`: that file does not exist in
   this fork. `scoop` is the only selector.

### Q2.5 Verdict

**A) App-side / probe limitation — ignore if Key Attestation works. Confidence:
high (~85%).** The failure is a framework-level `ProviderException` on plain
`KeyPairGenerator`; the same device, same boot, same API works for Key
Attestation and for Honeypot's own matrix, and this module has no per-app
generate/deny rule that could fail one plain generate while passing the others.
The two module-side candidates worth confirming in the logs (both would be
verdict **B**, config/state, not code) are: kknd reusing an alias created
before the module was installed / under another UID, and the AAID provider path
(`event=aaid_…` lines). I found **no code path** that would justify **C** —
nothing in `generateKey`/`getSecurityLevel` routing keys off anything but the
package filter, the per-method `[intercept]` switches, and the UID key cap, all
of which are global and demonstrably passing for other apps on this device. No
patch and no rebuild is proposed.

### Exact on-device checks (copy-paste summary)

```sh
# 1. confirm the module's RoT values and their provenance
sed -n '/^\[trust\]/,/^\[/p' /data/misc/keystore/omk/config.toml
grep -a "Resolved vbmeta trust" /data/misc/keystore/omk/logs/keymint.log | tail -1
getprop ro.boot.vbmeta.digest
getprop ro.boot.vbmeta.device_state; getprop ro.boot.verifiedbootstate
ls -l /data/misc/keystore/omk/data/vbmeta_state.toml

# 2. confirm kknd's routing while reproducing
logcat -v time -s CustomMyKeymint keystore2 AndroidRuntime KeyStore &
# ... trigger kknd Hardware check ...
grep -a "event=decision" /data/misc/keystore/omk/logs/injector.log | tail -40
grep -a "event=reply OMK .* failed" /data/misc/keystore/omk/logs/injector.log | tail
grep -a "event=aaid" /data/misc/keystore/omk/logs/injector.log | tail -20

# 3. confirm the module is healthy for the same API
#    Key Attestation app -> new EC P-256 attested key + new RSA-2048 attested key
#    both should succeed; compare verifiedBootHash to probe ro.boot.vbmeta.digest
```

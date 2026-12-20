# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- **The sm-arp requirement is now `>=0.6.1,<0.10`** (was `>=0.6.1,<0.7`).
  `sm_arp.vrp`, which carries the `sm-rep` scorers the gate recomputes with, is
  byte-for-byte the same in 0.6.1, 0.7.0 and 0.8.0; 0.9 renames only the canonical
  base64 decoder it imports. The suite passes on sm-arp 0.8.0 and 0.9.0rc1.

### Fixed
- The requirement test parsed the installed sm-arp version with `int()`, which
  cannot read a pre-release such as `0.9.0rc1`. It now uses `packaging`, which the
  `dev` extra declares.

## [0.5.1] — 2026-12-09

### Added
- **`sm-rep/0.3` at the admission gate** (SPEC §2.1): an interaction recorded by both
  agents counts once. The method is sm-arp 0.6.1's: the 0.2 rules, plus a receipt earns
  only in the ledger of its own issuer or principal, and a receipt that carries the
  counterpart link earns nothing. New `SCORING_METHOD_V3` (`"sm-rep/0.3"`) and
  `is_pair_aware_method`; `KNOWN_SCORING_METHODS` now has five names.
- **Opt-in on both sides.** A credential carries the method only when its ledger was
  scored with it (`sm_arp.vrp.build_ledger(..., method="sm-rep/0.3")`). The default
  policy does not admit on it. Name it in `AdmissionPolicy.required_scoring_method`,
  or list it in the new `AdmissionPolicy.additional_scoring_methods` to admit on it
  next to the required method while issuers move.
- **Recomputed by its own rules** (§4 step 16). A score computed with the 0.2 rules
  under the 0.3 label, or the reverse, is `score_mismatch`.
- **Inline mode only.** `build_reputation_credential` refuses to mint a pointer
  credential (`ledger_uri`) that names it, and `admit_over_published_ledger` rejects
  one (`scoring_method_unsupported`) before fetching: a community ledger has no single
  subject, so there is no ledger-wide 0.3 score.
- Vector `vectors/parc/0.1/sm-rep-03-inline-pair.json`, written and checked by
  `scripts/gen_pair_vector.py`; tests in `tests/test_pair_scoring.py`.

### Changed
- **The sm-arp requirement is now `>=0.6.1,<0.7`** (was `>=0.5.2,<0.7`). 0.6.1 has the
  0.3 scorer, and rejects a counterparty co-signature that is not the canonical base64
  spelling of its bytes.
- sm-parc 0.5.0 and earlier reject every `sm-rep/0.3` credential. Upgrade every gate
  before any issuer writes it.

## [0.5.0] — 2026-12-08

### Changed
- **Two-phase rename of the scoring methods** (SPEC §2.1): `nanda-rep/0.1` →
  `sm-rep/0.1` and `nanda-rep/0.2` → `sm-rep/0.2`. In this release (phase 1) the
  defaults are unchanged: credentials copy their ledger's `scoring_method`, and
  `AdmissionPolicy.required_scoring_method` defaults to `nanda-rep/0.2`. The default
  output is what 0.4.2 wrote for the same inputs.
- **`build_reputation_credential` refuses a ledger without `scoring_method`**
  (`ValueError`). 0.4.2 labelled such a ledger `nanda-rep/0.2`, but sm-arp scores it
  with the 0.1 formula, so the credential claimed a method the ledger was not scored
  with (the gate then refused it with `score_mismatch`). Ledgers built by sm-arp's
  `build_ledger` always carry the method, so its output is not affected. The new names become the default in 0.6.0 (phase 2).
- **The gate admits both names** (§4 step 9). Each old name is treated exactly as its
  new name, in the credential and in the policy. The un-corroborated method is
  rejected under either name.
- **Only the four known names are scoring methods.** Before, a credential and a policy
  that named the same unknown string matched; now any other string is
  `scoring_method_unsupported`, whatever the policy says.
- **Defaults no longer come from sm-arp.** 0.4.x took its policy default from
  `sm_arp.vrp.SCORING_METHOD_V2`. The names are now constants in `sm_parc.scoring`, so
  the defaults are the same whichever sm-arp is installed.
- The sm-arp requirement is now `>=0.5.2,<0.7`: the floor is unchanged, and the cap
  admits sm-arp 0.6, which adds the new names.

### Added
- `build_reputation_credential(..., scoring_method=...)`: write another name of the
  ledger's method, for example `sm-rep/0.2` over a ledger labelled `nanda-rep/0.2`.
  An unknown name, or a name of another method, raises `ValueError`.
- `SCORING_METHOD`, `SCORING_METHOD_V2` (the default names), `LEGACY_SCORING_METHOD`,
  `LEGACY_SCORING_METHOD_V2`, `NEUTRAL_SCORING_METHOD`, `NEUTRAL_SCORING_METHOD_V2`,
  `SCORING_METHOD_ALIASES`, `KNOWN_SCORING_METHODS`, `canonical_scoring_method`,
  `is_known_scoring_method` and `same_scoring_method`, exported from `sm_parc`.
- Stored vectors under the new name: `vectors/parc/0.1-pq-signatures-sm-rep/` (the
  same ten cases) and `vectors/parc/0.1/sm-rep-01-inline.json`.
  `scripts/gen_pq_vectors.py` writes only this set.
- Tests: `tests/test_wire_names.py`; `tests/test_pq_vectors.py` runs every check over
  both sets and pins the SHA-256 of each legacy vector.

### Compatibility
- sm-parc 0.4.x gates reject every `sm-rep/0.2` credential. Upgrade every gate to
  0.5.x before any issuer writes the new name, and never upgrade sm-arp alone next to
  sm-parc 0.4.x. The README section "Upgrading from 0.4.x to 0.5.0" gives the order.

### Deprecated
**Deprecation policy** (worded the same in sm-arp, sm-parc, sm-conformance and
sm-dissociation-receipt):

- **Verifying.** The old names are always accepted when verifying signed or stored
  data. Signed ledgers, credentials and badges live a long time, so verification of
  the old names is not removed.
- **Writing.** The old names stay the default for writing throughout the 0.5.x
  release line, and the new names are opt-in. The new names become the default in
  0.6.0.
- **Badge files.** This package ships no badge file. For a runtime that does, the
  sm-conformance rule applies: a runtime that ships `.nanda/conformance.json` keeps shipping it next to
  `.sm/conformance.json`, with identical bytes, through sm-conformance 0.6.x. From
  sm-conformance 0.7.0, shipping only `.sm/conformance.json` is the default.

The vectors that carry the old name (`vectors/parc/0.1-pq-signatures/`,
`vectors/parc/0.1/legacy-01-inline.json`) are kept as a pinned legacy set; their
bytes are unchanged and they verify as before.

## [0.4.2] — Unreleased

### Fixed
- **Pointer-mode admission skipped two checks of `SPEC.md` §4.4.**
  `admit_over_published_ledger` recomputed only the ledger-wide `reputation_score`. The
  signed `validity_rate` and `corroboration_rate` were taken on trust (step 16), and
  `policy.min_validity_rate` was never applied (step 17): a credential with a wrong
  validity rate, or one below the policy minimum, was admitted. Both rates are now
  recomputed from the fetched ledger (`score_mismatch`) and the validity threshold is
  applied (`below_threshold`).
- **Issuer keys that identify nobody.** A credential whose `issuer` is a small-order
  Ed25519 `did:key` verified with the constant proof `R = identity, S = 0` whatever it
  claimed. Such keys, and non-canonical ones (y ≥ p), are now refused
  (`sm_parc.credential.ed25519_key_problem`).
- **`proofValue` must be canonical base64.** Characters outside the alphabet (a newline,
  `*`) were skipped, so one proof had many spellings.
- **Integers beyond 2^53.** The pinned canonicalization library (0.2) rounded such integers to the nearest
  double, so two credentials that differ in one large integer had the same signature.
  That dependency is now pinned to `>=0.3,<0.4`, which refuses them: such a credential cannot be
  built, and does not verify.
- **Corroboration under a key that identifies nobody** (present before 0.4.2). The pin
  `sm-arp>=0.4.0,<0.5` resolved sm-arp 0.4.0, whose `is_corroborated` accepted a receipt
  naming the neutral-point did as its counterparty with the constant witness signature:
  an agent alone raised its `nanda-rep/0.2` score from 0 to 50 and was admitted. The
  dependency is now `sm-arp>=0.5.2,<0.6`, which refuses small-order and non-canonical
  keys.
- **A ledger that repeats a receipt** (present before 0.4.2). The Merkle root duplicates
  the last node of an odd level, so `[a, b, c, c]` has the root of `[a, b, c]`, and the
  repeat raised the recomputed score; both gates admitted it. A ledger that lists the
  same `(issuer_did, receipt_id)` twice is now `malformed`, in inline and pointer mode,
  checked right after the receipt count.

### Tests
- Every small-order and non-canonical key, canonical base64, the pointer-mode rates and
  threshold, inclusive thresholds and windows, the tolerance in both directions, and
  inclusion proofs at every index checked against an independent Merkle implementation.
- The sm-arp pin, self-corroboration under the neutral-point key, and repeated receipts
  in both gates (at the end, anywhere, and under one id with other bytes); a receipt id
  shared by two issuers is not a repeat.

## [0.4.1] — 2026-12-07

### Changed
- **Trust on first use needs an issuer-aware resolver** (a tightening of an opt-in
  path, `SPEC.md` §3.4). `pq_trust_inline_pub=True` together with a `pq_key_resolver`
  now raises `ValueError` unless the resolver carries `__sm_pq_issuer_aware__ = True`
  (`PQ_ISSUER_AWARE_MARKER`). A resolver that returned `None` for an enrolled issuer's
  unknown `kid` let a credential's own `pub` stand in for the enrolled key: accepted,
  counted under `pq-required`, and pinned with `pq_pin_new`. The opt-in without a
  resolver is unchanged, and so is every verdict on the default path.
- `pq_verified` (on `CredentialVerifyResult` and `AdmissionResult`) is `None`, not
  `True`, for a signature that verified only under the credential's own `pub`
  (`pq_key_source == "inline"`). `pq_status` still says `verified`.

### Added
- `pq_issuer_key_resolver(trusted)`: a resolver over `{issuer: [multibase ML-DSA
  public key, ...]}`, marked issuer-aware. For a listed issuer and an unknown `kid` it
  answers with one of that issuer's keys, so the entry fails (`kid-mismatch`).
- `is_issuer_aware(resolver)`, exported from `sm_parc`: whether a resolver carries the
  marker.

### Fixed
- **Options built directly are checked.** `sm_parc.credential.PQOptions(...)`
  constructed by hand skipped every check `PQOptions.of` makes. Construction now
  raises `ValueError` for an unknown policy, a non-bool switch, any `pq_*` setting
  under `classical`, a resolver that is not callable, a store or stage without `get`
  and `pin`, and trust on first use with an unmarked resolver (the low-level
  `sm_parc.pq.check` already refused that last one, for any truthy switch). The
  issuer-aware check now runs before the bool check, so a truthy non-bool switch with
  an unmarked resolver gets the message that names the helper and the marker.
- README and SPEC: `functools.partial`, lambdas and bound methods drop the marker (the
  call then raises); `functools.wraps` and `lru_cache` copy it, so such a wrapper must
  keep the contract. They also state what the helper does for an unknown `kid` of an
  enrolled issuer (`kid-mismatch`, rejected under `auto` too).

Stored vectors are byte-identical, and no vector configuration changed (none combines
a resolver with `pq_trust_inline_pub`).

## [0.4.0] — 2026-12-06

Optional post-quantum signatures on reputation credentials. Additive: a credential
issued without a post-quantum signer is byte-for-byte what 0.3.0 produced, and the
gate API only gains optional keyword arguments. See the README ("Upgrading from 0.3.x
to 0.4.0") and `SPEC.md` §3.4.

### Added
- **Hybrid signatures** (`sm-signing/hybrid/v1`). `build_reputation_credential(...,
  pq_signer=..., include_pq_pub=True)` adds one or more ML-DSA (FIPS 204) signatures in
  a top-level credential member `"stellarminds.ai.hybrid_signatures"` (`{"v": 1,
  "signatures": [{"alg", "kid", "sig", "pub"?}]}`). Nested order: the ML-DSA keys sign
  `sm-signing/hybrid/v1 || 0x00 || JCS(credential without proof, entries without sig)`,
  then the Ed25519 proof is computed as before over a body that includes the container.
- **`verify_credential(...)`** returning `CredentialVerifyResult`: `ok`, `stage`
  (`signature` / `pq_signature` / `verified`), `classical_ok`, and separately
  `pq_present`, `pq_status` (`verified` / `failed` / `not-checked`), `pq_reason`,
  `pq_detail`, `pq_key_source` (`resolver` / `pinned` / `inline`), `pq_pin_required`.
- **Verifier options** on `verify_credential`, `verify_credential_proof`, `admit` and
  `admit_over_published_ledger`: `pq_policy` (`classical` / `auto` default /
  `pq-required`), `pq_key_resolver(issuer, alg, kid)` (asked with the credential's own
  `issuer`; a key is trusted only for the issuer it was registered for),
  `pq_binding_store`, `pq_trust_inline_pub`, `pq_pin_new`. Both gates evaluate the same
  options and report the post-quantum outcome on every `AdmissionResult` (new fields,
  excluded from equality). New rejection stage `pq_signature`.
- **Pin last.** With `pq_pin_new`, a pin is staged and written only after every check
  has accepted: for `verify_credential` after both signatures and only inside the
  credential's validity window at `now` (new optional argument, default the UTC wall
  clock), for the gates only when the agent is admitted. A rejected credential never
  leaves a pin; a pin lost to a concurrent writer turns the result into a
  `binding-mismatch` rejection.
- **Only trusted keys are pinned.** `pq_pin_new` pins only when every entry verified
  under a key the verifier's resolver vouches for. A key carried only in the
  credential's own `pub` is never pinned, under `auto` or `pq-required`, unless
  `pq_trust_inline_pub=True` is also passed; that combination is trust on first use.
- **A resolver with no key for the issuer means untrusted.** When a resolver is given
  and returns nothing for an entry, a signature that verifies only under the entry's
  own `pub` is `not-checked` / `key-untrusted` under `auto` (still accepted on Ed25519
  unless the issuer is pinned) and rejected under `pq-required`, unless
  `pq_trust_inline_pub=True`.
- `pq_signing_input`, `pq_available`, `PQUnavailableError`, `PQ_EXTENSION_KEY`,
  `PQ_PROFILE`, `PQ_POLICIES` and the status / key-source constants; module `sm_parc.pq`.
- **Optional extra `pq`** = `sm-signing[pq]>=0.3.1`. `sm_parc` imports it lazily; without
  it the library behaves as before, a container is `not-checked` /
  `backend-unavailable` under `auto` and rejected under `pq-required`, and issuing with
  `pq_signer` raises `PQUnavailableError`.
- **Stored vectors.** `vectors/parc/0.1-pq-signatures/` — ten credentials (hybrid with
  and without `pub`, tampered ML-DSA signature, `kid` mismatch, unknown `alg`, malformed
  container, no container, stripped container, a key trusted for another issuer,
  pointer mode), each with the expected verdict under six verifier configurations and
  the verdict of the released 0.3.0. `vectors/parc/0.1/legacy-01-inline.json` — a
  credential without the container whose bytes 0.4.0 reproduces exactly.
  `scripts/gen_pq_vectors.py` regenerates or `--check`s them.
- Tests: `tests/test_pq_credential.py`, `tests/test_pq_admission.py`,
  `tests/test_pq_absent.py`, `tests/test_pq_vectors.py`, `tests/test_hostile_input.py`,
  `tests/test_pq_pinning.py` (which keys may be pinned, store failures, issuer spelling),
  and `tests/verifier_0_3_0.py` (the 0.3.0 proof check, frozen).

### Security
- **The gate raised on hostile ledgers.** A presented or fetched ledger with a
  non-object receipt, an `issued_at` that cannot be ordered or a value JCS cannot encode
  raised out of `admit` / `admit_over_published_ledger`, as did an `is_valid` that
  raised. These are now `malformed` rejections. Errors from the caller's `fetch` still
  propagate.
- **`verify_credential_proof` raised on a non-object credential.** It now returns
  `False`. `issuer` (over 64 characters) and `proof.proofValue` (over 256) are bounded
  before they are decoded.
- **Binding store failures are rejections.** A store that raises when read or written
  gives `pq_signature` / `pq_reason="store-error"` from `verify_credential` and both
  gates, also for a credential without the container (the store is read for a pin).
  Only the caller's `fetch` errors propagate from the gates.
- **The issuer is spelled one way for keys.** With a resolver or a binding store, an
  `issuer` that is not the canonical spelling of its `did:key` (for example with
  trailing whitespace, which base58 decoding ignores) is rejected (`invalid-subject`)
  before the resolver is asked.

### Changed
- **`verify_credential_proof` applies `pq_policy="auto"` by default.** For a credential
  without the container the verdict is unchanged except for the new input bounds (see
  "Security": an `issuer` over 64 characters or a `proofValue` over 256, which 0.3.0
  accepted when padded but no issuer produces). A hybrid credential whose ML-DSA
  signature can be checked and is wrong is rejected. `pq_policy="classical"` restores
  0.3.0 behaviour apart from those bounds.
- **Gate order.** Both gates check the trusted issuer before the post-quantum policy,
  so the resolver and the store are never consulted about an untrusted issuer. A
  credential that fails both reports `untrusted_issuer`.
- CI installs the `pq` extra, fails (rather than skips) the post-quantum tests if it is
  missing (`SM_PARC_REQUIRE_PQ=1`), and runs the suite a second time with `sm-signing`
  uninstalled.

### Release
- `publish.yml` publishes on a pushed `v*` tag or a manual run. Merging a version bump
  does not publish anything by itself.

## [0.3.0] — 2026-11-11

Security release from the 2026-11 audit. **Breaking**: `admit` and
`admit_over_published_ledger` take a required `presenter_did` keyword, and the
validity window is enforced against the real clock by default. Migration notes are
in the README ("Upgrading from 0.2.x to 0.3.0").

### Security
- **Expiry was opt-in and string-compared.** `now` defaulted to `None`, which
  skipped both window checks — an expired credential was admitted whenever the
  caller passed no clock — and the comparison was lexical, so a `+05:00` offset
  defeated it. `now` now defaults to `datetime.now(UTC)`; `now`, `validFrom` and
  `validUntil` are parsed as offset-aware RFC 3339 instants (naive, missing or
  unparseable → `malformed`) and compared as instants. `now` stays injectable
  (RFC 3339 string or aware `datetime`) for tests.
- **No presenter binding.** A credential + ledger is public bytes and nothing
  checked who presented it; anyone holding a copy was admitted as its subject.
  Both gates now take `presenter_did` — the did the verifier authenticated for
  the connecting agent — and reject `presenter_mismatch` unless it equals
  `credentialSubject.id`.
- **Another agent's ledger was admitted under the subject.** An issuer-signed
  inline ledger of agent Y's receipts labelled with subject X recomputed
  perfectly (root, count, scores) and admitted X on Y's reputation. The inline
  gate now requires every receipt's `issuer_did == credentialSubject.id`
  (`ledger_subject_mismatch`). Pointer-mode community ledgers are multi-issuer
  by design and bind the subject through the derived per-subject score instead.
- **Revocation was unenforceable for id-less credentials.**
  `build_reputation_credential(credential_id=None)` omitted `id`, and the gate
  keys revocation on `vc.id`. The builder now always emits an `id`
  (`urn:uuid:<uuid4>` when none is supplied; an empty string raises) and the
  gate rejects a credential without one (`missing_id`).
- **`max_ledger_receipts` was pointer-mode only.** The inline gate now enforces
  it too, BEFORE any hashing or recomputation (`ledger_too_large`).
- **Non-numeric facet values raised out of the gate.** `float()` on a string,
  `None`, list or bool score crashed the verifier; they are now a `malformed`
  rejection. NaN/Infinity (which would pass both the tolerance and threshold
  comparisons) are refused as well — JCS cannot encode them, so such a
  credential also fails the proof.

### Added
- **`AdmissionResult.warnings`** — structured list of defences the policy left
  disabled. Today: `anchor_check_disabled` whenever `required_anchors` is empty,
  on every result (admitted or rejected). The default policy is unchanged and
  scores are never altered; README/SPEC/THREATMODEL now say plainly that a
  production policy MUST set anchors (three fresh dids forge a recompute-clean
  credential without them).
- **`parse_rfc3339_instant`** and **`WARNING_ANCHOR_CHECK_DISABLED`** exported.
- **Real-verifier end-to-end suite** (`tests/test_end_to_end_real_verifier.py`):
  real sm-arp receipts issued and signed by the agent, co-signed by real
  counterparties (`sm_arp.vrp.cosign_receipt`), scored by `build_ledger` and
  admitted with `is_valid=lambda r: sm_arp.verify_receipt(r).ok` — trusted issuer
  admitted; untrusted / tampered score / proof removed / expired on the default
  clock / wrong presenter / another agent's ledger / over cap / forged receipt
  signature all rejected. Every other test module stubbed validity with
  `_always` and `"AA=="` signatures, so the production composition had never
  been exercised.
- Hostile-path tests for every new stage (`missing_id`, `malformed`,
  `presenter_mismatch`, `ledger_subject_mismatch`, inline `ledger_too_large`),
  for the offset-defeats-string-comparison case, and for the warning.

### Changed
- **`build_reputation_credential` validates the window**: `valid_from` /
  `valid_until` must be RFC 3339 instants with an offset and `valid_from` must
  not be after `valid_until`, else `ValueError` — rather than minting a
  credential every 0.3.0 gate rejects as `malformed`.
- **sm-arp pin raised to `>=0.4.0,<0.5`.** 0.4.0's canonical bytes exclude
  `evidence.witness_signatures`, so a real ARP receipt stays verifiable after a
  counterparty co-signs it — which is what makes the real-verifier suite
  possible. (The README's install line still said `<0.3`; fixed.)
- Examples (`mint_and_admit`, `two_city_admission`, `published_ledger_admission`,
  `three_city_economy`) pass the authenticated presenter explicitly and print the
  gate's warnings.
- CI installs sm-arp 0.4.0 from its merged commit on GitHub until that version is
  on PyPI; the step is marked for removal once it is.

## [0.2.3] — 2026-07-08

Compatibility release — no behavior change.

### Changed
- **Lifted the `sm-arp<0.3` cap to `<0.4`.** sm-arp 0.3.0 (the DAT bridge) is
  backward compatible — its new `verify_authority_chain` hooks are opt-in and
  the pre-bridge behavior is preserved when they aren't passed. The full
  sm-parc suite passes unchanged against sm-arp 0.3.0. This unblocks
  downstreams that were forced to hold sm-arp at 0.2.3 solely because of this
  cap (they can now unify on 0.3.0).

### Fixed
- **`__version__` no longer drifts from the dist metadata** (#1): it was stuck
  at `"0.2.0"` while the package published 0.2.2.

## [0.2.2] — 2026-07-03

Security release: the anchor rule now actually defends what it claims to.

### Fixed
- **`required_anchors` was silently ignored by the inline `admit()` path.** The
  policy field was accepted but only `admit_over_published_ledger` enforced it,
  so an inline gate configured with anchors got no anchor enforcement at all.
  Inline `admit()` now applies the same rule, and — fail closed — refuses
  (`anchor_absent`) when `required_anchors` is set with
  `require_recomputation=False`, since anchor contact is only checkable from a
  presented ledger.
- **The anchor check counted unverified mentions.** `_involves_anchor` matched
  any receipt that merely *named* an anchor as issuer or counterparty — one
  junk receipt naming an anchor laundered an otherwise anchor-free ledger
  through the pointer-mode gate. An anchor now counts only when its
  involvement VERIFIES: the anchor issued the receipt (and it passes
  `is_valid`), or the anchor's counterparty co-signature verifies
  (`is_corroborated`). Both admission modes share the hardened check.

### Changed
- Behavior change for hostile inputs only: ledgers relying on nominal anchor
  mentions now fail `anchor_absent`. Genuinely co-signed anchor contact is
  unaffected (all pre-0.2.2 tests pass unchanged).

### Notes
- Found while building The Town Notary's `/countersign-parc` gate, which
  shipped the verified-involvement rule service-side first.
- Candidates for 0.3: issuer key-rotation windows verified as-of `validFrom`,
  and presenter binding.

## [0.2.1] — 2026-06-22

Initial public release.

### Added
- **Portable reputation credential.** A signed W3C Verifiable Credential over a VRP
  behavioral facet — `behavioral_merkle_root` plus a corroboration-gated,
  collusion-severed `nanda-rep/0.2` score. Issue with `build_reputation_credential`;
  verify the signature with `verify_credential_proof`.
- **Admission gate, two modes.** `admit` — inline, single-subject, fully offline — and
  `admit_over_published_ledger` — pointer mode, where the credential names a published
  ledger and the verifier fetches it, checks it against the signed
  `behavioral_merkle_root`, and recomputes the subject's collusion-severed score over the
  full graph itself. Pointer mode catches an N-party Sybil ring that the single-subject
  inline credential structurally cannot.
- **Pointer-mode policy controls.** `AdmissionPolicy.required_anchors` rejects a fetched
  ledger that involves no known-honest issuer (`anchor_absent`); `max_ledger_receipts`
  bounds the recomputation against an oversized ledger (`ledger_too_large`).
- **Selective disclosure** (`inclusion_proof` + `verify_inclusion`). A holder reveals only
  chosen receipts, each with a Merkle inclusion proof against the credential's signed
  root, without exposing the rest of the ledger. Pure SHA-256 over the same leaf/tree
  construction as the VRP root — no zero-knowledge.
- **Mode safety.** The inline gate refuses a pointer credential and vice-versa
  (`wrong_mode`), so a pointer credential can never be thresholded inline and re-admit a
  severed ring member.
- **Documentation** — `README`, `SPEC` (normative credential + admission profile),
  `WHITEPAPER`, `THREATMODEL` (what the gate does and does not defend), `GOVERNANCE`,
  `GLOSSARY`, and an illustrated `docs/WALKTHROUGH.md`.
- **Examples** — `mint_and_admit`, `two_city_admission`, `three_city_economy` (one PARC
  carried community → marketplace → enterprise), and `published_ledger_admission`
  (pointer-mode ring severance).

---

Built at [labs.stellarminds.ai](https://labs.stellarminds.ai).

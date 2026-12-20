# PARC — Portable Agent Reputation Credential

**A verifiable, recomputable reputation Verifiable Credential consumed at chapter admission**

Agent reputation today is siloed: each platform (or chapter) holds its own scores, and
an agent that moves to a new trust domain starts from zero. PARC makes reputation
**portable**. It wraps a [Verifiable Receipts Profile (VRP)](https://github.com/Sharathvc23/sm-arp)
Receipts Ledger's commitment + scores — a `behavioral_merkle_root` plus the reproducible,
corroborated `nanda-rep/0.2` `reputation_score` / `validity_rate` / `corroboration_rate` —
as a W3C Verifiable Credential, signed by the originating chapter or a credentialed
auditor. A new chapter consumes it at admission: it verifies the signature and
**recomputes the ledger itself**, so it never has to trust the issuing chapter's live server.

The one thing PARC owns: the **credential envelope + the admission gate**. The commitment
and scoring are VRP's; PARC makes them carriable and checkable across trust domains.

## See it live

**▶︎ [demoparc.stellarminds.ai](https://demoparc.stellarminds.ai)** — an interactive viewer
that **re-verifies every signature and Merkle proof in your browser** (no server trusted).
Switch between the *Admission* and *Three-city journey* tabs; click any credential, agent,
or receipt to inspect it.

<p align="center">
  <img src="docs/images/journey-workflow.gif" alt="PARC viewer walkthrough: the three-city journey, a Merkle inclusion proof, and a stop's signed credential" width="760">
</p>

A full picture-by-picture tour is in [`docs/WALKTHROUGH.md`](./docs/WALKTHROUGH.md).

## What this package secures (parc/0.1)

- **Verifiable.** A reputation credential is a W3C VC with an Ed25519 proof over the
  JCS-canonical credential — the same signing path as Agency Receipt Protocol (ARP)
  receipts and Delegated Authority Tokens (DATs).
- **Recomputable, not asserted.** The admission gate recomputes the
  `behavioral_merkle_root` and the `nanda-rep/0.2` scores from the presented ledger and
  rejects any divergence — a signed-but-inflated score cannot pass.
- **Collusion-resistant.** The gate admits only on the corroborated `nanda-rep/0.2`
  score: a credential carrying the un-corroborated `nanda-rep/0.1` score is rejected, and
  a wash-trading ring's self-dealt receipts are severed to a score of ~0, so it fails the
  threshold.
- **Bound to its presenter.** `admit(..., presenter_did=...)` admits a credential only for
  its own `credentialSubject.id` — the did the chapter *authenticated* for the connecting
  agent. A copied credential + ledger is public bytes; nobody else can replay it
  (`presenter_mismatch`). The inline ledger must also be the subject's *own* history:
  every receipt's `issuer_did` must equal the subject (`ledger_subject_mismatch`), so an
  agent cannot be admitted on someone else's honestly-signed receipts.
- **Expires on the real clock.** The validity window is enforced against the UTC wall
  clock by default (`now` is injectable for tests) and compared as RFC 3339 *instants*,
  not strings — an offset other than `Z` cannot defeat it. Every credential carries an
  `id` (the builder generates a `urn:uuid` if you don't supply one) and the gate refuses
  one without (`missing_id`), so every credential *can* be revoked.
- **Ready for post-quantum signatures (optional).** With the `pq` extra an issuer adds an
  ML-DSA (FIPS 204) signature next to the Ed25519 proof, and a verifier chooses how much
  it must establish (`classical` / `auto` / `pq-required`). Keys are trusted per issuer,
  the result says whether the post-quantum signature was verified, failed or was not
  checked, and a credential without one is byte-for-byte what 0.3.0 produced. See
  [Post-quantum signatures](#post-quantum-signatures-optional).
- **Adversarially tested — with the real verifier.** Hostile-path tests for: tampered
  credential, untrusted issuer, tampered ledger (root mismatch),
  issuer-inflated-and-re-signed score (score mismatch), 0.1-facet rejection,
  un-corroborated/severed score, below-threshold, stale (default clock and offset
  tricks), not-yet-valid, revoked, missing id, wrong presenter, another agent's ledger,
  oversized ledger, malformed facet, wrong-mode, and refs-only (non-recomputable).
  `tests/test_end_to_end_real_verifier.py` runs the whole path on real sm-arp receipts
  with real counterparty co-signatures and `is_valid=lambda r: verify_receipt(r).ok`.

A **valid signature is not admission** — the gate trusts the issuer's key, then recomputes
the score and applies its own threshold, so a genuinely-signed wash credential is still
rejected:

<p align="center">
  <img src="docs/images/passport-drawer.png" alt="The passport drawer: signature verified (green) but admission rejected (red) — score 0 below threshold" width="380">
</p>

## Two admission modes

- **Inline** (`admit`) — the credential carries the subject's own receipts; the gate
  recomputes them fully offline. Catches self-dealing, but a single-subject graph is a
  star, so it *cannot* show an N-party collusion ring.
- **Pointer** (`admit_over_published_ledger`) — the credential names a published community
  ledger (`credentialSubject.ledger_uri`); the gate fetches it, checks it against the
  signed root, and **re-runs the collusion severance itself**, deriving the subject's
  severed score over the full graph. This catches N-party Sybil rings — at the cost of
  fetching the issuer's whole ledger (privacy + availability), and a residual that moves
  to *ledger completeness*. See
  [`examples/published_ledger_admission.py`](./examples/published_ledger_admission.py) and
  [`THREATMODEL.md`](./THREATMODEL.md).

## One passport, three worlds

A single agent earns reputation transacting across a **community**, a **marketplace**, and
an **enterprise**, carrying one PARC. Its corroborated score **compounds** as it goes — and
that accumulated reputation is what opens the high-bar enterprise gate (shown cold, the
same agent is rejected). Transactions, portability, and security in one picture:

<p align="center">
  <img src="docs/images/journey.png" alt="The A→B→C journey: scores compound 60→130→200 against rising admission bars, all admitted" width="820">
</p>

And when the ledger grows too large to hand over, the agent reveals **only the receipts
worth showing** plus a **Merkle inclusion proof** for each — confirmed under the signed
root without exposing the rest:

<p align="center">
  <img src="docs/images/selective-disclosure.png" alt="Selective disclosure: 3 of 40 receipts revealed, each with its Merkle inclusion proof verifying to the signed root" width="820">
</p>

Runnable: [`examples/three_city_economy.py`](./examples/three_city_economy.py).

## Production policies MUST set `required_anchors`

> **The default `AdmissionPolicy()` leaves the sybil defence OFF.** `required_anchors`
> defaults to the empty set, and with no anchors configured **three freshly minted dids
> can forge a recompute-clean, bar-clearing credential**: an attacker issues receipts to
> itself, co-signs them with its own throwaway "counterparties", and every arithmetic
> check passes — the gate verifies that the maths is right, not that anyone real was
> involved. The anchor rule is what ties a history to at least one known-honest did.
>
> The gate will not change your scores behind your back, but it will not stay quiet
> either: every `AdmissionResult` from a policy with no anchors carries
> `warnings == ["anchor_check_disabled"]`. Treat that warning in production the way you
> would treat TLS verification being off. Populate `required_anchors` with the dids of
> issuers/counterparties you trust (see `SPEC.md` §3.3 and `THREATMODEL.md`).

## Post-quantum signatures (optional)

A reputation credential lives for weeks and is carried across trust domains, so it can
carry a post-quantum signature next to its Ed25519 proof. The format is the hybrid
profile `sm-signing/hybrid/v1` (`SPEC.md` §3.4); the implementation is the `sm-signing`
package, installed by an optional extra:

```bash
pip install 'sm-parc[pq]'    # adds sm-signing[pq]>=0.3.1 (ML-DSA needs cryptography>=48)
```

Issuing: pass one ML-DSA signer (or several). The container goes into the credential as
the top-level member `"stellarminds.ai.hybrid_signatures"`, inside the bytes the Ed25519
proof signs. Without `pq_signer` the credential is byte-for-byte what it was before.

```python
from sm_signing import SigAlg, generate_secret, load_signer
from sm_parc import build_reputation_credential

pq_key = load_signer(SigAlg.ML_DSA_65, generate_secret(SigAlg.ML_DSA_65))
vc = build_reputation_credential(ledger=ledger, issuer_sk=chapter_sk,
                                 valid_from="2026-06-07T00:00:00Z",
                                 valid_until="2026-07-07T00:00:00Z",
                                 pq_signer=pq_key,          # ML-DSA-65
                                 include_pq_pub=True)       # False: leave the 1,952-byte key out
```

Verifying: the same keyword arguments on `verify_credential`, `verify_credential_proof`,
`admit` and `admit_over_published_ledger`.

```python
def pq_key_resolver(issuer, alg, kid):
    # The ML-DSA public key YOU trust for THIS issuer, or None. Never answer for one
    # issuer with a key held for another.
    return trusted_pq_keys.get(issuer)

result = admit(vc, policy=policy, presenter_did=authenticated_did, ledger=ledger,
               is_valid=is_valid,
               pq_policy="pq-required",            # or "auto" (default) / "classical"
               pq_key_resolver=pq_key_resolver)
result.stage          # "pq_signature" when the post-quantum policy rejected it
result.pq_status      # "verified" | "failed" | "not-checked"
result.pq_reason      # why: "verified", "no-container", "backend-unavailable", "key-untrusted", ...
result.pq_key_source  # "resolver" | "pinned" | "inline" | None
```

| `pq_policy` | Ed25519 proof | Post-quantum container |
| --- | --- | --- |
| `classical` | must verify | ignored (0.3.0 behaviour) |
| `auto` (default) | must verify | if it can be checked, it must verify; if not (no extra, no key) the credential is accepted and `pq_status` says `not-checked` |
| `pq-required` | must verify | must be present and verify under a key **you** trust for this issuer (resolver or pin); fails closed |

- **Keys are trusted per issuer.** `pq_key_resolver` is called as `(issuer, alg, kid)`
  with the credential's own `issuer`. A key you trust for chapter A does not verify a
  credential from chapter B.
- **`auto` is a migration policy.** It rejects a post-quantum signature that is present,
  checkable and wrong, but someone who can forge Ed25519 can strip or replace the
  container. Only `pq-required` with a resolver or a pin resists that. Read
  `pq_status`: `not-checked` is never `verified`.
- **`verified` is not `trusted`: read `pq_key_source`.** Without a resolver, `auto`
  reports a signature that verifies under the credential's own `pub` as `verified` /
  `inline`: some ML-DSA key signed it, not necessarily the issuer's. With a resolver
  that has no key for the issuer, the same signature is `not-checked` /
  `key-untrusted`. `pq_verified` is `True` only for a key from your resolver or a pin.
- **Trust on first use with a resolver needs an issuer-aware one.** Build it with
  `pq_issuer_key_resolver({issuer_did: [multibase ML-DSA key, ...]})`, or set
  `__sm_pq_issuer_aware__ = True` on your own resolver once it never returns `None` for
  an issuer it holds keys for. Any other resolver with `pq_trust_inline_pub=True` raises
  `ValueError`: a `None` for an enrolled issuer would let the credential's own key stand
  in for the enrolled one.
- **The marker is a promise about behaviour.** It is a plain attribute: `functools.partial`,
  a lambda and a bound method that wrap a marked resolver do not carry it, so the opt-in
  with one of them raises `ValueError` (mark the wrapper yourself if it keeps the rule).
  `functools.wraps` (`update_wrapper`) and `functools.lru_cache` copy it, so such a
  wrapper must keep the rule: never swallow an exception the resolver raises, and never
  return `None` for an issuer the resolver holds keys for. For a `kid` that is none of an
  enrolled issuer's keys, `pq_issuer_key_resolver` answers with one of that issuer's
  keys, so the entry fails `kid-mismatch`: the credential is rejected under `auto` as
  under `pq-required`, and nothing is pinned. `is_issuer_aware(resolver)` tells whether a
  resolver is marked; options built directly (`sm_parc.credential.PQOptions`) get the
  same checks as the `pq_*` arguments, and the low-level `sm_parc.pq.check` treats any
  truthy `trust_inline_pub` as trust for this check.
- **Pinning.** `pq_binding_store` (an `sm_signing.BindingStore`) is read under the
  issuer; a pin makes `auto` as strict as `pq-required` for that issuer, including for
  its credentials without the container. `pq_pin_new=True` pins an issuer's key only
  after the agent is admitted, and only a key your resolver vouches for. A key that
  only the credential's own `pub` carries is never pinned, under `auto` or
  `pq-required`, unless you also pass `pq_trust_inline_pub=True`; then `pq_pin_new` is
  trust on first use: the first accepted credential's key is pinned, whoever made it,
  and is reported as `pinned` afterwards. Prefer pinning from a resolver fed by an
  out-of-band record. Pin or log keys early: once Ed25519 can be forged, a binding is
  only as good as the record of it made before.
- **Enrol through a gate.** `verify_credential(..., pq_pin_new=True)` checks signatures
  and, for the pin only, the validity window at `now` (default: your clock); it does not
  check revocation or trusted issuers. The gates check everything first.
- **Rotation is an operator action.** Verification never replaces or removes a pin. When
  an issuer rotates its ML-DSA key, update or remove its pin in your store; until then its
  new-key credentials fail with `binding-mismatch`.
- **Errors.** A binding store that raises gives a rejection (`pq_signature`,
  `pq_reason="store-error"`), not an exception. With a resolver or a store, `issuer` must
  be the canonical spelling of its `did:key` (`invalid-subject` otherwise).
- **Without the extra** the library imports and behaves as before; a container is
  reported `not-checked` / `backend-unavailable` under `auto` and rejected under
  `pq-required`.
- **Older verifiers.** sm-parc 0.3.0 ignores the container and verifies a hybrid
  credential on its Ed25519 proof alone.

## What this package does NOT (yet) do

- **Run the auditor.** PARC *verifies* an auditor's attestation; who computes and signs it
  is deployment policy — the consumer's responsibility.
- **Catch a *curated* ledger.** Pointer mode re-severs only what the issuer published; a
  colluding issuer that omits the honest anchor defeats it. Closing that needs an
  independent receipt source (cross-attestation), not the published ledger.
- **Unlinkable disclosure.** Selective disclosure of *which receipts happened* ships today
  via Merkle inclusion proofs (below); an unlinkable / BBS+ variant and a zero-knowledge
  *score* proof are future properties; see [`SPEC.md`](./SPEC.md).
- **Verify with standard VC tools.** The proof is labelled `Ed25519Signature2020`, but it
  signs the JCS-canonical credential (without `proof`) and carries a base64 `proofValue`,
  so standard VC tools won't verify it; use `verify_credential_proof`. Migration to the
  W3C `eddsa-jcs-2022` cryptosuite is planned.

## Features

- `build_reputation_credential(...)` / `verify_credential_proof(...)` — issue + verify the VC.
  `verify_credential(...)` returns the full result: the Ed25519 outcome and, separately,
  the post-quantum status, reason and key source.
- `AdmissionPolicy` + `admit(...)` — the inline chapter-admission gate (signature →
  trusted issuer → id/revocation → validity window on the real clock → presenter binding
  → budget → subject-bound recompute of root + scores → thresholds). Every
  `AdmissionResult` carries `stage`, `detail` and `warnings` (defences the policy left
  disabled).
- `admit_over_published_ledger(...)` + `subject_severed_score(...)` — the pointer-mode
  gate: fetch the named ledger, re-verify the root, and derive the subject's
  collusion-severed score over the full community graph.
- `inclusion_proof(...)` + `verify_inclusion(...)` — **selective disclosure**: reveal a few
  receipts of a large ledger plus a Merkle inclusion proof for each, confirmed under the
  credential's signed root without exposing the rest.

## Installation

```bash
pip install sm-parc          # depends on sm-arp>=0.6.1,<0.10 (carries sm_arp.vrp)
pip install 'sm-parc[pq]'    # optional: post-quantum (ML-DSA) signatures
# working draft: pip install git+https://github.com/Sharathvc23/sm-parc.git
```

## Quick start

```python
from sm_arp.vrp import build_ledger
from sm_parc import build_reputation_credential, AdmissionPolicy, admit

# Issuer (chapter or auditor) builds a corroborated nanda-rep/0.2 ledger from an
# agent's receipts, then a parc/0.1 VC over it.
# Build ledgers with the name every supported sm-arp scores as the corroborated
# method, "nanda-rep/0.2" (sm_parc.SCORING_METHOD_V2 in 0.5.x). The name only labels
# the ledger: sm-arp 0.5.x scores any other name, "sm-rep/0.2" included, with the 0.1
# formula, and the gate then refuses the credential (score_mismatch).
ledger = build_ledger(subject=agent_did, receipts=receipts, method="nanda-rep/0.2",
                      is_valid=lambda r: verify_receipt(r).ok, as_of="2026-06-07T00:00:00Z")
vc = build_reputation_credential(ledger=ledger, issuer_sk=chapter_sk,
                                 valid_from="2026-06-07T00:00:00Z",
                                 valid_until="2026-07-07T00:00:00Z")

# A new chapter admits the agent — verifies the signature AND recomputes the ledger.
# `presenter_did` is the did the chapter AUTHENTICATED for the connecting agent (e.g.
# the key that signed the admission request) — never read out of the credential.
# `now` defaults to the UTC wall clock; pass an RFC 3339 instant to pin it in tests.
policy = AdmissionPolicy(
    trusted_issuers={chapter_did},
    required_anchors={anchor_did},   # production: MUST be set, see above
    min_reputation_score=50.0,
    max_ledger_receipts=10_000,      # execution budget, both admission modes
)
result = admit(
    vc,
    policy=policy,
    presenter_did=authenticated_did,
    ledger=ledger,
    is_valid=lambda r: verify_receipt(r).ok,
)
assert result.ok and not result.warnings  # admitted, without trusting the issuer's server
```

## Upgrading from 0.4.x to 0.5.0

The scoring methods have new names, introduced in two phases (SPEC §2.1):
`nanda-rep/0.1` → `sm-rep/0.1` and `nanda-rep/0.2` → `sm-rep/0.2`.

- **0.5.x writes the old names by default**, exactly as 0.4.x did. Credentials copy
  their ledger's `scoring_method`, and `AdmissionPolicy.required_scoring_method`
  defaults to `nanda-rep/0.2`. These defaults are sm-parc's own constants
  (`sm_parc.SCORING_METHOD_V2`); they never come from the installed sm-arp.
- **Opt in to the new name** with `build_reputation_credential(...,
  scoring_method=NEUTRAL_SCORING_METHOD_V2)`, or with a policy
  `AdmissionPolicy(required_scoring_method=NEUTRAL_SCORING_METHOD_V2)`. The new names
  become the default in 0.6.0.
- **0.5.x admits both names** and treats each old name exactly as its new name. It
  rejects any other string (`scoring_method_unsupported`), even one that the policy
  names itself.
- **Build ledgers with `nanda-rep/0.2`.** `sm_parc.NEUTRAL_SCORING_METHOD_V2` is a
  label for credentials and policies. Passed to sm-arp 0.5.x `build_ledger`, it gives a
  ledger scored with the 0.1 formula, which the gate refuses.

**What older gates do.** A sm-parc 0.4.x gate knows only `nanda-rep/0.2`, so it rejects
every `sm-rep/0.2` credential (`scoring_method_unsupported`). It fails closed, but the
agent is locked out.

**Safe order:**

1. Upgrade every admitting gate to sm-parc 0.5.x first.
2. Only then let issuers opt in to `sm-rep/0.2` (or move to 0.6.0, where it is the
   default).
3. Never upgrade sm-arp on its own next to sm-parc 0.4.x. 0.4.x caps sm-arp below 0.6,
   and `pip install -U sm-arp` can still install 0.6 with only a warning. Upgrade
   sm-parc and sm-arp in the same step.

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

## Upgrading from 0.3.x to 0.4.0

0.4.0 is additive. Credentials issued without `pq_signer` are byte-identical, and the gate
API is unchanged apart from new optional keyword arguments. What can change for you:

1. **`verify_credential_proof` and both gates default to `pq_policy="auto"`.** For a
   credential without the post-quantum member nothing changes. A credential that carries
   one whose ML-DSA signature can be checked and is wrong is now rejected (stage
   `pq_signature`); pass `pq_policy="classical"` for the 0.3.0 behaviour.
2. **`AdmissionResult` has new fields** (`pq_present`, `pq_status`, `pq_reason`,
   `pq_detail`, `pq_key_source`, `pq_pin_required`, and the `pq_verified` property). They
   are excluded from equality, so existing comparisons still hold.
3. **Hostile ledgers are rejections.** A presented or fetched ledger the gate cannot
   process (a receipt that is not an object, an `issued_at` that cannot be ordered, a
   value JCS cannot encode) and an `is_valid` that raises now give `malformed` instead of
   an exception. An exception from your `fetch` still reaches you.
4. **Bounds before decoding.** An `issuer` longer than 64 characters, or a
   `proof.proofValue` longer than 256, is rejected without being decoded, whether or not
   the credential carries the post-quantum member. No credential this package can issue
   comes near either bound.
5. **The trusted-issuer check comes before the post-quantum check** at both gates, so a
   credential that fails both now reports `untrusted_issuer`.
6. **A pin is a commitment.** Once you pin an issuer's ML-DSA key, its credentials
   without the post-quantum member are rejected under `auto` too. Credentials live for
   weeks, so pin an issuer only once it issues hybrid credentials.

## Upgrading from 0.2.x to 0.3.0

0.3.0 is a **breaking** release of the gate API (SemVer minor while the package is
pre-1.0). The credential wire shape (`parc/0.1`) is unchanged except that `id` is now
always present.

1. **`presenter_did` is a required keyword** on both `admit(...)` and
   `admit_over_published_ledger(...)`. Pass the did your chapter has *authenticated* for
   the agent presenting the credential. The gate rejects `presenter_mismatch` unless it
   equals `credentialSubject.id`. Do **not** pass `vc["credentialSubject"]["id"]` — that
   re-opens the replay hole the parameter closes.

   ```python
   # 0.2.x
   admit(vc, policy=policy, ledger=ledger, is_valid=is_valid, now=now)
   # 0.3.0
   admit(vc, policy=policy, presenter_did=session_did, ledger=ledger, is_valid=is_valid)
   ```

2. **`now` defaults to the real clock.** In 0.2.x omitting `now` skipped the validity
   window entirely; expired credentials were admitted. Code that relied on that (tests
   with fixed-date fixtures, mostly) must inject `now` as an RFC 3339 string *with an
   offset* or an offset-aware `datetime`. Naive values are rejected as `malformed`.
3. **Credentials without `id` are rejected** (`missing_id`); `build_reputation_credential`
   now always emits one (`urn:uuid:…` when `credential_id` is omitted). Re-mint any
   id-less credentials in circulation.
4. **Inline ledgers must be the subject's own**: every receipt's `issuer_did` must equal
   `credentialSubject.id` (`ledger_subject_mismatch`). Pointer-mode community ledgers are
   multi-issuer by design and are not subject to this rule.
5. **`max_ledger_receipts` now applies inline too** (`ledger_too_large`, before any
   hashing). If you set it for pointer mode, it now also bounds presented ledgers.
6. **Validity bounds must be RFC 3339 instants with an offset**, both at mint time
   (`ValueError`) and at the gate (`malformed`). A credential missing `validUntil` is no
   longer "unbounded"; it is refused.
7. **New `AdmissionResult.warnings`** — currently `["anchor_check_disabled"]` whenever
   `required_anchors` is empty. Log it; alert on it in production.
8. Requires **sm-arp ≥ 0.6.1** (canonical bytes exclude `evidence.witness_signatures`, so
   a real receipt stays verifiable after a counterparty co-signs it; a small-order or
   non-canonical counterparty key cannot corroborate a receipt; and it carries the
   `sm-rep/0.3` scorer).

See [`examples/mint_and_admit.py`](./examples/mint_and_admit.py) for a runnable end-to-end
demo (honest corroborated agent admitted; wash-trade agent rejected).

## Reference fixtures

The behavioural suite under `tests/` builds ledgers + credentials with deterministic test
keys and exercises every admission outcome. The suite IS the spec (see
[`GOVERNANCE.md`](./GOVERNANCE.md)); placeholder keys are test-only.

## Documentation

- [Portable Evidence, Local Trust](https://datatracker.ietf.org/doc/draft-chandra-portable-evidence-local-trust/) — IETF Internet-Draft on verifying a presented credential and applying the receiving network’s admission policy.
- [`docs/WALKTHROUGH.md`](./docs/WALKTHROUGH.md) — illustrated tour of the viewer + the mechanisms.
- [`SPEC.md`](./SPEC.md) — normative credential + admission profile (working draft).
- [`WHITEPAPER.md`](./WHITEPAPER.md) — design rationale.
- [`THREATMODEL.md`](./THREATMODEL.md) — what the gate does and does **not** defend.
- [`GLOSSARY.md`](./GLOSSARY.md) — every acronym (ARP, VRP, PARC, DAT, …) expanded.

## Related packages

| Package | Role |
| --- | --- |
| [`sm-arp`](https://github.com/Sharathvc23/sm-arp) | Agency Receipts + the VRP core (`sm_arp.vrp`) PARC composes |
| [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) | the signed-badge / signing infrastructure pattern |

## License

[MIT](./LICENSE)

---

Built at [labs.stellarminds.ai](https://labs.stellarminds.ai).

*First published: 2026-06-07 | Last modified: 2026-12-06*

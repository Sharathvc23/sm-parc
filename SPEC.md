# PARC — Portable Agent Reputation Credential — Working Draft

**Version (wire):** `parc/0.1`
**Status:** Working Draft. Reviewable, not yet frozen.
**Last updated:** 2026-12-08 (0.5.0: scoring methods get new names in two phases, §2.1)

> **Source of truth.** When a runtime disagrees with this specification, the
> runtime is wrong by definition. Behaviour changes require a PR to this document
> plus updates to the suite and every reference implementation. Conformance is
> verified mechanically by the test suite.

> **Conformance language.** Normative requirements use RFC 2119 keywords
> (**MUST**, **SHOULD**, **MAY**). All other text is non-normative.

---

## 1. Scope and non-goals

### 1.1 Scope
This profile defines (a) the **ReputationCredential** — a W3C Verifiable Credential
whose `credentialSubject` is a Verifiable Receipts Profile (VRP) facet — and (b) the
**admission gate** that consumes it: how a verifier decides to admit or reject an
agent from a reputation credential it can verify without trusting the issuer's
server.

### 1.2 Non-goals
The receipt format (Agency Receipt Protocol, ARP), the ledger commitment + scoring (VRP / `sm_arp.vrp`,
including the `nanda-rep/0.2` corroboration + collusion-severing maths), the
auditor *runtime* that computes attestations, revocation transport, and selective
disclosure are out of scope. PARC composes the first two and verifies the third.

### 1.3 Audiences
| Audience | Read |
| --- | --- |
| Issuers (chapters, auditors) | §3 Credential |
| Verifiers (admitting chapters) | §4 Admission |
| Both, for post-quantum signatures | §3.4 |

## 2. Relationship to other specifications
- **W3C Verifiable Credentials 2.0** — the credential envelope (`@context`, `type`,
  `issuer`, `validFrom`/`validUntil`, `credentialSubject`, `proof`).
- **VRP / `sm_arp.vrp`** — `behavioral_merkle_root`, the `nanda-rep/0.2` scoring
  method (corroboration-gated + collusion-severed) and its `corroboration_rate`, the
  Receipts Ledger that the credential commits to and the gate recomputes.
- **ARP** — the receipt primitive the ledger is built from. `nanda-rep/0.2` requires
  receipts corroborated by a distinct counterparty (`evidence.witness_signatures`).

Acronyms (ARP, VRP, PARC, DAT, VC, DID, JCS, SCC) are expanded in
[`GLOSSARY.md`](./GLOSSARY.md).

### 2.1 Scoring method names (two-phase rename, from sm-parc 0.5.0)

Each scoring method has an old name and a new name. The maths is the same under both.

| Old name (deprecated) | New name |
| --- | --- |
| `nanda-rep/0.1` | `sm-rep/0.1` |
| `nanda-rep/0.2` | `sm-rep/0.2` |

- **Phase 1 (0.5.x).** An issuer writes the old name by default: a credential copies
  its ledger's `scoring_method` as written. An issuer MUST NOT build a credential over
  a ledger that has no `scoring_method`: sm-arp scores such a ledger with the 0.1
  formula, so no method label would be true (the reference issuer raises
  `ValueError`). `policy.required_scoring_method` defaults to `nanda-rep/0.2`. An
  issuer MAY opt in to the new name (`build_reputation_credential(...,
  scoring_method="sm-rep/0.2")`, or a ledger that already carries it).
- **Phase 2 (0.6.0).** The new names become the default for writing.
- **Verifying.** A verifier MUST treat each old name exactly as its new name, in the
  credential and in `policy.required_scoring_method` (§4 step 9). Only these four
  strings, and `sm-rep/0.3` (below), are scoring methods: any other string, including one that differs only in
  case or spacing, MUST be rejected, even when the policy names the same string.
- A value already in a credential is never rewritten: the issuer's proof covers it,
  so a credential issued under an old name keeps verifying byte for byte.
- sm-parc 0.4.x gates know only `nanda-rep/0.2` and reject every `sm-rep/0.2`
  credential (`scoring_method_unsupported`). Upgrade every gate before any issuer
  writes the new name.

#### `sm-rep/0.3` (from sm-parc 0.5.1): an interaction recorded by both agents counts once

A third method, defined after the rename, has one name: `sm-rep/0.3`. It is
`sm-rep/0.2` with two more rules (sm-arp's co-signing companion, §5):

1. A receipt earns weight only in the ledger of its own issuer or principal.
2. A receipt that carries the counterpart link
   (`extensions["stellarminds.ai.counterpart"]`, at all, whatever its value) earns
   nothing and adds no edge to the collusion graph. When two agents each record one
   interaction, the second receipt is such a counterpart. Under `sm-rep/0.2` both
   receipts earn, and the two edges make an honest pair look like two agents vouching
   for each other.

`corroboration_rate` under 0.3 is the share of the receipts that could earn (valid, the
subject's, not a counterpart) that do. `validity_rate` is unchanged.

- **Opt-in on both sides.** No issuer writes it by default: a credential carries it
  only when its ledger was scored with it. No gate admits on it by default: a policy
  names it in `required_scoring_method`, or lists it in `additional_scoring_methods`
  to admit on it next to the required method while issuers move.
- **Recomputed by its own rules.** A verifier MUST recompute a credential with the
  rules of the method the credential names (§4 step 16). A score computed with the 0.2
  rules and labelled 0.3, or the reverse, MUST be rejected (`score_mismatch`).
- **Not the same method as 0.2.** `sm-rep/0.3` matches only itself in step 9. Its score
  is not always the lower one: an honest pair that 0.2 severs as a mutual pair keeps
  the original's weight under 0.3.
- **Inline mode only.** The method scores a ledger for its one subject. A community
  ledger has many issuers and no such subject, so there is no ledger-wide 0.3 score. An
  issuer MUST NOT mint a pointer credential (§3.1) that names it, and a pointer-mode
  gate MUST reject one (`scoring_method_unsupported`) before fetching anything. A
  community ledger scored with 0.2 SHOULD NOT include counterpart receipts.
- sm-parc 0.5.0 and earlier reject every `sm-rep/0.3` credential
  (`scoring_method_unsupported`). Upgrade every gate before any issuer writes it.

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

## 3. The ReputationCredential

A `type: ["VerifiableCredential", "ReputationCredential"]` VC. The credential MUST
carry an `id` (a non-empty string; issuers SHOULD use `urn:uuid:<uuid4>`) — revocation is
keyed on it, and a verifier MUST reject a credential without one (`missing_id`) rather
than admit something it could never revoke. `validFrom` and `validUntil` MUST both be
present and MUST be RFC 3339 `date-time` strings carrying an offset (`Z` or `±hh:mm`);
an issuer MUST NOT mint an offset-less or missing bound, and a verifier MUST reject one
(`malformed`). The `credentialSubject` MUST carry: `id`, `behavioral_merkle_root`,
`scoring_method` (`"nanda-rep/0.2"`, or its new name `"sm-rep/0.2"`; §2.1), `reputation_score`, `validity_rate`,
`corroboration_rate`, `receipt_count`, `as_of`. The three rates/scores MUST be finite
JSON numbers (a verifier MUST reject any other type as `malformed`; JCS cannot encode
NaN/Infinity, so such a credential cannot carry a verifying proof either). The `reputation_score` is the corroborated, collusion-
resistant `nanda-rep/0.2` score: only ARP-valid, counterparty-corroborated, non-
severed receipts contribute; an un-corroborated or wash-traded receipt earns zero
(it still counts toward `validity_rate`). `corroboration_rate` is the share of
ARP-valid receipts that are corroborated and not severed.

`credentialSubject.id` is the **acting agent** — the `issuer_did` of the receipts the
ledger commits to (the identity that signed the actions), NOT the `principal_did` (the
human on whose behalf it acted). Reputation is "how reliably has this agent acted", so
the ledger MUST be built from receipts whose `issuer_did` equals the subject, and
`ledger.subject` MUST equal `credentialSubject.id`. (For a sovereign agent that is its
own principal, `issuer_did == principal_did` and the distinction collapses.)

`issuer` is the originating chapter (self-attested) or a credentialed auditor. The `proof` is `Ed25519Signature2020`: an Ed25519 signature,
base64 in `proof.proofValue`, over the RFC 8785 (JCS) canonical bytes of the VC with
`proof` removed — the same canonical signing path as ARP/DAT. A verifier MUST verify
the proof under the `issuer` did:key. It MUST refuse an issuer key that encodes a point
of small order (one of the 14 encodings of the eight points of order 1, 2, 4 or 8) or
whose y-coordinate is not below 2^255 − 19 (RFC 8032 §5.1.3): one constant signature
verifies every message under a small-order key. `proofValue` MUST be canonical base64
(padded, no characters outside the alphabet). Integers in the credential MUST lie within
±(2^53 − 1) (RFC 8785 §3.2.2.3, I-JSON); a value outside cannot be canonicalized, so
such a credential cannot be signed or verified.

### 3.1 Inline vs pointer mode

The OPTIONAL `credentialSubject.ledger_uri` field discriminates two admission modes,
and a verifier MUST pair the credential with the matching gate:

- **Inline** (no `ledger_uri`): the subject presents the ledger's own receipts; the
  gate recomputes them and thresholds the per-subject `reputation_score`. Verified by
  `admit`.
- **Pointer** (`ledger_uri` present): the facet's `reputation_score` is the
  **ledger-wide** score of a published *community* ledger, and the gate fetches that
  ledger and DERIVES the subject's collusion-severed score over the full graph. Verified
  by `admit_over_published_ledger`.

A verifier MUST NOT admit a pointer credential through the inline gate: its
`reputation_score` is the community total, so thresholding it would re-admit a severed
ring member. `admit` rejects a credential carrying `ledger_uri` (`wrong_mode`), and
`admit_over_published_ledger` rejects one lacking it (`wrong_mode`).

### 3.2 Selective disclosure

As a ledger grows, a holder need not present every receipt. A holder MAY reveal a
subset of receipts, each accompanied by a **Merkle inclusion proof** against the
credential's signed `behavioral_merkle_root` (`inclusion_proof` / `verify_inclusion`).
The proof uses the SAME leaf and tree construction as the root (leaves =
`SHA-256(JCS(receipt))` sorted by `issued_at` then `receipt_id`; node =
`SHA-256(left || right)`; an odd node is duplicated). A verifier confirms each revealed
receipt is committed **without** the rest of the ledger.

This is a property of the **transactions** layer, NOT the score. The
`reputation_score` is an aggregate over the *whole* committed graph — collusion
severance requires every edge — so it is taken as the issuer's signed value (or
re-derived in pointer mode), never recomputed from a revealed subset. A verifier MUST
NOT treat a disclosed subset as grounds to recompute or adjust the score. The two are
separate disclosures: the signed aggregate proves *how reputable*, the inclusion proofs
prove *which transactions happened*.

### 3.3 Policy safeguards (both modes)

Both gates carry two policy controls. They are optional in the type system so that the
library stays usable in tests and demos; **a production verifier MUST set both**:

- **Required anchors** (`policy.required_anchors`) — a local allowlist of known-honest
  dids. A ledger that VERIFIABLY involves none of them (issued by an anchor, or carrying
  an anchor's verifying co-signature) MUST be rejected (`anchor_absent`). This is the
  sybil defence: dids are free to mint, so a recomputable corroborated score alone proves
  arithmetic, not honesty — **with no anchors, three fresh dids can forge a
  recompute-clean, bar-clearing credential** (self-issued receipts co-signed by throwaway
  counterparties). An empty set disables the check; the gate MUST then report it on every
  result as `warnings: ["anchor_check_disabled"]` (it MUST NOT alter the decision or the
  scores). The anchor rule is still only a *stopgap* for the curated-ledger residual: it
  defeats a ledger with no honest anchor at all, but NOT one that wires a single real
  edge to an anchor. See [`THREATMODEL.md`](./THREATMODEL.md).
- **Execution budget** (`policy.max_ledger_receipts`) — hashing and collusion severance
  run over the whole presented/fetched graph, so a verifier MUST be able to bound it. A
  ledger exceeding the cap MUST be rejected (`ledger_too_large`) BEFORE any per-receipt
  work in BOTH modes (since 0.3.0 the inline gate enforces it too), keeping the gate a
  deterministic pure function within safe execution limits.

### 3.4 Post-quantum signatures (optional, since 0.4.0)

A credential MAY carry one or more ML-DSA (FIPS 204) signatures next to its Ed25519
`proof`. Ed25519 is not removed and the issuer stays an Ed25519 `did:key`. The format
is the hybrid profile `sm-signing/hybrid/v1`, implemented by the `sm-signing` package
(the optional `pq` extra: `pip install 'sm-parc[pq]'`). A credential without the
member below is exactly a 0.3.0 credential, and an issuer that passes no post-quantum
signer produces byte-identical output.

**Wire layout.** The container is a top-level member of the credential:

```json
"stellarminds.ai.hybrid_signatures": {
  "v": 1,
  "signatures": [
    {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
  ]
}
```

- `v` MUST be the integer `1`; `signatures` MUST hold 1 to 8 entries, no two naming the
  same key.
- `alg` MUST be `ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`; `ml-dsa-65` is RECOMMENDED. Any
  other value is an unknown algorithm.
- `kid` is `"sha256:"` + the lowercase hex SHA-256 of the raw ML-DSA public key.
- `sig` is the raw ML-DSA signature, standard base64 with padding.
- `pub` is OPTIONAL: multibase (base58btc) of the multicodec (`0x1210` / `0x1211` /
  `0x1212`) followed by the raw public key. Without it a verifier needs a key resolver
  or a pin. With it an ML-DSA-65 credential is about 8.2 KB of compact JSON; without
  it, about 5.5 KB; a credential without the container, about 0.9 KB.

**Why this member.** PARC defines no extension object. The member cannot go inside
`proof`, because `proof` is excluded from the bytes the Ed25519 signature covers, and
it does not belong in `credentialSubject`, which carries claims about the subject. A
top-level member is inside the signed bytes. The released 0.3.0 verifier ignores an
unknown top-level member and covers it with the Ed25519 signature (measured against
the published 0.3.0 wheel), so a hybrid credential verifies there on its Ed25519
proof alone, and removing the container breaks that proof.

**Plain JSON, not JSON-LD.** The container is a plain-JSON member. It is not a term
of any JSON-LD context: neither the W3C VC 2.0 context nor the PARC context defines
it, and the PARC context URL in `@context` does not currently resolve. A JSON-LD
processor therefore drops the member on expansion or compaction, and a credential
that has been through such a processor no longer carries the container, so its
Ed25519 proof no longer verifies. Both signatures are computed over the RFC 8785
(JCS) bytes of the credential as a plain JSON object (§3), never over an expanded,
compacted or RDF-canonicalized form. Verifiers and intermediaries MUST handle a PARC
credential as plain JSON and MUST NOT check its proof with a verifier that
canonicalizes the RDF graph, although `proof.type` reads `Ed25519Signature2020`:
such a verifier rejects every PARC credential, with or without the container. The
wire format is unchanged by this note.

**Signing order (nested).**

1. Build the credential without `proof`, with the container whose entries hold `alg`,
   `kid` (and `pub`) but no `sig`.
2. Let `C` be the RFC 8785 (JCS) bytes of that credential, with every entry's `sig`
   absent. The ML-DSA signing input is the 20 ASCII bytes `sm-signing/hybrid/v1`, one
   `0x00` byte, then `C` (empty ML-DSA context string).
3. Fill each entry's `sig`.
4. Compute the Ed25519 `proof` exactly as in §3, over the JCS bytes of the credential
   without `proof`. It now covers the whole container, `sig` values included.

The ML-DSA signature therefore covers `issuer`, `id`, the validity window and the
whole `credentialSubject`. As before, nothing covers `proof.type` or
`proof.verificationMethod`.

**Verification.** The Ed25519 proof is verified first, under every policy; its
failure is stage `signature`. The verifier then applies its post-quantum policy; a
rejection there is stage `pq_signature`. The policy is the verifier's choice, never
the credential's, and an unknown policy name is an error.

- `classical` — the container is ignored (0.3.0 behaviour).
- `auto` (default) — a container that can be checked (the extra is installed and a
  key is available) MUST verify: a wrong signature, a `kid` that is not the SHA-256 of
  the key, an unknown `alg` or a malformed container rejects. A container that cannot
  be checked (no extra, no key) is accepted on the Ed25519 proof, and the result says
  the post-quantum signature was NOT checked and why.
- `pq-required` — a container MUST be present and at least one entry MUST verify under
  a key the verifier trusts for this issuer (from its key resolver, or pinned for the
  issuer); no entry may fail. A missing container, a missing extra, a missing key and
  a key that only the credential's own `pub` vouches for all reject. A verifier MAY
  opt in to counting the in-credential key (`pq_trust_inline_pub`); that is trust on
  first use.

**Keys are trusted per issuer.** The key resolver is called as
`pq_key_resolver(issuer, alg, kid)`, where `issuer` is the credential's `issuer`, the
`did:key` whose Ed25519 key verified the proof. A resolver MUST answer only with a key
it holds for that issuer. A resolver that holds keys for the issuer but not the named
`kid` SHOULD return the issuer's key, so the entry fails `kid-mismatch`. The resolver
is consulted for every entry and its key wins over `pub` (a different `pub` fails as
`key-conflict`). A binding store is read under the same `issuer`; a pin for the issuer
makes `auto` as strict as `pq-required` for that issuer.

- **The issuer is spelled one way.** When a resolver or a binding store is given, the
  `issuer` MUST be the canonical spelling of an Ed25519 `did:key` (the one string the
  key encodes to); any other spelling, such as one with trailing whitespace that
  base58 decoding ignores, is rejected (`invalid-subject`) before the resolver or the
  store is consulted. Without either, the 0.3.0 verdict is kept; the admission gates
  match `trusted_issuers` exactly, so such a spelling is not trusted there.
- **An unknown key is not an inline key.** When a resolver is given and returns
  nothing for an entry, a signature that verifies only under the entry's own `pub` is
  not trusted: under `auto` it is reported `not-checked` / `key-untrusted` (the
  credential is still accepted on its Ed25519 proof, unless the issuer is pinned);
  under `pq-required` it rejects. Without a resolver, `auto` counts such a signature
  as `verified` with `pq_key_source = inline`, which means "some ML-DSA key signed
  this", not "the issuer's key did". `pq_trust_inline_pub` makes the in-credential key
  count in both cases. `pq_verified` is `True` only for a key from the resolver or a
  pin; for an inline-only key it is `None`, while `pq_status` still says `verified`.
- **Trust on first use needs a resolver that can say "enrolled".** Trust on first use
  applies only to an issuer the verifier has no key for and no pin. A resolver that
  returns nothing for an enrolled issuer's unknown `kid` cannot be told apart from one
  that has never heard of the issuer, and the opt-in would then let the credential's
  own `pub` stand in for the enrolled key (accepted, counted under `pq-required`,
  pinned with `pq_pin_new`). So `pq_trust_inline_pub=True` together with a resolver is
  honoured only when the resolver is marked issuer-aware: its attribute
  `__sm_pq_issuer_aware__` is `True`. `pq_issuer_key_resolver(trusted)` builds one from
  `{issuer: [multibase ML-DSA public key, ...]}`; for a listed issuer and a `kid` it
  does not hold it answers with one of that issuer's keys (the entry fails
  `kid-mismatch`), never nothing. A caller may set the attribute on a resolver of
  their own that follows the same rule. Any other resolver combined with the opt-in
  raises `ValueError` at call time. The opt-in without a resolver is unchanged.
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
- **Pinning (`pq_pin_new`).** Verification never writes a pin unless asked. When
  asked, it writes one only (a) after the whole verification has accepted the
  credential (for the admission gate: only when the agent is admitted), (b) when the
  issuer has no pin yet, and (c) when every entry verified under a key the verifier
  already vouches for: one its resolver returned. A key that only the credential's own
  `pub` vouches for is NEVER pinned, under `auto` or `pq-required`, unless the
  verifier also passes `pq_trust_inline_pub`. With that opt-in, `pq_pin_new` is trust
  on first use: the first accepted credential's own key is pinned, whoever made it,
  and is reported as `pinned` from then on. Without the rule, anyone holding an
  issuer's Ed25519 key could pin an ML-DSA key of their own and lock the real issuer
  out of that verifier.
- **The validity window.** `verify_credential` checks signatures, not the validity
  window, revocation or trusted issuers. With `pq_pin_new` it writes a pin only when
  the credential is inside its validity window at `now` (the verifier's clock unless
  injected), so an expired credential carrying an issuer's previous key pins nothing.
  The admission gates check all of these before any pin; verifiers SHOULD enrol keys
  through a gate.
- **Rotation.** A pin is never replaced or removed by verification. When an issuer
  rotates its ML-DSA key, the verifier's operator updates or removes the pin in the
  store; until then the issuer's credentials signed with the new key are rejected
  (`binding-mismatch`) at that verifier, and so are its credentials without the
  container (a pin makes `auto` strict).
- **Store failures.** A binding store that raises when read or written is a rejection
  (stage `pq_signature`, reason `store-error`), under every policy except `classical`
  and also for a credential without the container, because the store is consulted
  for the issuer's pin. A verifier MUST NOT treat an unreadable store as "no pin".

**Result.** A verifier reports, separately from the decision: whether the Ed25519
proof verified, whether a container is present, the post-quantum status (`verified`,
`failed`, `not-checked`), the reason, and where the key came from (`resolver`,
`pinned`, `inline`). `not-checked` MUST NOT be reported as verified. Both admission
gates carry these on every result (`pq_present`, `pq_status`, `pq_reason`,
`pq_key_source`, `pq_pin_required`).

**Scope.** The policy applies to every check of the credential's own signature, in
both admission modes. The receipts inside a ledger are separate signed objects,
verified by the caller's `is_valid`; PARC does not pass its post-quantum policy into
that predicate, and a verifier that wants post-quantum checks on receipts configures
its receipt verifier itself.

**What each policy gives, and the limits.**

- Under `auto`, an attacker who can forge the Ed25519 signature can remove the
  container and re-sign, or replace it with a container for a key of their own; the
  result then says `pq_present = false`, or `pq_status = verified` with
  `pq_key_source = inline` (`not-checked` / `key-untrusted` when a resolver is given).
  Only `pq-required` with a resolver or a pin resists that attacker. `pq_pin_new`
  under `auto` does not pin that attacker's key unless `pq_trust_inline_pub` is set.
- Without the extra, a wrong but well-formed ML-DSA signature cannot be told from a
  right one: `auto` accepts it as not checked; `pq-required` rejects.
- A 0.3.0 verifier accepts every hybrid credential whose Ed25519 proof verifies,
  including one whose ML-DSA signature was altered by the Ed25519 key holder. It
  offers Ed25519 security only.
- **Key binding.** Once Ed25519 is breakable, a binding between an issuer's Ed25519
  identity and an ML-DSA key is only as good as the record of it made BEFORE that
  point. Such an attacker can produce a credential, or a key-binding object, binding
  any ML-DSA key to any Ed25519 identity. Verifiers SHOULD therefore pin or log each
  issuer's ML-DSA key early (a resolver fed from that record, or a binding store), and
  MUST NOT treat a timestamp inside an object as that record.

Stored vectors: `vectors/parc/0.1-pq-signatures/` (ten credentials, each with the
expected verdict under six verifier configurations and under the released 0.3.0) and
`vectors/parc/0.1/legacy-01-inline.json` (a credential without the container whose
bytes a 0.4.0 issuer reproduces exactly, as does a 0.5.0 issuer with its defaults).
These carry `nanda-rep/0.2` and are pinned: their bytes do not change. The same
vectors with the new name `sm-rep/0.2` (§2.1) are in
`vectors/parc/0.1-pq-signatures-sm-rep/` and `vectors/parc/0.1/sm-rep-01-inline.json`,
and every verdict is the same.

## 4. The admission gate

Given a credential `vc`, the did `presenter_did` the verifier has **authenticated** for
the agent presenting it (see §4.6), the agent's presented Receipts `ledger`, an
`is_valid` receipt predicate (normally the ARP verifier), an `AdmissionPolicy`, and the
evaluation instant `now` (defaulting to the verifier's UTC wall clock; injectable for
tests), a verifier MUST evaluate, in order, rejecting at the first failure:

1. **signature** — the VC proof MUST verify under `issuer`.
2. **untrusted_issuer** — `issuer` MUST be in `policy.trusted_issuers` (a chapter
   **or** an auditor did — see §4.5).
   **pq_signature** — the credential's post-quantum container MUST be acceptable under
   the verifier's post-quantum policy (§3.4; default `auto`, under which a credential
   without a container passes). It is evaluated after the issuer check, so the key
   resolver and the binding store are never consulted about an untrusted issuer.
   (Before 0.4.0 there was no post-quantum step; the order changes only which stage
   a credential that fails both reports.)
3. **missing_id** — `vc.id` MUST be a non-empty string (§3).
4. **revoked** — `vc.id` MUST NOT be in `policy.revocation`.
5. **malformed** — `now`, `validFrom` and `validUntil` MUST each parse as an RFC 3339
   instant with an offset; `credentialSubject` MUST be an object whose `id` is a
   non-empty string; `reputation_score` / `validity_rate` / `corroboration_rate`, when
   present, MUST be finite numbers. The verifier MUST NOT raise on any of these — a
   malformed credential is a rejection, not a crash.
6. **not_yet_valid** — the instant `now` MUST NOT be before the instant `validFrom`.
7. **stale** — the instant `now` MUST NOT be after the instant `validUntil`. Steps 6–7
   compare *instants*, never strings: `2026-07-06T20:00:00-05:00` is after
   `2026-07-07T00:00:00Z` although it sorts before it. They are NOT optional — a
   verifier MUST NOT skip the window when the caller supplies no clock.
8. **presenter_mismatch** — `credentialSubject.id` MUST equal `presenter_did` (§4.6).
9. **scoring_method_unsupported** — `credentialSubject.scoring_method` MUST name the
   same method as `policy.required_scoring_method` (default `"nanda-rep/0.2"`) or as
   one of `policy.additional_scoring_methods` (default: none), either
   name of a method counting as that method and no other string counting at all
   (§2.1). A pointer-mode gate MUST also reject `sm-rep/0.3` here. A credential whose
   facet is the un-corroborated `nanda-rep/0.1` score is rejected here — the gate
   refuses to admit on a score with no collusion resistance (`corroboration_required`).
10. **wrong_mode** — an inline gate MUST refuse a credential carrying `ledger_uri`, and
    vice-versa (§3.1).
11. **ledger_too_large** — when `policy.max_ledger_receipts` is set, the presented (or
    fetched) ledger MUST NOT exceed it; checked BEFORE any per-receipt work (§3.3).
12. **count_mismatch** — when `policy.require_recomputation` (default true), the
    credential's signed `credentialSubject.receipt_count` MUST equal the number of
    receipts in the presented `ledger` (a presenter MUST NOT withhold receipts to move
    the recomputed scores).
13. **ledger_subject_mismatch** (inline mode) — every presented receipt's `issuer_did`
    MUST equal `credentialSubject.id`. An inline ledger is the subject's OWN history;
    without this rule an issuer-signed ledger earned by agent Y, labelled with subject
    X, recomputes perfectly and admits X on Y's reputation. Pointer-mode community
    ledgers are multi-issuer by construction and are bound to the subject by step 16
    instead (only the subject's own receipts are scored).
14. **root_mismatch** — the `ledger` MUST be inline-recomputable and
    `behavioral_merkle_root(ledger.receipts)` MUST equal the credential's root.
15. **anchor_absent** — when `policy.required_anchors` is non-empty, some receipt MUST
    verifiably involve an anchor (§3.3). When it is empty the result MUST carry the
    `anchor_check_disabled` warning.
16. **score_mismatch** — the recomputed `reputation_score`,
    `validity_rate`, and `corroboration_rate` MUST equal the credential's (within
    `policy.score_tolerance`). They are recomputed with the rules of the method the
    credential names: `nanda-rep/0.2` (either name), or `sm-rep/0.3` with
    `credentialSubject.id` as the subject (§2.1). In pointer mode the ledger-wide score is recomputed and
    the subject's collusion-severed score is then DERIVED over the full graph.
17. **below_threshold** — `reputation_score` ≥ `policy.min_reputation_score` and
    `validity_rate` ≥ `policy.min_validity_rate`. A wash-trading ring's severed
    `nanda-rep/0.2` score is ~0, so it fails here even on a self-consistent credential.

Every result — admitted or rejected — carries `warnings`, a list of the policy
defences left disabled (today: `anchor_check_disabled`). Warnings MUST NOT change the
decision. Every result also carries the post-quantum report of §3.4.

A presented or fetched ledger that the verifier cannot process (a receipt that is not
an object, values that cannot be ordered or canonicalized) MUST be rejected
(`malformed`); the gate MUST NOT raise on it. So MUST a ledger that lists the same
receipt (the same `issuer_did` and `receipt_id`) more than once, checked right after
step 12, in both modes: the Merkle root duplicates the last node of an odd level, so
a ledger with its last receipt repeated has the same root as the ledger without it,
and the repeat would add its weight to the recomputed score again. A binding store that raises is a
rejection too (`pq_signature`, reason `store-error`; §3.4). An error from the caller's
`fetch` is a transport failure and is not converted; it is the only exception the
gate lets through.

A verifier SHOULD keep `require_recomputation` true: recomputation is what lets it
trust the *signature + its own math* rather than the issuer's server, and is what
defeats a signed-but-inflated score. Binding admission to `nanda-rep/0.2` (steps 6
and 9) is what defeats a collusion ring: the same recomputation that catches inflation
also severs self-dealt corroboration.

### 4.5 Bootstrapping `trusted_issuers`

`policy.trusted_issuers` is the set of issuer did:keys an admitting chapter accepts
(chapters and/or auditors). It is bootstrapped from **sm-conformance badges**: a
runtime that passes conformance publishes a signed sm-conformance badge binding its
did:key to a passing result. An admitting chapter SHOULD populate `trusted_issuers`
with the dids of issuers that hold a valid, current sm-conformance badge — verifying
the badge's signature and freshness — optionally narrowed by a manual allowlist or
widened by a federation roster. An auditor is trusted the same way: its did MUST carry
a valid badge for its auditor conformance profile. This keeps the trust root
mechanical (a signed badge anyone can check) rather than a declarative allowlist.

### 4.6 Presenter binding

A credential and its ledger are public bytes: nothing in them is secret, and nothing in
the envelope says who is holding them. A gate that checks only the issuer's signature
therefore admits *anyone* who obtained a copy. The verifier MUST bind admission to the
agent it is actually talking to: `presenter_did` is the did the verifier has
**authenticated out-of-band** for the connecting agent — e.g. the `did:key` that signed
the admission request, or the mutually-authenticated session identity — and the gate
admits only when `credentialSubject.id == presenter_did`. A verifier MUST NOT derive
`presenter_did` from the credential or the ledger it is verifying; doing so re-opens the
replay hole this step closes. Authenticating the presenter (the channel, the request
signature) is the verifier's responsibility and out of scope here; PARC only guarantees
that whatever identity was authenticated is the one the credential is for.

## 5. Conformance
A conformant implementation passes the suite under `tests/`. The suite is the only
mechanical authority; every guarantee here has a happy-path test and every rejection
stage a hostile-path test.

## 6. Versioning
SemVer. A breaking change to the credential shape or the gate ordering bumps major;
additive optional fields bump minor; clarifications bump patch. While the package is
pre-1.0, breaking changes to the *gate API* (such as 0.3.0's required `presenter_did`)
bump minor and are called out in `CHANGELOG.md` with a migration section in the README.

## 7. References
- W3C Verifiable Credentials Data Model 2.0.
- RFC 8785 — JSON Canonicalization Scheme (JCS).
- FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA).
- NIST IR 8547 — Transition to Post-Quantum Cryptography Standards.
- sm-arp (ARP + VRP). sm-conformance (signing infrastructure).

---

Built at [labs.stellarminds.ai](https://labs.stellarminds.ai).

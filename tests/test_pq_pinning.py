"""Which keys may be trusted and pinned, and how the verifier fails when it cannot tell.

Regression tests for the independent review of the post-quantum work:

* a key that only the credential's own ``pub`` vouches for is never pinned unless
  the verifier opts in to trust on first use (``pq_trust_inline_pub=True``);
  otherwise whoever holds the issuer's Ed25519 key could pin an ML-DSA key of
  their own and lock the real issuer out;
* a resolver that holds no key for the issuer makes the inline key untrusted, not
  trusted by default;
* the resolver is only ever asked about the canonical spelling of the issuer;
* a binding store that raises is a rejection, never an exception;
* a credential outside its validity window pins nothing;
* at the gates, an untrusted issuer never reaches the resolver or the store.
"""

from __future__ import annotations

from typing import Any

import pytest

from sm_parc import (
    PQ_EXTENSION_KEY,
    AdmissionResult,
    admit,
    admit_over_published_ledger,
    pq_issuer_key_resolver,
    verify_credential,
)
from sm_parc.credential import _canonical_for
from sm_parc.pq import sign_container
from tests.pq_support import (
    ISSUER_A,
    ISSUER_A_SK,
    ISSUER_B,
    NOW,
    PQ_SEED_A,
    PQ_SEED_B,
    SUBJECT,
    always,
    credential,
    forge,
    kid_of,
    ledger,
    policy,
    pq_signer,
    pub_of,
    require_pq,
    resolver_for,
)

EVIL_SEED = b"\x07" * 32
LEDGER_URI = "https://ledger.example/community.json"


@pytest.fixture(autouse=True)
def _pq() -> None:
    require_pq()


def _store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def _admit(vc: dict[str, Any], **kw: Any) -> AdmissionResult:
    kw.setdefault("policy", policy())
    kw.setdefault("presenter_did", SUBJECT)
    kw.setdefault("ledger", ledger())
    kw.setdefault("is_valid", always)
    kw.setdefault("now", NOW)
    return admit(vc, **kw)


def _forged_with_attacker_key() -> dict[str, Any]:
    """Issuer A's credential after an attacker who holds A's Ed25519 key swapped in
    a container signed by their own ML-DSA key (``pub`` inline) and re-signed."""

    def swap(vc: dict[str, Any]) -> None:
        vc.pop(PQ_EXTENSION_KEY)
        vc[PQ_EXTENSION_KEY] = sign_container(
            pq_signer(EVIL_SEED), _canonical_for(vc), include_pub=True
        )

    return forge(credential(signer=pq_signer()), ISSUER_A_SK, swap)


def _nothing_for_anyone(issuer: str, alg: str, kid: str) -> bytes | None:
    return None


# ── M1: an inline-only key is never pinned by default ──────────────


def test_attacker_cannot_enrol_their_own_key_and_lock_the_issuer_out() -> None:
    """The four steps of the review, which locked the real issuer out before."""
    store = _store()
    forged = _forged_with_attacker_key()
    genuine = credential(signer=pq_signer())
    trusted_a = resolver_for((ISSUER_A, pq_signer()))

    # 1. pq-required with an empty store rejects the forged credential.
    first = verify_credential(forged, pq_policy="pq-required", pq_binding_store=store)
    assert not first.ok and first.pq_reason == "key-untrusted"

    # 2. auto + pq_pin_new, no trust_inline_pub: admitted on Ed25519 as before, but
    #    the attacker's key is NOT pinned, and the result says so.
    second = _admit(forged, pq_binding_store=store, pq_pin_new=True)
    assert second.ok and second.pq_key_source == "inline"
    assert store.get(ISSUER_A) is None
    assert "no pin was written" in second.pq_detail

    # 3. The forged credential is still rejected under pq-required with that store.
    third = verify_credential(forged, pq_policy="pq-required", pq_binding_store=store)
    assert not third.ok and third.pq_reason == "key-untrusted"
    assert third.pq_key_source != "pinned"

    # 4. The genuine issuer is not locked out, and a resolver-backed enrolment pins
    #    the real key.
    fourth = _admit(genuine, pq_policy="pq-required", pq_binding_store=store)
    assert not fourth.ok and fourth.pq_reason == "key-untrusted"  # no trusted key yet
    enrolled = _admit(
        genuine,
        pq_policy="pq-required",
        pq_binding_store=store,
        pq_key_resolver=trusted_a,
        pq_pin_new=True,
    )
    assert enrolled.ok and enrolled.pq_key_source == "resolver"
    assert store.get(ISSUER_A).kid == kid_of(pq_signer())
    assert _admit(genuine, pq_policy="pq-required", pq_binding_store=store).ok
    assert not _admit(forged, pq_policy="pq-required", pq_binding_store=store).ok


@pytest.mark.parametrize("pq_policy", ["auto", "pq-required"])
def test_verify_credential_never_pins_an_inline_only_key(pq_policy: str) -> None:
    store = _store()
    result = verify_credential(
        credential(signer=pq_signer()),
        pq_policy=pq_policy,
        pq_binding_store=store,
        pq_pin_new=True,
        now=NOW,
    )
    assert result.ok is (pq_policy == "auto")
    assert store.get(ISSUER_A) is None


def test_pointer_gate_never_pins_an_inline_only_key() -> None:
    store = _store()
    published = {LEDGER_URI: ledger()}
    result = admit_over_published_ledger(
        credential(signer=pq_signer(), ledger_uri=LEDGER_URI),
        policy=policy(),
        presenter_did=SUBJECT,
        fetch=published.__getitem__,
        is_valid=always,
        now=NOW,
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert result.ok and store.get(ISSUER_A) is None


def test_trust_inline_pub_is_explicit_trust_on_first_use() -> None:
    """With the opt-in the first credential's own key is pinned: whichever key that
    is, the attacker's included. That is what trust on first use means."""
    genuine_store, attacked_store = _store(), _store()
    ok = _admit(
        credential(signer=pq_signer()),
        pq_binding_store=genuine_store,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    assert ok.ok and genuine_store.get(ISSUER_A).kid == kid_of(pq_signer())
    first = _admit(
        _forged_with_attacker_key(),
        pq_binding_store=attacked_store,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    assert first.ok and attacked_store.get(ISSUER_A).kid == kid_of(pq_signer(EVIL_SEED))


# ── an unknown key is not an inline key ───────────────────────────


def test_resolver_with_no_key_for_the_issuer_makes_the_inline_key_untrusted() -> None:
    vc = credential(signer=pq_signer())
    auto = verify_credential(vc, pq_key_resolver=_nothing_for_anyone)
    assert auto.ok  # auto still accepts on the Ed25519 proof ...
    assert (auto.pq_status, auto.pq_reason, auto.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )  # ... but never reports the post-quantum signature as verified
    assert auto.pq_verified is None
    required = verify_credential(vc, pq_policy="pq-required", pq_key_resolver=_nothing_for_anyone)
    assert not required.ok and required.pq_reason == "key-untrusted"
    # The opt-in is refused with a resolver that is not marked issuer-aware: its None
    # cannot say whether the issuer is enrolled.
    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        verify_credential(vc, pq_key_resolver=_nothing_for_anyone, pq_trust_inline_pub=True)
    # An issuer-aware resolver that lists no key for the issuer leaves it to trust
    # on first use: counted, reported inline, never pq_verified.
    nobody = pq_issuer_key_resolver({ISSUER_B: [pub_of(pq_signer(PQ_SEED_B))]})
    opted_in = verify_credential(vc, pq_key_resolver=nobody, pq_trust_inline_pub=True)
    assert opted_in.ok and (opted_in.pq_status, opted_in.pq_key_source) == ("verified", "inline")
    assert opted_in.pq_verified is None


def test_resolver_that_knows_another_issuer_only_does_not_vouch_for_this_one() -> None:
    resolver = resolver_for((ISSUER_B, pq_signer(PQ_SEED_A)))
    store = _store()
    result = _admit(
        credential(signer=pq_signer()),
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert result.ok and (result.pq_status, result.pq_reason) == ("not-checked", "key-untrusted")
    assert store.get(ISSUER_A) is None


def test_one_trusted_entry_and_one_inline_entry() -> None:
    """The decision rests on the trusted entry; nothing is pinned, because not every
    entry verified under a key the verifier vouches for."""
    known, unknown = pq_signer(alg="ml-dsa-44"), pq_signer()
    vc = credential(signer=[known, unknown])
    resolver = resolver_for((ISSUER_A, known), exact=True)
    store = _store()
    result = verify_credential(
        vc, pq_key_resolver=resolver, pq_binding_store=store, pq_pin_new=True, now=NOW
    )
    assert result.ok and (result.pq_status, result.pq_key_source) == ("verified", "resolver")
    assert store.get(ISSUER_A) is None


def test_resolver_with_no_key_and_no_pub_is_still_key_unavailable() -> None:
    result = verify_credential(
        credential(signer=pq_signer(), include_pub=False), pq_key_resolver=_nothing_for_anyone
    )
    assert result.ok and result.pq_reason == "key-unavailable"


def test_wrong_inline_signature_still_rejects_with_a_resolver() -> None:
    from tests.pq_support import flip_pq_signature

    vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, flip_pq_signature)
    result = verify_credential(vc, pq_key_resolver=_nothing_for_anyone)
    assert not result.ok and result.pq_reason == "bad-signature"


# ── L1: the resolver only ever sees the canonical issuer ───────────


@pytest.mark.parametrize("suffix", [" ", "\n", "\t"])
@pytest.mark.parametrize("pq_policy", ["auto", "pq-required"])
def test_non_canonical_issuer_is_rejected_before_the_resolver(suffix: str, pq_policy: str) -> None:
    asked: list[str] = []

    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        asked.append(issuer)
        return None

    def respell(vc: dict[str, Any]) -> None:
        # The review's case: an Ed25519 forger respells the issuer and signs a
        # container with an ML-DSA key of their own.
        vc["issuer"] = ISSUER_A + suffix
        vc.pop(PQ_EXTENSION_KEY)
        vc[PQ_EXTENSION_KEY] = sign_container(
            pq_signer(EVIL_SEED), _canonical_for(vc), include_pub=True
        )

    vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, respell)
    result = verify_credential(vc, pq_policy=pq_policy, pq_key_resolver=resolver)
    assert result.classical_ok  # base58 decoding ignores the trailing whitespace
    assert not result.ok and (result.stage, result.pq_reason) == ("pq_signature", "invalid-subject")
    assert asked == []
    # With a store the spelling was already refused; without a resolver or store the
    # verdict is what it was (the gates still reject it: trusted_issuers is exact).
    assert verify_credential(vc, pq_binding_store=_store()).pq_reason == "invalid-subject"
    assert verify_credential(vc, pq_policy="classical").ok
    assert _admit(vc).stage == "untrusted_issuer"


# ── L2: a binding store that raises is a rejection ────────────────


class _BrokenStore:
    def __init__(self, *, get_fails: bool = True) -> None:
        self.get_fails = get_fails

    def get(self, subject: str) -> Any:
        if self.get_fails:
            raise OSError("store unavailable")
        return None

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        raise OSError("store unavailable")


@pytest.mark.parametrize("pq_policy", ["auto", "pq-required"])
@pytest.mark.parametrize("hybrid", [True, False], ids=["hybrid", "legacy"])
def test_store_read_failure_is_a_rejection(pq_policy: str, hybrid: bool) -> None:
    vc = credential(signer=pq_signer()) if hybrid else credential()
    result = _admit(vc, pq_policy=pq_policy, pq_binding_store=_BrokenStore())
    assert not result.ok and result.stage == "pq_signature"
    assert (result.pq_status, result.pq_reason) == ("failed", "store-error")
    assert "OSError" in result.pq_detail
    direct = verify_credential(vc, pq_policy=pq_policy, pq_binding_store=_BrokenStore())
    assert not direct.ok and direct.pq_reason == "store-error"


def test_store_write_failure_is_a_rejection() -> None:
    result = _admit(
        credential(signer=pq_signer()),
        pq_binding_store=_BrokenStore(get_fails=False),
        pq_key_resolver=resolver_for((ISSUER_A, pq_signer())),
        pq_pin_new=True,
    )
    assert not result.ok and result.stage == "pq_signature"
    assert result.pq_reason == "store-error" and "not written" in result.detail


# ── L3: no pin from a credential outside its validity window ───────


@pytest.mark.parametrize(
    ("now", "pins"),
    [
        ("2026-06-08T00:00:00Z", True),
        ("2027-01-01T00:00:00Z", False),  # expired
        ("2026-01-01T00:00:00Z", False),  # not yet valid
    ],
    ids=["inside", "expired", "not-yet-valid"],
)
def test_verify_credential_pins_only_inside_the_window(now: str, pins: bool) -> None:
    store = _store()
    result = verify_credential(
        credential(signer=pq_signer()),
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for((ISSUER_A, pq_signer())),
        now=now,
    )
    assert result.ok  # verify_credential still checks signatures only
    assert (store.get(ISSUER_A) is not None) is pins
    if not pins:
        assert "outside its validity window" in result.pq_detail


def test_expired_credential_with_an_old_key_does_not_lock_out_the_new_key() -> None:
    old_key, new_key = pq_signer(), pq_signer(b"\x02" * 32)
    resolver = resolver_for((ISSUER_A, old_key), (ISSUER_A, new_key), exact=True)
    store = _store()
    verify_credential(
        credential(signer=old_key),
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver,
        now="2027-01-01T00:00:00Z",
    )
    assert store.get(ISSUER_A) is None
    current = credential(signer=new_key, valid_until="2027-06-01T00:00:00Z")
    assert verify_credential(
        current, pq_binding_store=store, pq_key_resolver=resolver, now="2027-01-01T00:00:00Z"
    ).ok


@pytest.mark.parametrize("now", ["yesterday", "2026-06-08T00:00:00"])
def test_verify_credential_refuses_a_now_that_names_no_instant(now: str) -> None:
    with pytest.raises(ValueError, match="now"):
        verify_credential(credential(), now=now)


# ── L5: an untrusted issuer never reaches the resolver or the store ─


def test_untrusted_issuer_is_rejected_before_the_post_quantum_check() -> None:
    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        raise AssertionError("the resolver was asked about an untrusted issuer")

    store = _BrokenStore()  # would turn into store-error if it were read
    result = _admit(
        credential(signer=pq_signer()),
        policy=policy(trusted_issuers={ISSUER_B}),
        pq_policy="pq-required",
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert not result.ok and result.stage == "untrusted_issuer"
    assert (result.pq_status, result.pq_reason) == ("not-checked", "not-evaluated")
    assert result.pq_present


def test_bad_ed25519_proof_is_still_reported_first() -> None:
    vc = credential(signer=pq_signer())
    vc["proof"]["proofValue"] = "AA=="
    result = _admit(vc, policy=policy(trusted_issuers={ISSUER_B}))
    assert not result.ok and result.stage == "signature"

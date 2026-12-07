"""Trust on first use together with a key resolver (SPEC, post-quantum section).

``pq_trust_inline_pub=True`` lets a key that only the credential's own ``pub``
carries count for an issuer the verifier has no key for. A caller-written resolver
that answers ``None`` for an enrolled issuer's unknown ``kid`` cannot be told apart
from one that has never heard of the issuer, so the switch would let an attacker
who holds the issuer's Ed25519 key put their own ML-DSA key in place of the
enrolled one (accepted, counted under ``pq-required``, and pinned). The switch is
therefore honoured with a resolver only when the resolver is marked issuer-aware.
Needs the ``pq`` extra.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from sm_parc import (
    PQ_ISSUER_AWARE_MARKER,
    admit,
    admit_over_published_ledger,
    pq_issuer_key_resolver,
    verify_credential,
    verify_credential_proof,
)
from tests.pq_support import (
    ISSUER_A,
    ISSUER_B,
    NOW,
    PQ_SEED_A,
    PQ_SEED_B,
    SUBJECT,
    always,
    credential,
    kid_of,
    ledger,
    policy,
    pq_signer,
    pub_of,
    require_pq,
    resolver_for,
)

LEDGER_URI = "https://ledger.example/community.json"
ATTACKER_SEED = hashlib.sha256(b"parc-pq-attacker").digest()


@pytest.fixture(autouse=True)
def _pq() -> None:
    require_pq()


def _store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def _attack() -> dict[str, Any]:
    """Issuer A's Ed25519 proof over a container signed with the attacker's ML-DSA key."""
    return credential(signer=pq_signer(ATTACKER_SEED))


def _bare() -> Any:
    """A caller-written resolver that knows A's key and answers None for any other kid."""
    return resolver_for((ISSUER_A, pq_signer(PQ_SEED_A)), exact=True)


def _enrolled() -> Any:
    return pq_issuer_key_resolver({ISSUER_A: [pub_of(pq_signer(PQ_SEED_A))]})


# ── the attack, and the refusal ────────────────────────────────────


@pytest.mark.parametrize("pq_policy", ["auto", "pq-required"])
def test_trust_on_first_use_with_an_unmarked_resolver_raises(pq_policy: str) -> None:
    store = _store()
    with pytest.raises(ValueError, match="pq_issuer_key_resolver") as err:
        verify_credential(
            _attack(),
            now=NOW,
            pq_policy=pq_policy,
            pq_key_resolver=_bare(),
            pq_trust_inline_pub=True,
            pq_binding_store=store,
            pq_pin_new=True,
        )
    assert PQ_ISSUER_AWARE_MARKER in str(err.value)
    assert store.get(ISSUER_A) is None


def test_every_entry_point_refuses_it() -> None:
    kw: dict[str, Any] = {"pq_key_resolver": _bare(), "pq_trust_inline_pub": True}
    with pytest.raises(ValueError, match="issuer-aware"):
        verify_credential_proof(_attack(), **kw)
    with pytest.raises(ValueError, match="issuer-aware"):
        admit(
            _attack(),
            policy=policy(),
            presenter_did=SUBJECT,
            ledger=ledger(),
            is_valid=always,
            now=NOW,
            **kw,
        )
    published = {LEDGER_URI: ledger()}
    with pytest.raises(ValueError, match="issuer-aware"):
        admit_over_published_ledger(
            credential(signer=pq_signer(ATTACKER_SEED), ledger_uri=LEDGER_URI),
            policy=policy(),
            presenter_did=SUBJECT,
            fetch=published.__getitem__,
            is_valid=always,
            now=NOW,
            **kw,
        )


@pytest.mark.parametrize("marker", [1, "yes", object(), False, None])
def test_only_a_marker_that_is_true_counts(marker: Any) -> None:
    resolver = _bare()
    setattr(resolver, PQ_ISSUER_AWARE_MARKER, marker)
    with pytest.raises(ValueError, match="issuer-aware"):
        verify_credential(_attack(), pq_key_resolver=resolver, pq_trust_inline_pub=True)


# ── what does not change ───────────────────────────────────────────


def test_an_unmarked_resolver_without_the_switch_is_unchanged() -> None:
    auto = verify_credential(_attack(), pq_key_resolver=_bare())
    assert auto.ok
    assert (auto.pq_status, auto.pq_reason, auto.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert auto.pq_verified is None
    required = verify_credential(_attack(), pq_policy="pq-required", pq_key_resolver=_bare())
    assert not required.ok and required.pq_reason == "key-untrusted"
    genuine = verify_credential(
        credential(signer=pq_signer()), pq_policy="pq-required", pq_key_resolver=_bare()
    )
    assert genuine.ok and genuine.pq_key_source == "resolver" and genuine.pq_verified is True


def test_trust_on_first_use_without_a_resolver_is_unchanged() -> None:
    store = _store()
    tofu = verify_credential(
        _attack(),
        now=NOW,
        pq_policy="pq-required",
        pq_trust_inline_pub=True,
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert tofu.ok and (tofu.pq_status, tofu.pq_key_source) == ("verified", "inline")
    assert tofu.pq_verified is None  # an inline-only key is never "verified by a trusted key"
    assert store.get(ISSUER_A).kid == kid_of(pq_signer(ATTACKER_SEED))
    # The pin now guards repeat use.
    genuine = verify_credential(credential(signer=pq_signer()), pq_binding_store=store)
    assert not genuine.ok and genuine.pq_reason == "binding-mismatch"


# ── the issuer-aware resolver ──────────────────────────────────────


@pytest.mark.parametrize("pq_policy", ["auto", "pq-required"])
def test_the_helper_refuses_an_inline_key_for_an_enrolled_issuer(pq_policy: str) -> None:
    store = _store()
    resolver = _enrolled()
    assert getattr(resolver, PQ_ISSUER_AWARE_MARKER) is True
    kw: dict[str, Any] = {
        "now": NOW,
        "pq_policy": pq_policy,
        "pq_key_resolver": resolver,
        "pq_trust_inline_pub": True,
        "pq_binding_store": store,
        "pq_pin_new": True,
    }
    forged = verify_credential(_attack(), **kw)
    assert not forged.ok
    assert (forged.pq_status, forged.pq_reason, forged.pq_verified) == (
        "failed",
        "kid-mismatch",
        False,
    )
    assert store.get(ISSUER_A) is None
    genuine = verify_credential(credential(signer=pq_signer()), **kw)
    assert genuine.ok and (genuine.pq_key_source, genuine.pq_verified) == ("resolver", True)
    assert store.get(ISSUER_A).kid == kid_of(pq_signer())


def test_the_helper_leaves_trust_on_first_use_to_unlisted_issuers() -> None:
    store = _store()
    resolver = pq_issuer_key_resolver({ISSUER_B: [pub_of(pq_signer(PQ_SEED_B))]})
    tofu = verify_credential(
        credential(signer=pq_signer()),
        now=NOW,
        pq_policy="pq-required",
        pq_key_resolver=resolver,
        pq_trust_inline_pub=True,
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert tofu.ok and (tofu.pq_key_source, tofu.pq_verified) == ("inline", None)
    assert store.get(ISSUER_A) is not None
    without = verify_credential(
        credential(signer=pq_signer()), pq_policy="pq-required", pq_key_resolver=resolver
    )
    assert not without.ok and without.pq_reason == "key-untrusted"


def test_the_helper_answers_with_a_key_of_the_same_suite_for_an_unknown_kid() -> None:
    small, main = pq_signer(PQ_SEED_B, "ml-dsa-44"), pq_signer()
    resolver = pq_issuer_key_resolver({ISSUER_A: [pub_of(small), pub_of(main)]})
    attacker = pq_signer(ATTACKER_SEED)
    assert resolver(ISSUER_A, "ml-dsa-65", kid_of(main)) == main.public_key_bytes()
    assert resolver(ISSUER_A, "ml-dsa-65", kid_of(attacker)) == main.public_key_bytes()
    assert resolver(ISSUER_A, "ml-dsa-87", kid_of(attacker)) is not None
    assert resolver(ISSUER_B, "ml-dsa-65", kid_of(main)) is None


def test_a_caller_marked_resolver_is_honoured() -> None:
    key = pq_signer().public_key_bytes()

    def mine(issuer: str, alg: str, kid: str) -> bytes | None:
        return key if issuer == ISSUER_A else None

    setattr(mine, PQ_ISSUER_AWARE_MARKER, True)
    forged = verify_credential(_attack(), pq_key_resolver=mine, pq_trust_inline_pub=True)
    assert not forged.ok and forged.pq_reason == "kid-mismatch"


@pytest.mark.parametrize(
    ("trusted", "error"),
    [
        ([], TypeError),
        ({"did:key:not-a-key": []}, ValueError),
        ({ISSUER_A: "z6Mk"}, TypeError),
        ({ISSUER_A: [b"raw"]}, ValueError),
        ({ISSUER_A: ["not multibase"]}, ValueError),
        ({ISSUER_A: [ISSUER_A.removeprefix("did:key:")]}, ValueError),  # an Ed25519 key
        ({ISSUER_A: ["z" * 9000]}, ValueError),
    ],
)
def test_the_helper_rejects_a_malformed_map(trusted: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        pq_issuer_key_resolver(trusted)


def test_the_helper_bounds_the_keys_per_issuer() -> None:
    with pytest.raises(ValueError, match="more than"):
        pq_issuer_key_resolver({ISSUER_A: [pub_of(pq_signer())] * 17})


# ── the low-level check, and options built directly ────────────────

SWITCHES = (True, 1, "yes")


def _none(issuer: str, alg: str, kid: str) -> bytes | None:
    """A caller-written resolver that never says "enrolled"."""
    return None


@pytest.mark.parametrize("switch", SWITCHES)
def test_the_low_level_check_refuses_a_valid_attacker_container(switch: Any) -> None:
    from sm_parc import pq as pq_module
    from sm_parc.credential import _canonical_for

    forged = _attack()
    present, container = pq_module.find_container(forged)
    assert present
    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        pq_module.check(
            present,
            container,
            _canonical_for(forged),
            policy="pq-required",
            resolver=_none,
            binding_store=None,
            subject=ISSUER_A,
            trust_inline_pub=switch,
        )


@pytest.mark.parametrize("switch", SWITCHES)
def test_options_built_directly_are_refused(switch: Any) -> None:
    from sm_parc.credential import PQOptions, _verify

    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        PQOptions("pq-required", _none, None, switch)
    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        PQOptions.of(pq_policy="pq-required", pq_key_resolver=_none, pq_trust_inline_pub=switch)
    # Options changed after they were built still meet the guard in the low-level check.
    opts = PQOptions("pq-required", _none)
    opts.trust_inline_pub = switch
    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        _verify(_attack(), opts)


@pytest.mark.parametrize(
    "kw",
    [
        {"policy": "pq-optional"},
        {"trust_inline_pub": 1},
        {"policy": "classical", "resolver": _none},
        {"policy": "classical", "trust_inline_pub": True},
        {"resolver": "not callable"},
        {"store": object()},
        {"stage": object()},
    ],
)
def test_options_built_directly_get_the_other_checks_too(kw: dict[str, Any]) -> None:
    from sm_parc.credential import PQOptions

    with pytest.raises(ValueError):
        PQOptions(**kw)


def test_options_built_directly_without_the_switch_or_without_a_resolver_are_accepted() -> None:
    from sm_parc.credential import PQOptions

    assert PQOptions("pq-required", _none).trust_inline_pub is False
    assert PQOptions("pq-required", None, None, True).resolver is None


def test_the_predicate_is_exported() -> None:
    import sm_parc

    assert "is_issuer_aware" in sm_parc.__all__
    assert sm_parc.is_issuer_aware(_none) is False
    assert sm_parc.is_issuer_aware(_enrolled()) is True

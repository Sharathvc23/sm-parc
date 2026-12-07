"""Post-quantum signatures on the credential itself: issue + ``verify_credential``.

Forgery cases follow the rollout's rules: a tampered ML-DSA signature, a stripped
container, the wrong key for a ``kid``, an unknown ``alg``, a malformed container,
a key trusted for another issuer, and a legacy credential that still passes. The
"missing backend under ``pq-required``" case is in ``test_pq_absent.py``.
"""

from __future__ import annotations

import base64
import copy
import json
from typing import Any

import pytest

from sm_parc import (
    PQ_EXTENSION_KEY,
    PQ_POLICIES,
    build_reputation_credential,
    pq_signing_input,
    verify_credential,
    verify_credential_proof,
)
from sm_parc.pq import PinStage
from tests import verifier_0_3_0
from tests.pq_support import (
    ISSUER_A,
    ISSUER_A_SK,
    ISSUER_B,
    ISSUER_B_SK,
    NOW,
    PQ_SEED_A,
    PQ_SEED_B,
    container,
    credential,
    entry,
    flip_pq_signature,
    forge,
    keys_resolver,
    kid_of,
    ledger,
    pq_signer,
    pub_of,
    require_pq,
    resolver_for,
)


@pytest.fixture(autouse=True)
def _pq() -> None:
    require_pq()


def _store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


# ── issuing ─────────────────────────────────────────────────────────


def test_without_pq_signer_the_credential_is_unchanged() -> None:
    plain = credential()
    assert PQ_EXTENSION_KEY not in plain
    again = build_reputation_credential(
        ledger=ledger(),
        issuer_sk=ISSUER_A_SK,
        valid_from=plain["validFrom"],
        valid_until=plain["validUntil"],
        credential_id=plain["id"],
        pq_signer=None,
        include_pq_pub=False,  # has no effect without a signer
    )
    assert json.dumps(again) == json.dumps(plain)


def test_include_pq_pub_must_be_a_bool() -> None:
    with pytest.raises(ValueError, match="include_pq_pub"):
        credential(signer=pq_signer(), include_pub="yes")  # type: ignore[arg-type]


def test_hybrid_container_shape() -> None:
    signer = pq_signer()
    vc = credential(signer=signer)
    box = container(vc)
    assert box["v"] == 1
    assert box["signatures"] == [
        {
            "alg": "ml-dsa-65",
            "kid": kid_of(signer),
            "sig": entry(vc)["sig"],
            "pub": pub_of(signer),
        }
    ]
    assert len(base64.b64decode(entry(vc)["sig"])) == 3309
    # The proof is untouched in form: same suite, same verification method.
    assert vc["proof"]["type"] == "Ed25519Signature2020"
    assert vc["proof"]["verificationMethod"] == ISSUER_A


def test_include_pq_pub_false_omits_the_key() -> None:
    vc = credential(signer=pq_signer(), include_pub=False)
    assert "pub" not in entry(vc)
    assert len(json.dumps(vc)) < len(json.dumps(credential(signer=pq_signer())))


def test_several_signers_give_several_entries() -> None:
    first, second = pq_signer(PQ_SEED_A), pq_signer(PQ_SEED_B, alg="ml-dsa-87")
    vc = credential(signer=[first, second])
    assert [e["alg"] for e in container(vc)["signatures"]] == ["ml-dsa-65", "ml-dsa-87"]
    both = resolver_for((ISSUER_A, first), (ISSUER_A, second))
    result = verify_credential(vc, pq_policy="pq-required", pq_key_resolver=both)
    assert result.ok and result.pq_key_source == "resolver"
    # A resolver that knows only one of the issuer's keys answers the other entry
    # with that key, so the other entry fails kid-mismatch: no entry may fail.
    partial = verify_credential(
        vc, pq_policy="pq-required", pq_key_resolver=resolver_for((ISSUER_A, second))
    )
    assert not partial.ok and partial.pq_reason == "kid-mismatch"


def test_a_0_3_0_verifier_accepts_a_hybrid_credential() -> None:
    assert verifier_0_3_0.verify_credential_proof(credential(signer=pq_signer())) is True


def test_post_quantum_signature_covers_the_issuer() -> None:
    vc = credential(signer=pq_signer())
    message = pq_signing_input(vc)
    assert message.startswith(b"sm-signing/hybrid/v1\x00")
    assert f'"issuer":"{ISSUER_A}"'.encode() in message
    assert b'"proof"' not in message
    assert entry(vc)["sig"].encode() not in message


def test_pq_signing_input_needs_a_container() -> None:
    with pytest.raises(ValueError, match="container"):
        pq_signing_input(credential())


# ── verifying: the policy matrix ────────────────────────────────────


def test_default_policy_is_auto_and_reports_inline_key() -> None:
    result = verify_credential(credential(signer=pq_signer()))
    assert result.ok and result.classical_ok and result.pq_present
    assert (result.pq_status, result.pq_reason, result.pq_key_source) == (
        "verified",
        "verified",
        "inline",
    )
    # Only the credential's own pub vouches for the key: not "verified by a trusted key".
    assert result.pq_verified is None


def test_classical_policy_ignores_the_container() -> None:
    vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, flip_pq_signature)
    result = verify_credential(vc, pq_policy="classical")
    assert result.ok
    assert (result.pq_status, result.pq_reason) == ("not-checked", "policy-classical")
    assert result.pq_verified is None


def test_pq_required_needs_a_trusted_key() -> None:
    vc = credential(signer=pq_signer())
    untrusted = verify_credential(vc, pq_policy="pq-required")
    assert not untrusted.ok
    assert (untrusted.stage, untrusted.pq_reason) == ("pq_signature", "key-untrusted")
    trusted = verify_credential(
        vc, pq_policy="pq-required", pq_key_resolver=resolver_for((ISSUER_A, pq_signer()))
    )
    assert trusted.ok and trusted.pq_key_source == "resolver"
    tofu = verify_credential(vc, pq_policy="pq-required", pq_trust_inline_pub=True)
    assert tofu.ok and tofu.pq_key_source == "inline"


def test_not_checked_is_never_reported_as_verified() -> None:
    result = verify_credential(credential(signer=pq_signer(), include_pub=False))
    assert result.ok
    assert (result.pq_status, result.pq_reason) == ("not-checked", "key-unavailable")
    assert result.pq_verified is None


def test_verify_credential_proof_applies_the_same_policy() -> None:
    forged = forge(credential(signer=pq_signer()), ISSUER_A_SK, flip_pq_signature)
    assert verify_credential_proof(forged) is False
    assert verify_credential_proof(forged, pq_policy="classical") is True


# ── forgery cases ───────────────────────────────────────────────────


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_tampered_pq_signature_is_rejected(policy: str) -> None:
    vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, flip_pq_signature)
    result = verify_credential(
        vc, pq_policy=policy, pq_key_resolver=resolver_for((ISSUER_A, pq_signer()))
    )
    assert not result.ok and result.classical_ok
    assert (result.stage, result.pq_status, result.pq_reason) == (
        "pq_signature",
        "failed",
        "bad-signature",
    )
    assert result.pq_verified is False


def test_tampered_pq_signature_without_re_signing_breaks_the_proof() -> None:
    vc = credential(signer=pq_signer())
    flip_pq_signature(vc)
    result = verify_credential(vc, pq_policy="classical")
    assert not result.ok and result.stage == "signature" and not result.classical_ok


def test_stripped_container_breaks_the_proof() -> None:
    vc = credential(signer=pq_signer())
    del vc[PQ_EXTENSION_KEY]
    for policy in PQ_POLICIES:
        result = verify_credential(vc, pq_policy=policy)
        assert not result.ok and result.stage == "signature"
        assert result.pq_reason == "not-evaluated"
    assert verifier_0_3_0.verify_credential_proof(vc) is False


def test_stripped_and_re_signed_is_caught_only_by_pq_required() -> None:
    """The honest limit of ``auto``: whoever can forge Ed25519 can drop the container."""

    def strip(vc: dict[str, Any]) -> None:
        del vc[PQ_EXTENSION_KEY]

    vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, strip)
    assert verify_credential(vc).ok
    result = verify_credential(
        vc, pq_policy="pq-required", pq_key_resolver=resolver_for((ISSUER_A, pq_signer()))
    )
    assert not result.ok and result.pq_reason == "no-container"


def test_wrong_key_for_kid_is_rejected() -> None:
    other = pq_signer(PQ_SEED_B)
    vc = credential(signer=pq_signer())
    resolver = keys_resolver({ISSUER_A: {kid_of(pq_signer()): other.public_key_bytes()}})
    result = verify_credential(vc, pq_key_resolver=resolver)
    assert not result.ok and result.pq_reason == "kid-mismatch"


def test_pub_that_contradicts_the_resolver_is_rejected() -> None:
    def swap_pub(vc: dict[str, Any]) -> None:
        entry(vc)["pub"] = pub_of(pq_signer(PQ_SEED_B))

    vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, swap_pub)
    result = verify_credential(vc, pq_key_resolver=resolver_for((ISSUER_A, pq_signer())))
    assert not result.ok and result.pq_reason == "key-conflict"


@pytest.mark.parametrize("alg", ["ml-dsa-99", "ed25519", "ML-DSA-65", ""])
def test_unknown_alg_is_rejected(alg: str) -> None:
    def set_alg(vc: dict[str, Any]) -> None:
        entry(vc)["alg"] = alg

    vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, set_alg)
    for policy in ("auto", "pq-required"):
        result = verify_credential(vc, pq_policy=policy)
        assert not result.ok and result.pq_reason == "unknown-alg", (policy, result)


@pytest.mark.parametrize(
    "value",
    [
        None,
        "container",
        [],
        {"v": 2, "signatures": []},
        {"v": 1, "signatures": []},
        {"v": 1},
        {"v": True, "signatures": [{"alg": "ml-dsa-65"}]},
        {"v": 1, "signatures": ["not an object"]},
        {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:zz", "sig": "AA=="}]},
    ],
    ids=repr,
)
def test_malformed_container_is_rejected(value: Any) -> None:
    def set_container(vc: dict[str, Any]) -> None:
        vc[PQ_EXTENSION_KEY] = value

    vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, set_container)
    result = verify_credential(vc)
    assert not result.ok and result.stage == "pq_signature"
    assert result.pq_status == "failed" and result.pq_present
    assert result.pq_reason == "malformed-container"
    assert verify_credential(vc, pq_policy="classical").ok


def test_container_nested_past_the_limit_is_rejected_not_raised() -> None:
    deep: Any = "leaf"
    for _ in range(40):
        deep = [deep]

    def nest(vc: dict[str, Any]) -> None:
        entry(vc)["x-extra"] = deep

    vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, nest)
    result = verify_credential(vc)
    assert not result.ok and result.pq_reason == "malformed-container"


def test_legacy_credential_still_passes() -> None:
    result = verify_credential(credential())
    assert result.ok and not result.pq_present
    assert (result.pq_status, result.pq_reason) == ("not-checked", "no-container")
    assert verify_credential_proof(credential()) is True


# ── the resolver is issuer-aware ────────────────────────────────────


def test_resolver_is_asked_about_this_credentials_issuer() -> None:
    calls: list[tuple[str, str, str]] = []

    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        calls.append((issuer, alg, kid))
        return None

    verify_credential(
        credential(issuer_sk=ISSUER_B_SK, signer=pq_signer()), pq_key_resolver=resolver
    )
    assert calls == [(ISSUER_B, "ml-dsa-65", kid_of(pq_signer()))]


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_key_trusted_for_issuer_a_does_not_verify_issuer_b(policy: str) -> None:
    """Issuer B's credential carries a valid ML-DSA signature made with A's key."""
    key_a, key_b = pq_signer(PQ_SEED_A), pq_signer(PQ_SEED_B)
    resolver = resolver_for((ISSUER_A, key_a), (ISSUER_B, key_b))
    vc_b = credential(issuer_sk=ISSUER_B_SK, signer=key_a)
    result = verify_credential(vc_b, pq_policy=policy, pq_key_resolver=resolver)
    assert not result.ok and result.stage == "pq_signature"
    assert result.pq_reason == "kid-mismatch"
    # The same key still verifies A's own credential.
    assert verify_credential(
        credential(signer=key_a), pq_policy=policy, pq_key_resolver=resolver
    ).ok


def test_exact_resolver_never_lends_a_key_across_issuers() -> None:
    key_a = pq_signer(PQ_SEED_A)
    resolver = resolver_for((ISSUER_A, key_a), exact=True)
    vc_b = credential(issuer_sk=ISSUER_B_SK, signer=key_a)
    result = verify_credential(vc_b, pq_policy="pq-required", pq_key_resolver=resolver)
    assert not result.ok and result.pq_reason == "key-untrusted"


def test_resolver_that_raises_rejects_and_does_not_raise() -> None:
    def broken(issuer: str, alg: str, kid: str) -> bytes | None:
        raise RuntimeError("directory unavailable")

    result = verify_credential(credential(signer=pq_signer()), pq_key_resolver=broken)
    assert not result.ok and result.pq_reason == "resolver-error"


def test_resolver_is_not_consulted_without_a_container() -> None:
    def never(issuer: str, alg: str, kid: str) -> bytes | None:
        raise AssertionError("asked")

    assert verify_credential(credential(), pq_key_resolver=never).ok


# ── binding store: read by default, pinned only when asked, pinned last ──


def test_verification_does_not_pin_by_default() -> None:
    store = _store()
    assert verify_credential(credential(signer=pq_signer()), pq_binding_store=store).ok
    assert store.get(ISSUER_A) is None


def test_pin_new_pins_after_acceptance() -> None:
    store = _store()
    result = verify_credential(
        credential(signer=pq_signer()),
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for((ISSUER_A, pq_signer())),
        now=NOW,
    )
    assert result.ok and result.pq_key_source == "resolver"
    pinned = store.get(ISSUER_A)
    assert pinned is not None and pinned.kid == kid_of(pq_signer())


def test_rejected_credential_leaves_no_pin() -> None:
    store = _store()
    forged = forge(credential(signer=pq_signer()), ISSUER_A_SK, flip_pq_signature)
    assert not verify_credential(forged, pq_binding_store=store, pq_pin_new=True).ok
    assert store.get(ISSUER_A) is None
    broken = credential(signer=pq_signer())
    broken["proof"]["proofValue"] = "AA=="
    assert not verify_credential(broken, pq_binding_store=store, pq_pin_new=True).ok
    assert store.get(ISSUER_A) is None


def test_pin_makes_auto_strict_for_that_issuer() -> None:
    store = _store()
    key_a = pq_signer()
    verify_credential(
        credential(signer=key_a),
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for((ISSUER_A, key_a)),
        now=NOW,
    )
    assert store.get(ISSUER_A) is not None
    legacy = verify_credential(credential(), pq_binding_store=store)
    assert not legacy.ok and legacy.pq_pin_required and legacy.pq_reason == "no-container"
    other = verify_credential(credential(signer=pq_signer(PQ_SEED_B)), pq_binding_store=store)
    assert not other.ok and other.pq_reason == "binding-mismatch"
    same = verify_credential(credential(signer=key_a, include_pub=False), pq_binding_store=store)
    assert same.ok and same.pq_key_source == "pinned"
    # Another issuer is not affected by A's pin.
    assert verify_credential(credential(issuer_sk=ISSUER_B_SK), pq_binding_store=store).ok


def test_lost_pin_race_rejects() -> None:
    from sm_signing import BindingConflict

    class Racing:
        """Reads see no pin; the write loses to a concurrent pin of another key."""

        def get(self, subject: str) -> None:
            return None

        def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
            raise BindingConflict(f"{subject} was pinned concurrently")

    result = verify_credential(
        credential(signer=pq_signer()),
        pq_binding_store=Racing(),
        pq_pin_new=True,
        pq_key_resolver=resolver_for((ISSUER_A, pq_signer())),
        now=NOW,
    )
    assert not result.ok and result.stage == "pq_signature"
    assert (result.pq_status, result.pq_reason) == ("failed", "binding-mismatch")


def test_pin_stage_commit_refuses_a_conflicting_pin() -> None:
    store = _store()
    stage = PinStage(store)
    stage.pin(ISSUER_A, pq_signer().alg, kid_of(pq_signer()))
    store.pin(ISSUER_A, pq_signer(PQ_SEED_B).alg, kid_of(pq_signer(PQ_SEED_B)))
    refusal = stage.commit()
    assert refusal is not None
    assert refusal.reason == "binding-mismatch" and "refusing" in refusal.detail
    assert store.get(ISSUER_A).kid == kid_of(pq_signer(PQ_SEED_B))


# ── argument errors are the caller's mistakes ──────────────────────


@pytest.mark.parametrize(
    "kwargs",
    [
        {"pq_policy": "strict"},
        {"pq_policy": None},
        {"pq_trust_inline_pub": 1},
        {"pq_pin_new": "yes"},
        {"pq_pin_new": True},
        {"pq_policy": "classical", "pq_key_resolver": lambda i, a, k: None},
        {"pq_policy": "classical", "pq_trust_inline_pub": True},
        {"pq_key_resolver": "not callable"},
        {"pq_binding_store": object()},
    ],
    ids=repr,
)
def test_bad_arguments_raise_value_error(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        verify_credential(credential(), **kwargs)


# ── hostile input never raises ──────────────────────────────────────


def test_hostile_container_values_never_raise() -> None:
    for value in (
        {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:" + "0" * 64, "sig": "!!"}]},
        {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": 7, "sig": None, "pub": []}]},
        {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "x" * 100_000, "sig": "A"}]},
        {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": kid_of(pq_signer()), "pub": "z"}]},
        {"v": 1, "signatures": [entry(credential(signer=pq_signer()))] * 9},
    ):

        def put(vc: dict[str, Any], v: Any = value) -> None:
            vc[PQ_EXTENSION_KEY] = copy.deepcopy(v)

        vc = forge(credential(signer=pq_signer()), ISSUER_A_SK, put)
        for policy in ("auto", "pq-required"):
            result = verify_credential(
                vc, pq_policy=policy, pq_key_resolver=resolver_for((ISSUER_A, pq_signer()))
            )
            assert not result.ok and result.pq_status == "failed", (value, result)

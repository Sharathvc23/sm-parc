"""Post-quantum signatures at the admission gate (both modes).

Every path that verifies the credential's signature gets the caller's policy,
resolver, store and switches; every result reports the post-quantum outcome
separately from the decision; a pin is written only once the agent is admitted.
"""

from __future__ import annotations

from typing import Any

import pytest

from sm_parc import (
    AdmissionResult,
    admit,
    admit_over_published_ledger,
)
from tests.pq_support import (
    ISSUER_A,
    ISSUER_A_SK,
    ISSUER_B,
    ISSUER_B_SK,
    NOW,
    PQ_SEED_A,
    PQ_SEED_B,
    SUBJECT,
    always,
    credential,
    flip_pq_signature,
    forge,
    ledger,
    policy,
    pq_signer,
    require_pq,
    resolver_for,
)

LEDGER_URI = "https://ledger.example/community.json"


@pytest.fixture(autouse=True)
def _pq() -> None:
    require_pq()


def _store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def _inline(vc: dict[str, Any], **kw: Any) -> AdmissionResult:
    kw.setdefault("policy", policy())
    kw.setdefault("presenter_did", SUBJECT)
    kw.setdefault("ledger", ledger())
    kw.setdefault("is_valid", always)
    kw.setdefault("now", NOW)
    return admit(vc, **kw)


def _pointer_vc(**kw: Any) -> dict[str, Any]:
    return credential(ledger_uri=LEDGER_URI, **kw)


def _pointer(vc: dict[str, Any], **kw: Any) -> AdmissionResult:
    published = {LEDGER_URI: ledger()}
    kw.setdefault("policy", policy())
    kw.setdefault("presenter_did", SUBJECT)
    kw.setdefault("fetch", published.__getitem__)
    kw.setdefault("is_valid", always)
    kw.setdefault("now", NOW)
    return admit_over_published_ledger(vc, **kw)


GATES = [
    pytest.param(credential, _inline, id="inline"),
    pytest.param(_pointer_vc, _pointer, id="pointer"),
]


# ── reporting ───────────────────────────────────────────────────────


@pytest.mark.parametrize(("make", "gate"), GATES)
def test_hybrid_credential_admitted_with_pq_report(make: Any, gate: Any) -> None:
    result = gate(make(signer=pq_signer()))
    assert result.ok and result.stage == "admitted"
    # An inline-only key is never reported as verified by a trusted key.
    assert result.pq_present and result.pq_verified is None
    assert (result.pq_status, result.pq_reason, result.pq_key_source) == (
        "verified",
        "verified",
        "inline",
    )


@pytest.mark.parametrize(("make", "gate"), GATES)
def test_legacy_credential_admitted_exactly_as_before(make: Any, gate: Any) -> None:
    result = gate(make())
    assert result == AdmissionResult(
        True, "admitted", "credential verifies and clears policy", ["anchor_check_disabled"]
    )
    assert not result.pq_present
    assert (result.pq_status, result.pq_reason) == ("not-checked", "no-container")
    assert result.pq_verified is None


@pytest.mark.parametrize(("make", "gate"), GATES)
def test_admitted_on_ed25519_alone_says_so(make: Any, gate: Any) -> None:
    result = gate(make(signer=pq_signer(), include_pub=False))
    assert result.ok
    assert (result.pq_status, result.pq_reason) == ("not-checked", "key-unavailable")
    assert result.pq_verified is None


def test_pq_report_survives_a_later_rejection() -> None:
    result = _inline(credential(signer=pq_signer()), presenter_did=ISSUER_B)
    assert not result.ok and result.stage == "presenter_mismatch"
    assert result.pq_status == "verified" and result.pq_key_source == "inline"


def test_signature_failure_reports_pq_not_evaluated() -> None:
    vc = credential(signer=pq_signer())
    vc["proof"]["proofValue"] = "AA=="
    result = _inline(vc)
    assert (result.stage, result.pq_reason) == ("signature", "not-evaluated")
    assert result.pq_present


# ── the policy reaches both gates ──────────────────────────────────


@pytest.mark.parametrize(("make", "gate"), GATES)
def test_forged_pq_signature_rejected_at_pq_signature_stage(make: Any, gate: Any) -> None:
    vc = forge(make(signer=pq_signer()), ISSUER_A_SK, flip_pq_signature)
    result = gate(vc)
    assert not result.ok and result.stage == "pq_signature"
    assert (result.pq_status, result.pq_reason) == ("failed", "bad-signature")
    assert result.warnings == ["anchor_check_disabled"]
    assert gate(vc, pq_policy="classical").ok


@pytest.mark.parametrize(("make", "gate"), GATES)
def test_pq_required_reaches_the_gate(make: Any, gate: Any) -> None:
    hybrid = make(signer=pq_signer())
    assert gate(hybrid, pq_policy="pq-required").stage == "pq_signature"
    trusted = resolver_for((ISSUER_A, pq_signer()))
    admitted = gate(hybrid, pq_policy="pq-required", pq_key_resolver=trusted)
    assert admitted.ok and admitted.pq_key_source == "resolver"
    legacy = gate(make(), pq_policy="pq-required", pq_key_resolver=trusted)
    assert legacy.stage == "pq_signature" and legacy.pq_reason == "no-container"
    tofu = gate(hybrid, pq_policy="pq-required", pq_trust_inline_pub=True)
    assert tofu.ok and tofu.pq_key_source == "inline"


@pytest.mark.parametrize(("make", "gate"), GATES)
@pytest.mark.parametrize("pq_policy", ["auto", "pq-required"])
def test_cross_issuer_key_rejected_at_the_gate(make: Any, gate: Any, pq_policy: str) -> None:
    key_a, key_b = pq_signer(PQ_SEED_A), pq_signer(PQ_SEED_B)
    resolver = resolver_for((ISSUER_A, key_a), (ISSUER_B, key_b))
    vc_b = make(issuer_sk=ISSUER_B_SK, signer=key_a)
    result = gate(vc_b, pq_policy=pq_policy, pq_key_resolver=resolver)
    assert not result.ok and result.stage == "pq_signature"
    assert result.pq_reason == "kid-mismatch"


@pytest.mark.parametrize(("make", "gate"), GATES)
def test_resolver_gets_the_credential_issuer(make: Any, gate: Any) -> None:
    seen: list[str] = []

    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        seen.append(issuer)
        return None

    gate(make(issuer_sk=ISSUER_B_SK, signer=pq_signer()), pq_key_resolver=resolver)
    assert seen == [ISSUER_B]


@pytest.mark.parametrize(("make", "gate"), GATES)
def test_bad_pq_arguments_raise_in_both_gates(make: Any, gate: Any) -> None:
    with pytest.raises(ValueError, match="pq_policy"):
        gate(make(), pq_policy="strict")
    with pytest.raises(ValueError, match="pq_pin_new"):
        gate(make(), pq_pin_new=True)


# ── pin last ────────────────────────────────────────────────────────


@pytest.mark.parametrize(("make", "gate"), GATES)
@pytest.mark.parametrize(
    "spoil",
    [
        pytest.param({"presenter_did": ISSUER_B}, id="presenter_mismatch"),
        pytest.param({"now": "2027-01-01T00:00:00Z"}, id="stale"),
        pytest.param({"policy_kw": {"min_reputation_score": 1e9}}, id="below_threshold"),
        pytest.param({"policy_kw": {"trusted_issuers": {ISSUER_B}}}, id="untrusted_issuer"),
        pytest.param({"policy_kw": {"max_ledger_receipts": 1}}, id="ledger_too_large"),
        pytest.param({"is_valid": lambda r: False}, id="score_mismatch"),
    ],
)
def test_rejected_admission_leaves_no_pin(make: Any, gate: Any, spoil: dict[str, Any]) -> None:
    store = _store()
    kw = dict(spoil)
    policy_kw = kw.pop("policy_kw", None)
    if policy_kw is not None:
        kw["policy"] = policy(**policy_kw)
    # A resolver vouches for A's key, so an admitted credential WOULD pin it.
    result = gate(
        make(signer=pq_signer()),
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for((ISSUER_A, pq_signer())),
        **kw,
    )
    assert not result.ok, result
    if result.stage == "untrusted_issuer":
        # The issuer is checked first; the post-quantum policy never ran.
        assert (result.pq_status, result.pq_reason) == ("not-checked", "not-evaluated")
    else:
        assert result.pq_status == "verified"  # the signatures were fine
    assert store.get(ISSUER_A) is None


@pytest.mark.parametrize(("make", "gate"), GATES)
def test_admitted_credential_pins_the_issuer(make: Any, gate: Any) -> None:
    store = _store()
    result = gate(
        make(signer=pq_signer()),
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for((ISSUER_A, pq_signer())),
    )
    assert result.ok and result.pq_key_source == "resolver"
    pinned = store.get(ISSUER_A)
    assert pinned is not None
    # From now on a credential from A without A's post-quantum signature is refused,
    # under the default policy too.
    later = gate(make(), pq_binding_store=store)
    assert not later.ok and later.stage == "pq_signature" and later.pq_pin_required
    assert gate(make(signer=pq_signer()), pq_binding_store=store).ok


def test_without_pin_new_the_gate_never_writes() -> None:
    store = _store()
    assert _inline(credential(signer=pq_signer()), pq_binding_store=store).ok
    assert store.get(ISSUER_A) is None


def test_lost_pin_race_turns_admission_into_rejection() -> None:
    from sm_signing import BindingConflict

    class Racing:
        def get(self, subject: str) -> None:
            return None

        def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
            raise BindingConflict("pinned concurrently")

    result = _inline(
        credential(signer=pq_signer()),
        pq_binding_store=Racing(),
        pq_pin_new=True,
        pq_key_resolver=resolver_for((ISSUER_A, pq_signer())),
    )
    assert not result.ok and result.stage == "pq_signature"
    assert (result.pq_status, result.pq_reason) == ("failed", "binding-mismatch")
    assert result.warnings == ["anchor_check_disabled"]

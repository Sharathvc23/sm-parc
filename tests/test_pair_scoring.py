"""``sm-rep/0.3`` at the admission gate: an interaction both agents recorded counts once.

When two agents each record the same interaction, the second receipt carries the
counterpart link. Under ``sm-rep/0.2`` both receipts earn weight. Under ``sm-rep/0.3``
the counterpart earns nothing, and a receipt earns only in the ledger of its own
issuer or principal.

OPT-IN      the default policy does not admit on it; a policy has to name it
RECOMPUTED  with the 0.3 rules, so a 0.2 score under the 0.3 label is a mismatch
ONE NAME    it is the same method only as itself, never as 0.2
INLINE      it is defined for a subject's own ledger; pointer mode refuses it
VECTOR      the stored vector is reproduced byte for byte and reaches its verdicts
"""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from sm_arp.vrp import build_ledger, reputation_score_v2

from scripts.gen_pair_vector import (
    PAIR_VECTOR,
    _dump,
    counterpart_receipt,
    pair_ledger,
    pair_vector,
)
from sm_parc import (
    KNOWN_SCORING_METHODS,
    LEGACY_SCORING_METHOD_V2,
    NEUTRAL_SCORING_METHOD_V2,
    SCORING_METHOD_V3,
    AdmissionPolicy,
    admit,
    admit_over_published_ledger,
    build_reputation_credential,
    canonical_scoring_method,
    is_known_scoring_method,
    is_pair_aware_method,
    same_scoring_method,
    verify_credential_proof,
)
from tests.pq_support import (
    ISSUER_A_SK,
    NOW,
    SUBJECT,
    VALID_FROM,
    VALID_UNTIL,
    always,
    ledger,
    policy,
    receipt,
    resign,
)

V2_NAMES = (LEGACY_SCORING_METHOD_V2, NEUTRAL_SCORING_METHOD_V2)


def _credential(led: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return build_reputation_credential(
        ledger=led,
        issuer_sk=ISSUER_A_SK,
        valid_from=VALID_FROM,
        valid_until=VALID_UNTIL,
        credential_id="urn:uuid:00000000-0000-4000-8000-0000000000bb",
        **kw,
    )


def _admit(vc: dict[str, Any], led: dict[str, Any], **policy_kw: Any) -> Any:
    return admit(
        vc, policy=policy(**policy_kw), presenter_did=SUBJECT, ledger=led, is_valid=always, now=NOW
    )


# ── the name ──────────────────────────────────────────────────────────


def test_the_method_has_one_name() -> None:
    assert SCORING_METHOD_V3 == "sm-rep/0.3"
    assert SCORING_METHOD_V3 in KNOWN_SCORING_METHODS
    assert is_known_scoring_method(SCORING_METHOD_V3)
    assert canonical_scoring_method(SCORING_METHOD_V3) == SCORING_METHOD_V3
    assert same_scoring_method(SCORING_METHOD_V3, SCORING_METHOD_V3)
    for other in V2_NAMES:
        assert not same_scoring_method(SCORING_METHOD_V3, other)
        assert not same_scoring_method(other, SCORING_METHOD_V3)
    assert not is_known_scoring_method("nanda-rep/0.3"), "there is no old name for it"


def test_only_the_exact_name_is_pair_aware() -> None:
    assert is_pair_aware_method("sm-rep/0.3")
    not_it: list[Any] = ["sm-rep/0.2", "nanda-rep/0.2", "SM-REP/0.3", " sm-rep/0.3", None, 0.3]
    for value in not_it:
        assert not is_pair_aware_method(value)
    assert not is_pair_aware_method(["sm-rep/0.3"])


# ── OPT-IN ────────────────────────────────────────────────────────────


def test_the_default_policy_does_not_admit_on_it() -> None:
    assert AdmissionPolicy().required_scoring_method == "nanda-rep/0.2"
    assert AdmissionPolicy().additional_scoring_methods == set()
    led = pair_ledger()
    result = _admit(_credential(led), led)
    assert (result.ok, result.stage) == (False, "scoring_method_unsupported")


def test_a_policy_that_requires_it_admits_it_and_nothing_else() -> None:
    led = pair_ledger()
    assert _admit(_credential(led), led, required_scoring_method=SCORING_METHOD_V3).ok
    for name in V2_NAMES:
        old = ledger(method=name)
        result = _admit(_credential(old), old, required_scoring_method=SCORING_METHOD_V3)
        assert (result.ok, result.stage) == (False, "scoring_method_unsupported"), name


@pytest.mark.parametrize(
    "additional", [{SCORING_METHOD_V3}, frozenset({SCORING_METHOD_V3}), [SCORING_METHOD_V3]]
)
def test_a_policy_can_admit_on_both_while_issuers_migrate(additional: Any) -> None:
    new = pair_ledger()
    assert _admit(_credential(new), new, additional_scoring_methods=additional).ok
    for name in V2_NAMES:
        old = ledger(method=name)
        assert _admit(_credential(old), old, additional_scoring_methods=additional).ok, name


def test_a_bare_string_names_one_method_not_its_letters() -> None:
    led = pair_ledger()
    assert _admit(_credential(led), led, additional_scoring_methods=SCORING_METHOD_V3).ok


@pytest.mark.parametrize("additional", [{"sm-rep/0.4"}, {"SM-REP/0.3"}, {""}, {None}, {0.3}])
def test_an_unknown_additional_method_admits_nothing(additional: Any) -> None:
    led = pair_ledger()
    result = _admit(_credential(led), led, additional_scoring_methods=additional)
    assert (result.ok, result.stage) == (False, "scoring_method_unsupported")
    # ... and does not disturb the required method.
    old = ledger()
    assert _admit(_credential(old), old, additional_scoring_methods=additional).ok


def test_adding_the_uncorroborated_method_does_not_admit_an_inflated_score() -> None:
    """A policy may list sm-rep/0.1, but the gate still recomputes with the
    corroborated rules, so an un-corroborated score does not pass."""
    receipts = [receipt(0), receipt(1)]
    del receipts[1]["evidence"]  # the second receipt has no co-signature
    led = build_ledger(
        subject=SUBJECT,
        receipts=receipts,
        is_valid=always,
        as_of="2026-06-07T00:00:00Z",
        method="nanda-rep/0.1",
    )
    result = _admit(_credential(led), led, additional_scoring_methods={"sm-rep/0.1"})
    assert not result.ok


# ── RECOMPUTED ────────────────────────────────────────────────────────


def test_the_counterpart_earns_nothing() -> None:
    led = pair_ledger()
    subject = _credential(led)["credentialSubject"]
    assert subject["receipt_count"] == 4
    assert subject["reputation_score"] == 15.0, "three purchases; the counterpart adds 0"
    assert reputation_score_v2(led["receipts"], is_valid=always) == 20.0, "0.2 counts all four"
    assert subject["validity_rate"] == 1.0
    assert subject["corroboration_rate"] == 1.0, "of the three that could earn, three do"


def test_a_0_2_score_under_the_0_3_label_is_a_mismatch() -> None:
    """The attack the label invites: score the ledger the generous way, then call
    it 0.3. The gate recomputes with the rules of the name the credential carries."""
    receipts = [receipt(0), receipt(1), receipt(2), counterpart_receipt()]
    generous = build_ledger(
        subject=SUBJECT,
        receipts=receipts,
        is_valid=always,
        as_of="2026-06-07T00:00:10Z",
        method=NEUTRAL_SCORING_METHOD_V2,
    )
    assert generous["reputation_score"] == 20.0
    relabelled = {**generous, "scoring_method": SCORING_METHOD_V3}
    vc = _credential(relabelled)
    assert verify_credential_proof(vc) is True, "the issuer really signed the inflated score"
    result = _admit(vc, relabelled, required_scoring_method=SCORING_METHOD_V3)
    assert (result.ok, result.stage) == (False, "score_mismatch")


def test_a_0_3_score_under_the_0_2_label_is_a_mismatch() -> None:
    led = pair_ledger()
    relabelled = {**led, "scoring_method": NEUTRAL_SCORING_METHOD_V2}
    result = _admit(_credential(relabelled), relabelled)
    assert (result.ok, result.stage) == (False, "score_mismatch")


def test_without_a_counterpart_the_two_methods_agree() -> None:
    receipts = [receipt(0), receipt(1), receipt(2)]
    kw: dict[str, Any] = {
        "subject": SUBJECT,
        "receipts": receipts,
        "is_valid": always,
        "as_of": "2026-06-07T00:00:00Z",
    }
    v2 = build_ledger(method=NEUTRAL_SCORING_METHOD_V2, **kw)
    v3 = build_ledger(method=SCORING_METHOD_V3, **kw)
    for name in ("reputation_score", "validity_rate", "corroboration_rate"):
        assert v2[name] == v3[name], name
    assert _admit(_credential(v3), v3, required_scoring_method=SCORING_METHOD_V3).ok


def test_the_other_gate_checks_still_apply() -> None:
    led = pair_ledger()
    vc = _credential(led)
    short = {**led, "receipts": led["receipts"][:3]}
    assert _admit(vc, short, required_scoring_method=SCORING_METHOD_V3).stage == "count_mismatch"
    threshold = _admit(
        vc, led, required_scoring_method=SCORING_METHOD_V3, min_reputation_score=16.0
    )
    assert (threshold.ok, threshold.stage) == (False, "below_threshold")
    other = admit(
        vc,
        policy=policy(required_scoring_method=SCORING_METHOD_V3),
        presenter_did="did:key:z6MkotherAgent",
        ledger=led,
        is_valid=always,
        now=NOW,
    )
    assert (other.ok, other.stage) == (False, "presenter_mismatch")


def test_the_opt_in_name_cannot_relabel_another_method() -> None:
    with pytest.raises(ValueError, match="does not name the ledger's method"):
        _credential(ledger(), scoring_method=SCORING_METHOD_V3)
    for name in V2_NAMES:
        with pytest.raises(ValueError, match="does not name the ledger's method"):
            _credential(pair_ledger(), scoring_method=name)
    led = pair_ledger()
    assert _credential(led, scoring_method=SCORING_METHOD_V3) == _credential(led)


# ── INLINE only ───────────────────────────────────────────────────────


def test_a_pointer_credential_is_not_minted_for_it() -> None:
    with pytest.raises(ValueError, match="subject's own ledger"):
        _credential(pair_ledger(), ledger_uri="https://chapter.example/ledger.json")


def test_pointer_mode_refuses_it_before_fetching() -> None:
    """Built by hand, since the issuer refuses: a signed pointer credential that
    names sm-rep/0.3. There is no ledger-wide 0.3 score to hold it to."""
    led = pair_ledger()
    as_v2 = {**led, "scoring_method": NEUTRAL_SCORING_METHOD_V2}
    vc = _credential(as_v2, ledger_uri="https://chapter.example/ledger.json")
    forged = copy.deepcopy(vc)
    forged["credentialSubject"]["scoring_method"] = SCORING_METHOD_V3
    # Re-sign: the gate must refuse this on the method, not on a broken proof.
    resigned = resign(forged, ISSUER_A_SK)
    assert verify_credential_proof(resigned) is True

    def fetch(_uri: str) -> dict[str, Any]:
        raise AssertionError("the ledger must not be fetched")

    result = admit_over_published_ledger(
        resigned,
        policy=policy(required_scoring_method=SCORING_METHOD_V3),
        presenter_did=SUBJECT,
        fetch=fetch,
        is_valid=always,
        now=NOW,
    )
    assert (result.ok, result.stage) == (False, "scoring_method_unsupported")
    assert "inline" in result.detail


# ── VECTOR ────────────────────────────────────────────────────────────


def test_the_stored_vector_is_what_the_generator_writes() -> None:
    assert PAIR_VECTOR.read_text(encoding="utf-8") == _dump(pair_vector())


def test_the_stored_vector_reaches_its_verdicts() -> None:
    vector = json.loads(PAIR_VECTOR.read_text(encoding="utf-8"))
    vc, led = vector["credential"], vector["ledger"]
    assert verify_credential_proof(vc) is True
    assert vc["credentialSubject"]["scoring_method"] == "sm-rep/0.3"
    assert vector["score_under_sm_rep_0_2"] > vc["credentialSubject"]["reputation_score"]
    policies: dict[str, dict[str, Any]] = {
        "policy_requires_sm_rep_0_3": {"required_scoring_method": "sm-rep/0.3"},
        "policy_requires_sm_rep_0_2_and_adds_0_3": {"additional_scoring_methods": {"sm-rep/0.3"}},
        "policy_default": {},
    }
    assert set(policies) == set(vector["expected"])
    for name, policy_kw in policies.items():
        result = admit(
            vc,
            policy=policy(**policy_kw),
            presenter_did=vector["inputs"]["presenter_did"],
            ledger=led,
            is_valid=always,
            now=vector["inputs"]["now"],
        )
        assert result.stage == vector["expected"][name], name

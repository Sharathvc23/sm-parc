"""Renamed scoring methods (0.5.0): ``sm-rep/0.2`` is written, ``nanda-rep/0.2``
is still admitted as the same method.

Assumptions under test: the gate compares the credential's method with the
policy's under either name; the credential mirrors the ledger's own method and
never rewrites it; the gate does not depend on which sm-arp release named the
ledger (before sm-arp 0.6.0 it writes the old names).

Ways to get a wrong answer without an exception, each tested below:
- admitting the un-corroborated method because its old name is not recognised as
  the 0.1 method (it must be rejected under either name);
- treating a string that merely resembles an old name as an alias;
- rewriting a stored ``nanda-rep/0.2`` subject to the new name, which breaks the
  issuer's Ed25519 proof over it.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from sm_parc import (
    LEGACY_SCORING_METHOD,
    LEGACY_SCORING_METHOD_V2,
    SCORING_METHOD,
    SCORING_METHOD_ALIASES,
    SCORING_METHOD_V2,
    admit,
    build_reputation_credential,
    canonical_scoring_method,
    same_scoring_method,
    verify_credential_proof,
)
from tests.pq_support import (
    ISSUER_A_SK,
    LEGACY_PLAIN_VECTOR,
    NOW,
    SM_REP_PLAIN_VECTOR,
    SUBJECT,
    VALID_FROM,
    VALID_UNTIL,
    always,
    ledger,
    load_vector,
    policy,
)


def _credential(led: dict[str, Any]) -> dict[str, Any]:
    return build_reputation_credential(
        ledger=led,
        issuer_sk=ISSUER_A_SK,
        valid_from=VALID_FROM,
        valid_until=VALID_UNTIL,
        credential_id="urn:uuid:00000000-0000-4000-8000-0000000000aa",
    )


def _admit(vc: dict[str, Any], led: dict[str, Any], **policy_kw: Any) -> Any:
    return admit(
        vc,
        policy=policy(**policy_kw),
        presenter_did=SUBJECT,
        ledger=led,
        is_valid=always,
        now=NOW,
    )


# ── names and mapping: boundaries first ────────────────────────────────


def test_names() -> None:
    assert (SCORING_METHOD, SCORING_METHOD_V2) == ("sm-rep/0.1", "sm-rep/0.2")
    assert (LEGACY_SCORING_METHOD, LEGACY_SCORING_METHOD_V2) == ("nanda-rep/0.1", "nanda-rep/0.2")
    assert SCORING_METHOD_ALIASES == {
        "nanda-rep/0.1": "sm-rep/0.1",
        "nanda-rep/0.2": "sm-rep/0.2",
    }


@pytest.mark.parametrize(
    "value",
    ["", "sm-rep/0.3", "nanda-rep/0.3", "NANDA-REP/0.2", " nanda-rep/0.2", "rep/0.2"],
)
def test_lookalikes_are_not_aliases(value: str) -> None:
    assert canonical_scoring_method(value) == value
    assert same_scoring_method(value, SCORING_METHOD_V2) is False


@pytest.mark.parametrize("value", [None, 0.2, b"sm-rep/0.2", ["sm-rep/0.2"], {"m": 1}])
def test_non_strings_never_match(value: object) -> None:
    # An unhashable value must not raise in the alias lookup.
    assert canonical_scoring_method(value) is value
    assert same_scoring_method(value, SCORING_METHOD_V2) is False
    assert same_scoring_method(SCORING_METHOD_V2, value) is False


def test_mapping() -> None:
    assert canonical_scoring_method("nanda-rep/0.2") == "sm-rep/0.2"
    assert canonical_scoring_method("nanda-rep/0.1") == "sm-rep/0.1"
    assert same_scoring_method("nanda-rep/0.2", "sm-rep/0.2")
    assert same_scoring_method("sm-rep/0.2", "nanda-rep/0.2")
    assert not same_scoring_method("nanda-rep/0.1", "sm-rep/0.2")
    assert not same_scoring_method("nanda-rep/0.2", "sm-rep/0.1")


# ── the gate: sad paths first ──────────────────────────────────────────


@pytest.mark.parametrize("method", [LEGACY_SCORING_METHOD, SCORING_METHOD])
def test_uncorroborated_method_is_rejected_under_either_name(method: str) -> None:
    led = ledger(method=method)
    result = _admit(_credential(led), led)
    assert not result.ok
    assert result.stage == "scoring_method_unsupported"


@pytest.mark.parametrize("method", ["nanda-rep/0.3", "sm-rep/0.3", "NANDA-REP/0.2"])
def test_unknown_method_is_rejected(method: str) -> None:
    led = ledger(method=method)
    result = _admit(_credential(led), led)
    assert not result.ok
    assert result.stage == "scoring_method_unsupported"


def test_non_string_method_is_a_rejection_not_a_crash() -> None:
    """A signed credential whose method is a list: the alias lookup must not raise
    on an unhashable value, and the gate must refuse it."""
    led = ledger()
    led["scoring_method"] = ["sm-rep/0.2"]
    vc = _credential(led)
    assert verify_credential_proof(vc) is True
    result = _admit(vc, led)
    assert not result.ok
    assert result.stage == "scoring_method_unsupported"


@pytest.mark.parametrize("method", [LEGACY_SCORING_METHOD_V2, SCORING_METHOD_V2])
@pytest.mark.parametrize("required", [LEGACY_SCORING_METHOD_V2, SCORING_METHOD_V2])
def test_corroborated_method_is_admitted_under_either_name(method: str, required: str) -> None:
    led = ledger(method=method)
    vc = _credential(led)
    assert vc["credentialSubject"]["scoring_method"] == method  # mirrored, not rewritten
    result = _admit(vc, led, required_scoring_method=required)
    assert result.ok, result


def test_default_policy_requires_the_new_name() -> None:
    assert policy().required_scoring_method == "sm-rep/0.2"


# ── the credential: what is written ────────────────────────────────────


def test_ledger_without_a_method_gets_the_new_name() -> None:
    led = ledger()
    del led["scoring_method"]
    assert _credential(led)["credentialSubject"]["scoring_method"] == "sm-rep/0.2"


def test_default_fixture_ledger_carries_the_new_name() -> None:
    assert ledger()["scoring_method"] == "sm-rep/0.2"


# ── stored credentials ─────────────────────────────────────────────────


def test_stored_legacy_credential_is_still_admitted() -> None:
    vector = load_vector(LEGACY_PLAIN_VECTOR)
    vc = vector["credential"]
    assert vc["credentialSubject"]["scoring_method"] == "nanda-rep/0.2"
    assert verify_credential_proof(vc) is True
    assert _admit(vc, vector["ledger"]).ok


def test_stored_new_credential_is_admitted() -> None:
    vector = load_vector(SM_REP_PLAIN_VECTOR)
    vc = vector["credential"]
    assert vc["credentialSubject"]["scoring_method"] == "sm-rep/0.2"
    assert verify_credential_proof(vc) is True
    assert _admit(vc, vector["ledger"]).ok


def test_rewriting_a_signed_legacy_name_breaks_the_proof() -> None:
    vc = copy.deepcopy(load_vector(LEGACY_PLAIN_VECTOR)["credential"])
    vc["credentialSubject"]["scoring_method"] = "sm-rep/0.2"
    assert verify_credential_proof(vc) is False

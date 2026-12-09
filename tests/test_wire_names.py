"""Two-phase rename of the scoring methods (phase 1 in 0.5.x).

``nanda-rep/0.1`` -> ``sm-rep/0.1`` and ``nanda-rep/0.2`` -> ``sm-rep/0.2``. In
0.5.x credentials and policies are written with the old names by default, exactly
as 0.4.x wrote them; the new names are opt-in; the gate admits both names and
refuses any other.

Assumptions under test: the gate compares the credential's method with the
policy's under either name; the credential copies the ledger's method as written
unless the issuer opts in to the other name of the same method; sm-parc's defaults
do not depend on the installed sm-arp.

Ways to get a wrong answer without an exception, each tested below:
- admitting the un-corroborated method because its other name is not recognised;
- treating a look-alike, or an unknown name equal on both sides, as a method;
- rewriting a stored ``nanda-rep/0.2`` subject, which breaks the issuer's proof;
- an opt-in that relabels a 0.1 ledger as the 0.2 method.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

import sm_parc.scoring
from sm_parc import (
    KNOWN_SCORING_METHODS,
    LEGACY_SCORING_METHOD,
    LEGACY_SCORING_METHOD_V2,
    NEUTRAL_SCORING_METHOD,
    NEUTRAL_SCORING_METHOD_V2,
    SCORING_METHOD,
    SCORING_METHOD_ALIASES,
    SCORING_METHOD_V2,
    AdmissionPolicy,
    admit,
    build_reputation_credential,
    canonical_scoring_method,
    is_known_scoring_method,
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


def _credential(led: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return build_reputation_credential(
        ledger=led,
        issuer_sk=ISSUER_A_SK,
        valid_from=VALID_FROM,
        valid_until=VALID_UNTIL,
        credential_id="urn:uuid:00000000-0000-4000-8000-0000000000aa",
        **kw,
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


# ── names: boundaries first ────────────────────────────────────────────


def test_defaults_are_the_old_names_in_phase_one() -> None:
    assert (SCORING_METHOD, SCORING_METHOD_V2) == ("nanda-rep/0.1", "nanda-rep/0.2")
    assert (LEGACY_SCORING_METHOD, LEGACY_SCORING_METHOD_V2) == (SCORING_METHOD, SCORING_METHOD_V2)
    assert (NEUTRAL_SCORING_METHOD, NEUTRAL_SCORING_METHOD_V2) == ("sm-rep/0.1", "sm-rep/0.2")
    assert SCORING_METHOD_ALIASES == {
        "nanda-rep/0.1": "sm-rep/0.1",
        "nanda-rep/0.2": "sm-rep/0.2",
    }
    assert {
        "nanda-rep/0.1",
        "nanda-rep/0.2",
        "sm-rep/0.1",
        "sm-rep/0.2",
        "sm-rep/0.3",  # defined after the rename: one name (tests/test_pair_scoring.py)
    } == KNOWN_SCORING_METHODS


def test_defaults_do_not_come_from_sm_arp() -> None:
    """sm-parc's names are literals in sm_parc.scoring; nothing there imports sm-arp."""
    source = Path(sm_parc.scoring.__file__).read_text(encoding="utf-8")
    assert "sm_arp" not in source.replace("``sm_arp.vrp``", "")
    assert AdmissionPolicy().required_scoring_method == "nanda-rep/0.2"


LOOKALIKES = ["", "sm-rep/0.4", "nanda-rep/0.3", "SM-REP/0.3", " nanda-rep/0.2", "rep/0.2"]


@pytest.mark.parametrize("value", LOOKALIKES)
def test_lookalikes_are_not_methods(value: str) -> None:
    assert canonical_scoring_method(value) == value
    assert is_known_scoring_method(value) is False
    assert same_scoring_method(value, SCORING_METHOD_V2) is False
    assert same_scoring_method(value, value) is False  # unknown never matches itself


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


@pytest.mark.parametrize("method", [LEGACY_SCORING_METHOD, NEUTRAL_SCORING_METHOD])
def test_uncorroborated_method_is_rejected_under_either_name(method: str) -> None:
    led = ledger(method=method)
    result = _admit(_credential(led), led)
    assert not result.ok
    assert result.stage == "scoring_method_unsupported"


@pytest.mark.parametrize("method", ["nanda-rep/0.3", "sm-rep/0.4", "NANDA-REP/0.2"])
def test_unknown_method_is_rejected(method: str) -> None:
    led = ledger(method=method)
    result = _admit(_credential(led), led)
    assert not result.ok
    assert result.stage == "scoring_method_unsupported"


def test_unknown_method_is_rejected_even_when_the_policy_names_it() -> None:
    led = ledger(method="sm-rep/0.4")
    result = _admit(_credential(led), led, required_scoring_method="sm-rep/0.4")
    assert not result.ok
    assert result.stage == "scoring_method_unsupported"


def test_non_string_method_is_a_rejection_not_a_crash() -> None:
    led = ledger()
    led["scoring_method"] = ["sm-rep/0.2"]
    vc = _credential(led)
    assert verify_credential_proof(vc) is True
    result = _admit(vc, led)
    assert not result.ok
    assert result.stage == "scoring_method_unsupported"


@pytest.mark.parametrize("method", [LEGACY_SCORING_METHOD_V2, NEUTRAL_SCORING_METHOD_V2])
@pytest.mark.parametrize("required", [LEGACY_SCORING_METHOD_V2, NEUTRAL_SCORING_METHOD_V2])
def test_corroborated_method_is_admitted_under_either_name(method: str, required: str) -> None:
    led = ledger(method=method)
    vc = _credential(led)
    assert vc["credentialSubject"]["scoring_method"] == method  # copied, not rewritten
    result = _admit(vc, led, required_scoring_method=required)
    assert result.ok, result


# ── writing: phase 1 defaults; new names opt-in ───────────────────────


def test_default_credential_carries_the_old_name() -> None:
    assert ledger()["scoring_method"] == "nanda-rep/0.2"
    assert _credential(ledger())["credentialSubject"]["scoring_method"] == "nanda-rep/0.2"


@pytest.mark.parametrize("opt_in", [None, NEUTRAL_SCORING_METHOD_V2, SCORING_METHOD_V2])
def test_ledger_without_a_method_is_refused(opt_in: str | None) -> None:
    """sm-arp scores a method-less ledger with the 0.1 formula, so the builder must
    not label it 0.2, with or without the opt-in."""
    led = ledger()
    del led["scoring_method"]
    with pytest.raises(ValueError, match="no scoring_method"):
        _credential(led, scoring_method=opt_in)


def test_ledger_with_a_null_method_is_refused() -> None:
    led = ledger()
    led["scoring_method"] = None
    with pytest.raises(ValueError):
        _credential(led, scoring_method=NEUTRAL_SCORING_METHOD_V2)


def test_opt_in_writes_the_new_name_over_an_old_name_ledger() -> None:
    led = ledger()  # labelled nanda-rep/0.2, as sm-arp 0.5.2 writes it
    vc = _credential(led, scoring_method=NEUTRAL_SCORING_METHOD_V2)
    assert vc["credentialSubject"]["scoring_method"] == "sm-rep/0.2"
    assert led["scoring_method"] == "nanda-rep/0.2"  # the ledger is not touched
    assert _admit(vc, led).ok


def test_opt_in_without_a_change_is_byte_identical_to_the_default() -> None:
    led = ledger()
    assert _credential(led, scoring_method=SCORING_METHOD_V2) == _credential(led)


@pytest.mark.parametrize("name", ["sm-rep/0.4", "NANDA-REP/0.2", ""])
def test_opt_in_refuses_an_unknown_name(name: str) -> None:
    with pytest.raises(ValueError, match="unknown scoring method"):
        _credential(ledger(), scoring_method=name)


@pytest.mark.parametrize("name", [LEGACY_SCORING_METHOD, NEUTRAL_SCORING_METHOD])
def test_opt_in_cannot_relabel_the_method(name: str) -> None:
    """The opt-in picks another NAME of the ledger's method, never another method."""
    with pytest.raises(ValueError, match="does not name the ledger's method"):
        _credential(ledger(), scoring_method=name)
    with pytest.raises(ValueError, match="does not name the ledger's method"):
        _credential(ledger(method=LEGACY_SCORING_METHOD), scoring_method=NEUTRAL_SCORING_METHOD_V2)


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


def test_default_output_rebuilds_the_legacy_vector() -> None:
    """Phase 1: the default ledger fixture and the default credential reproduce the
    credential 0.4.x wrote, byte for byte."""
    vector = load_vector(LEGACY_PLAIN_VECTOR)
    assert ledger() == vector["ledger"]
    vc = build_reputation_credential(
        ledger=ledger(),
        issuer_sk=bytes.fromhex(vector["inputs"]["issuer_sk_hex"]),
        valid_from=vector["inputs"]["valid_from"],
        valid_until=vector["inputs"]["valid_until"],
        credential_id=vector["inputs"]["credential_id"],
    )
    assert vc == vector["credential"]


def test_rewriting_a_signed_legacy_name_breaks_the_proof() -> None:
    vc = copy.deepcopy(load_vector(LEGACY_PLAIN_VECTOR)["credential"])
    vc["credentialSubject"]["scoring_method"] = "sm-rep/0.2"
    assert verify_credential_proof(vc) is False

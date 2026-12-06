"""Hostile input is a rejection, never an exception.

The credential and the ledger are the sender's data. Every verify function must
return a rejection for wrong-typed, oversized or unprocessable fields, including
fields that existed before post-quantum signatures. None of these tests needs the
``pq`` extra, so they run in both CI configurations.
"""

from __future__ import annotations

from typing import Any

import pytest

from sm_parc import (
    PQ_EXTENSION_KEY,
    PQ_POLICIES,
    AdmissionResult,
    admit,
    admit_over_published_ledger,
    verify_credential,
    verify_credential_proof,
)
from tests.pq_support import (
    ISSUER_A,
    ISSUER_A_SK,
    NOW,
    SUBJECT,
    always,
    credential,
    ledger,
    policy,
    resign,
)

LEDGER_URI = "https://ledger.example/community.json"


def _inline(vc: dict[str, Any], **kw: Any) -> AdmissionResult:
    kw.setdefault("policy", policy())
    kw.setdefault("presenter_did", SUBJECT)
    kw.setdefault("ledger", ledger())
    kw.setdefault("is_valid", always)
    kw.setdefault("now", NOW)
    return admit(vc, **kw)


def _pointer(vc: dict[str, Any], **kw: Any) -> AdmissionResult:
    published = {LEDGER_URI: ledger()}
    kw.setdefault("policy", policy())
    kw.setdefault("presenter_did", SUBJECT)
    kw.setdefault("fetch", published.__getitem__)
    kw.setdefault("is_valid", always)
    kw.setdefault("now", NOW)
    return admit_over_published_ledger(vc, **kw)


# ── the credential ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "vc",
    [
        None,
        [],
        "credential",
        {},
        {"issuer": 5, "proof": {}},
        {"issuer": ISSUER_A, "proof": []},
        {"issuer": ISSUER_A, "proof": {"proofValue": 5}},
        {"issuer": "did:key:z" + "1" * 1_000_000, "proof": {"proofValue": "AA=="}},
        {"issuer": ISSUER_A, "proof": {"proofValue": "A" * 1_000_000}},
        {"issuer": ISSUER_A, "proof": {"proofValue": "AA=="}, PQ_EXTENSION_KEY: {"v": 1}},
    ],
    ids=lambda v: repr(v)[:40],
)
def test_hostile_credential_is_rejected_not_raised(vc: Any) -> None:
    for pq_policy in PQ_POLICIES:
        result = verify_credential(vc, pq_policy=pq_policy)
        assert not result.ok and result.stage == "signature"
    assert verify_credential_proof(vc) is False


# ── the ledger ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "receipts",
    [
        [1, 2, 3],
        ["receipt", None, []],
        [{"action": {}, "issued_at": 5}, {"action": {}, "issued_at": "x"}, {"action": {}}],
    ],
    ids=["ints", "mixed", "unsortable"],
)
def test_hostile_inline_ledger_is_rejected(receipts: list[Any]) -> None:
    vc = credential()
    vc["credentialSubject"]["receipt_count"] = len(receipts)
    resign(vc, ISSUER_A_SK)
    result = _inline(vc, ledger={"subject": SUBJECT, "receipts": receipts})
    assert not result.ok
    assert result.stage in {"malformed", "ledger_subject_mismatch", "root_mismatch"}


def test_unsortable_ledger_does_not_raise() -> None:
    receipts = [
        {"action": {}, "issued_at": 5, "issuer_did": SUBJECT},
        {"action": {}, "issued_at": "x", "issuer_did": SUBJECT},
    ]
    vc = credential()
    vc["credentialSubject"]["receipt_count"] = 2
    resign(vc, ISSUER_A_SK)
    result = _inline(vc, ledger={"receipts": receipts})
    assert (result.ok, result.stage) == (False, "malformed")


@pytest.mark.parametrize("published", [None, "ledger", [], {"receipts": [7]}])
def test_hostile_published_ledger_is_rejected(published: Any) -> None:
    result = _pointer(credential(ledger_uri=LEDGER_URI), fetch=lambda uri: published)
    assert not result.ok and result.stage in {"root_mismatch", "malformed"}


def test_non_object_presented_ledger_is_rejected() -> None:
    result = _inline(credential(), ledger="not a ledger")  # type: ignore[arg-type]
    assert (result.ok, result.stage) == (False, "root_mismatch")


def test_is_valid_that_raises_is_a_rejection() -> None:
    def broken(_r: dict[str, Any]) -> bool:
        raise RuntimeError("receipt verifier crashed")

    result = _inline(credential(), is_valid=broken)
    assert (result.ok, result.stage) == (False, "malformed")


def test_fetch_errors_still_reach_the_caller() -> None:
    def offline(uri: str) -> dict[str, Any]:
        raise ConnectionError(uri)

    with pytest.raises(ConnectionError):
        _pointer(credential(ledger_uri=LEDGER_URI), fetch=offline)

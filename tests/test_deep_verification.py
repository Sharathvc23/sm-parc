"""Edges found by the 2026-12 verification pass: issuer keys that identify nobody,
canonical base64 proofs, pointer-mode rates and validity threshold, inclusive
thresholds and windows, integers beyond 2^53, and inclusion proofs checked
against an independent Merkle implementation."""

from __future__ import annotations

import base64
import copy
import hashlib
import os
from typing import Any

import base58
import jcs
import pytest
from sm_arp.vrp import SCORING_METHOD_V2 as ARP_SCORING_METHOD_V2

from examples.published_ledger_admission import (
    CITY_A_DID as P_CITY_A_DID,
)
from examples.published_ledger_admission import (
    CITY_A_SK as P_CITY_A_SK,
)
from examples.published_ledger_admission import (
    COMMUNITY_URI,
    issue_pointer_credential,
    published_store,
)
from examples.published_ledger_admission import (
    HONEST_DID as P_HONEST_DID,
)
from examples.published_ledger_admission import NOW as P_NOW
from examples.two_city_admission import (
    CITY_A_DID,
    HONEST_DID,
    NOW,
    VALID_FROM,
    VALID_UNTIL,
    always_valid,
    city_a_issues,
    honest_receipts,
)
from sm_parc import (
    AdmissionPolicy,
    admit,
    admit_over_published_ledger,
    build_reputation_credential,
    verify_credential,
)
from sm_parc.credential import ed25519_key_problem
from sm_parc.disclosure import inclusion_proof, verify_inclusion

_SMALL_ORDER = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]
CONSTANT_SIG = base64.b64encode((1).to_bytes(32, "little") + bytes(32)).decode()


# ── issuer keys and proofs ──────────────────────────────────────────


@pytest.mark.parametrize("key_hex", _SMALL_ORDER)
def test_constant_proof_under_a_small_order_issuer_verifies_nothing(key_hex: str) -> None:
    key = bytes.fromhex(key_hex)
    assert ed25519_key_problem(key) is not None
    did = "did:key:z" + base58.b58encode(b"\xed\x01" + key).decode()
    for i in range(10):
        vc = {
            "id": f"urn:x:{i}",
            "issuer": did,
            "validFrom": VALID_FROM,
            "validUntil": VALID_UNTIL,
            "credentialSubject": {
                "id": HONEST_DID,
                "reputation_score": 1e9,
                "n": os.urandom(4).hex(),
            },
            "proof": {
                "type": "Ed25519Signature2020",
                "verificationMethod": did,
                "proofValue": CONSTANT_SIG,
            },
        }
        assert verify_credential(vc, pq_policy="classical").ok is False


def test_non_canonical_keys_are_refused_and_real_keys_are_not() -> None:
    p = 2**255 - 19
    for y in range(p, 2**255):
        assert ed25519_key_problem(y.to_bytes(32, "little")) is not None
    for seed in range(50):
        did = artifact_for(f"k{seed}")["vc"]["issuer"]
        assert ed25519_key_problem(base58.b58decode(did[9:])[2:]) is None


def artifact_for(cred_id: str) -> dict[str, Any]:
    return city_a_issues(subject_did=HONEST_DID, receipts=honest_receipts(), cred_id=cred_id)


def test_proof_value_must_be_canonical_base64() -> None:
    vc = artifact_for("urn:x:b64")["vc"]
    pv = vc["proof"]["proofValue"]
    assert verify_credential(vc, pq_policy="classical").ok
    for bad in (pv[:10] + "\n" + pv[10:], pv[:10] + "*" + pv[10:], pv.rstrip("=")):
        tampered = {**vc, "proof": {**vc["proof"], "proofValue": bad}}
        assert verify_credential(tampered, pq_policy="classical").ok is False


def test_integers_beyond_2_53_cannot_be_signed() -> None:
    """jcs 0.2 rounded them, so two different integers had the same signature."""
    with pytest.raises(ValueError):
        jcs.canonicalize({"n": 2**53 + 1})
    ledger = {"subject": HONEST_DID, "receipt_count": 2**53 + 1, "scoring_method": "sm-rep/0.2"}
    with pytest.raises(ValueError):
        build_reputation_credential(
            ledger=ledger, issuer_sk=b"\x07" * 32, valid_from=VALID_FROM, valid_until=VALID_UNTIL
        )


# ── inline gate: thresholds, tolerance and window are inclusive and exact ──


def _inline(policy_kw: dict[str, Any], *, now: str = NOW, mutate: Any = None) -> str:
    art = artifact_for("urn:x:inline")
    policy = AdmissionPolicy(trusted_issuers={CITY_A_DID}, **policy_kw)
    return admit(
        art["vc"],
        policy=policy,
        presenter_did=HONEST_DID,
        ledger=art["ledger"],
        is_valid=always_valid,
        now=now,
    ).stage


def test_inline_thresholds_are_inclusive() -> None:
    vc = artifact_for("urn:x:inline")["vc"]
    score = vc["credentialSubject"]["reputation_score"]
    validity = vc["credentialSubject"]["validity_rate"]
    assert score > 0
    assert _inline({"min_reputation_score": score}) == "admitted"
    assert _inline({"min_reputation_score": score + 1e-9}) == "below_threshold"
    assert _inline({"min_validity_rate": validity}) == "admitted"
    assert _inline({"min_validity_rate": validity + 1e-9}) == "below_threshold"


def test_window_bounds_are_inclusive() -> None:
    assert _inline({}, now=VALID_FROM) == "admitted"
    assert _inline({}, now=VALID_UNTIL) == "admitted"
    assert _inline({}, now="2026-06-06T23:59:59.999999Z") == "not_yet_valid"
    assert _inline({}, now="2026-07-07T00:00:00.000001Z") == "stale"


def test_score_tolerance_is_applied_both_ways() -> None:
    art = artifact_for("urn:x:tol")
    ledger = copy.deepcopy(art["ledger"])
    signed = art["vc"]["credentialSubject"]["reputation_score"]
    for delta, ok in ((0.0, True), (1e-6, False), (-1e-6, False)):
        ledger_vc = build_reputation_credential(
            ledger={**ledger, "reputation_score": signed + delta},
            issuer_sk=_city_a_sk(),
            issuer_did=CITY_A_DID,
            valid_from=VALID_FROM,
            valid_until=VALID_UNTIL,
            credential_id="urn:x:t",
        )
        res = admit(
            ledger_vc,
            policy=AdmissionPolicy(trusted_issuers={CITY_A_DID}),
            presenter_did=HONEST_DID,
            ledger=ledger,
            is_valid=always_valid,
            now=NOW,
        )
        assert res.ok is ok, (delta, res.stage)
        if not ok:
            assert res.stage == "score_mismatch"


def _city_a_sk() -> bytes:
    return hashlib.sha256(b"two-city-demo:city-A-issuer").digest()


# ── pointer mode recomputes every rate and applies the validity threshold ──


def _pointer(policy_kw: dict[str, Any], **ledger_overrides: Any) -> str:
    store = published_store()
    receipts = store[COMMUNITY_URI]["receipts"]
    if ledger_overrides:
        from sm_arp.vrp import build_ledger

        led = build_ledger(
            subject=P_HONEST_DID,
            receipts=receipts,
            is_valid=always_valid,
            as_of=VALID_FROM,
            method=ARP_SCORING_METHOD_V2,
        )
        led.update(ledger_overrides)
        vc = build_reputation_credential(
            ledger=led,
            issuer_sk=P_CITY_A_SK,
            issuer_did=P_CITY_A_DID,
            valid_from=VALID_FROM,
            valid_until=VALID_UNTIL,
            credential_id="urn:x:p",
            ledger_uri=COMMUNITY_URI,
        )
    else:
        vc = issue_pointer_credential(
            issuer_sk=P_CITY_A_SK,
            issuer_did=P_CITY_A_DID,
            subject_did=P_HONEST_DID,
            receipts=receipts,
            ledger_uri=COMMUNITY_URI,
            cred_id="urn:x:p",
        )
    policy = AdmissionPolicy(trusted_issuers={P_CITY_A_DID}, **policy_kw)
    return admit_over_published_ledger(
        vc,
        policy=policy,
        presenter_did=P_HONEST_DID,
        fetch=store.__getitem__,
        is_valid=always_valid,
        now=P_NOW,
    ).stage


def test_pointer_mode_genuine_credential_is_admitted() -> None:
    assert _pointer({}) == "admitted"


@pytest.mark.parametrize("field", ["validity_rate", "corroboration_rate"])
def test_pointer_mode_signed_rates_must_recompute(field: str) -> None:
    assert _pointer({}, **{field: 0.123}) == "score_mismatch"


def test_pointer_mode_applies_min_validity_rate() -> None:
    assert _pointer({"min_validity_rate": 1.0}) == "admitted"  # the community ledger is all valid
    assert _pointer({"min_validity_rate": 1.0 + 1e-9}) == "below_threshold"


# ── selective disclosure against an independent Merkle implementation ──


def _ref_root(receipts: list[dict[str, Any]]) -> str:
    leaves = [
        hashlib.sha256(jcs.canonicalize(r)).digest()
        for r in sorted(receipts, key=lambda r: (r["issued_at"], r["receipt_id"]))
    ]
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves = [*leaves, leaves[-1]]
        leaves = [
            hashlib.sha256(leaves[i] + leaves[i + 1]).digest() for i in range(0, len(leaves), 2)
        ]
    return "sha256:" + leaves[0].hex()


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9, 16, 17])
def test_every_inclusion_proof_folds_to_the_independent_root(n: int) -> None:
    receipts = [
        {
            "issued_at": f"2026-01-01T00:00:{(7 * i) % 60:02d}Z",
            "receipt_id": f"r{i:03d}",
            "action": {"i": i},
        }
        for i in range(n)
    ]
    root = _ref_root(receipts)
    for r in receipts:
        proof = inclusion_proof(receipts, receipt=r)
        assert verify_inclusion(r, proof, root)
        assert not verify_inclusion({**r, "action": {"i": -1}}, proof, root)
        if proof["path"]:
            flipped = copy.deepcopy(proof)
            step = flipped["path"][0]
            step["position"] = "left" if step["position"] == "right" else "right"
            if step["sibling"] != hashlib.sha256(jcs.canonicalize(r)).hexdigest():
                assert not verify_inclusion(r, flipped, root)


# ── boundaries pinned by mutations that otherwise survived ──────────


def test_pointer_threshold_is_inclusive_and_budget_exact() -> None:
    from sm_parc import subject_severed_score

    store = published_store()
    receipts = store[COMMUNITY_URI]["receipts"]
    severed = subject_severed_score(receipts, subject=P_HONEST_DID, is_valid=always_valid)
    assert severed > 0
    assert _pointer({"min_reputation_score": severed}) == "admitted"
    assert _pointer({"min_reputation_score": severed + 1e-9}) == "below_threshold"
    assert _pointer({"max_ledger_receipts": len(receipts)}) == "admitted"
    assert _pointer({"max_ledger_receipts": len(receipts) - 1}) == "ledger_too_large"


def test_inline_count_must_match_exactly() -> None:
    art = artifact_for("urn:x:count")
    ledger = copy.deepcopy(art["ledger"])
    ledger["receipts"] = [*ledger["receipts"], ledger["receipts"][-1]]
    res = admit(
        art["vc"],
        policy=AdmissionPolicy(trusted_issuers={CITY_A_DID}),
        presenter_did=HONEST_DID,
        ledger=ledger,
        is_valid=always_valid,
        now=NOW,
    )
    assert res.stage == "count_mismatch"


def test_an_anchor_counts_only_through_a_valid_receipt() -> None:
    from sm_parc.admission import _involves_anchor

    receipts = [{"issuer_did": "did:key:zAnchor", "action": {"category": "purchase"}}]
    assert _involves_anchor(receipts, {"did:key:zAnchor"}, is_valid=lambda r: True)
    assert not _involves_anchor(receipts, {"did:key:zAnchor"}, is_valid=lambda r: False)


def test_a_zero_length_window_is_allowed_and_inclusive() -> None:
    from datetime import datetime

    from sm_parc.credential import _inside_window

    vc = build_reputation_credential(
        ledger={"subject": HONEST_DID, "scoring_method": "sm-rep/0.2"},
        issuer_sk=b"\x07" * 32,
        valid_from=VALID_FROM,
        valid_until=VALID_FROM,
    )
    at = datetime.fromisoformat(VALID_FROM)
    assert _inside_window(vc, at)

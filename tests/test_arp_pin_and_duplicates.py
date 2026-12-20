"""Two admission holes found by the 2026-12 independent review.

1. Corroboration forged under a key that identifies nobody. Under sm-arp 0.4.0 an
   agent could sign receipts naming the neutral-point did (the Ed25519 identity
   point) as its counterparty, with the constant witness signature R = identity,
   S = 0. Every such receipt counted as corroborated, so the nanda-rep/0.2 score
   rose from 0 to 50 with no counterparty at all. sm-arp 0.5.2 refuses small-order
   keys, and sm-parc now requires it.
2. A ledger that lists the same receipt twice. The Merkle root duplicates the last
   node of an odd level, so ``[a, b, c, c]`` has the root of ``[a, b, c]``, and the
   repeat raised the recomputed score. Both gates now refuse it (``malformed``).
"""

from __future__ import annotations

import base64
import copy
import hashlib
from importlib.metadata import requires, version
from typing import Any

import base58
import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version
from sm_arp import Identity, issue_receipt, verify_receipt, vrp

from sm_parc import (
    AdmissionPolicy,
    admit,
    admit_over_published_ledger,
    build_reputation_credential,
)
from sm_parc.admission import _repeated_receipt
from sm_parc.credential import did_from_private_key

NEUTRAL = (1).to_bytes(32, "little")
NEUTRAL_DID = "did:key:z" + base58.b58encode(b"\xed\x01" + NEUTRAL).decode()
CONSTANT_SIG = base64.b64encode(NEUTRAL + bytes(32)).decode()
VF, VU, NOW = "2026-06-01T00:00:00Z", "2026-07-01T00:00:00Z", "2026-06-02T00:00:00Z"
URI = "https://ledger.example/community"
ISSUER_SK = hashlib.sha256(b"sm-parc review issuer").digest()
ISSUER_DID = did_from_private_key(ISSUER_SK)
AGENT = Identity.from_seed(b"\x31" * 32)
OTHER = Identity.from_seed(b"\x32" * 32)
PRINCIPAL = Identity.from_seed(b"\x33" * 32)
COUNTERPARTIES = [Identity.from_seed(bytes([0x40 + i]) * 32) for i in range(3)]


def arp_valid(r: dict[str, Any]) -> bool:
    return verify_receipt(r, mode="tolerant").ok


def receipt(
    issuer: Identity,
    i: int,
    *,
    counterparty: str | None = None,
    witness: Identity | None = None,
    witness_sig: str | None = None,
) -> dict[str, Any]:
    action: dict[str, Any] = {
        "category": "purchase",
        "human_summary": f"r{i}",
        "outcome": "completed",
    }
    if counterparty:
        action["counterparty_did"] = counterparty
    r = issue_receipt(
        issuer,
        principal_did=PRINCIPAL.did,
        action=action,
        issued_at=f"2026-05-{1 + i % 28:02d}T00:00:00Z",
        receipt_id=f"00000000-0000-4000-8000-{i:012d}",
    )
    if witness is not None or witness_sig is not None:
        sig = witness_sig or base64.b64encode(witness.sign(vrp._corroboration_payload(r))).decode()  # type: ignore[union-attr]
        r = copy.deepcopy(r)
        r.setdefault("evidence", {})["witness_signatures"] = [
            {"witness_did": counterparty, "signature": sig}
        ]
    return r


def corroborated(issuer: Identity, i: int) -> dict[str, Any]:
    cp = COUNTERPARTIES[i % len(COUNTERPARTIES)]
    return receipt(issuer, i, counterparty=cp.did, witness=cp)


def ledger_of(receipts: list[dict[str, Any]], subject: str = AGENT.did) -> dict[str, Any]:
    """A nanda-rep/0.2 ledger over ``receipts`` built field by field, so that it can
    hold a repeated receipt (``vrp.build_ledger`` refuses one since sm-arp 0.5.2)."""
    keys = [(r["issuer_did"], r["receipt_id"]) for r in receipts]
    distinct = [r for i, r in enumerate(receipts) if keys[i] not in keys[:i]]
    led = vrp.build_ledger(
        subject=subject, receipts=distinct, is_valid=arp_valid, as_of=VF, method="nanda-rep/0.2"
    )
    led = copy.deepcopy(led)
    led["receipts"] = list(receipts)
    led["receipt_count"] = len(receipts)
    led["behavioral_merkle_root"] = vrp.behavioral_merkle_root(receipts)
    led["reputation_score"] = vrp.reputation_score_v2(receipts, is_valid=arp_valid)
    led["validity_rate"] = vrp.validity_rate(receipts, is_valid=arp_valid)
    led["corroboration_rate"] = vrp.corroboration_rate(receipts, is_valid=arp_valid)
    return led


def policy(min_score: float = 5.0) -> AdmissionPolicy:
    return AdmissionPolicy(trusted_issuers={ISSUER_DID}, min_reputation_score=min_score)


def admit_inline(led: dict[str, Any], min_score: float = 5.0):
    vc = build_reputation_credential(
        ledger=led, issuer_sk=ISSUER_SK, issuer_did=ISSUER_DID, valid_from=VF, valid_until=VU
    )
    return admit(
        vc,
        policy=policy(min_score),
        presenter_did=AGENT.did,
        ledger=led,
        is_valid=arp_valid,
        now=NOW,
    )


def admit_pointer(led: dict[str, Any], min_score: float = 5.0):
    vc = build_reputation_credential(
        ledger=led,
        issuer_sk=ISSUER_SK,
        issuer_did=ISSUER_DID,
        valid_from=VF,
        valid_until=VU,
        ledger_uri=URI,
    )
    return admit_over_published_ledger(
        vc,
        policy=policy(min_score),
        presenter_did=AGENT.did,
        fetch=lambda _uri: led,
        is_valid=arp_valid,
        now=NOW,
    )


# ── 1. sm-arp >= 0.5.2: no corroboration under a key that identifies nobody ──


def test_sm_parc_requires_sm_arp_0_6_1() -> None:
    reqs = [Requirement(r) for r in requires("sm-parc") or []]
    (arp,) = [r for r in reqs if canonicalize_name(r.name) == "sm-arp"]
    assert {str(s) for s in arp.specifier} == {
        ">=0.6.1",  # the sm-rep/0.3 scorer the gate recomputes with
        "<0.10",
    }
    # Version() reads a pre-release such as 0.9.0rc1, which int() cannot.
    installed = Version(version("sm-arp"))
    assert installed >= Version("0.6.1")
    assert arp.specifier.contains(installed, prereleases=True)


def test_self_corroboration_under_the_neutral_point_key_is_refused() -> None:
    forged = [
        receipt(AGENT, i, counterparty=NEUTRAL_DID, witness_sig=CONSTANT_SIG) for i in range(10)
    ]
    assert all(arp_valid(r) for r in forged)  # the receipts themselves are genuine
    assert not any(vrp.is_corroborated(r) for r in forged)
    assert vrp.reputation_score_v2(forged, is_valid=arp_valid) == 0
    assert vrp.corroboration_rate(forged, is_valid=arp_valid) == 0
    res = admit_inline(ledger_of(forged))
    assert (res.ok, res.stage) == (False, "below_threshold")


def test_genuine_corroboration_still_clears_the_same_threshold() -> None:
    honest = [corroborated(AGENT, i) for i in range(10)]
    assert all(vrp.is_corroborated(r) for r in honest)
    res = admit_inline(ledger_of(honest))
    assert res.ok, res


# ── 2. a ledger that repeats a receipt ───────────────────────────────


@pytest.fixture(scope="module")
def honest() -> list[dict[str, Any]]:
    receipts = [corroborated(AGENT, i) for i in range(3)]
    return sorted(receipts, key=lambda r: (r["issued_at"], r["receipt_id"]))


def test_a_repeated_last_receipt_keeps_the_root_and_raises_the_score(
    honest: list[dict[str, Any]],
) -> None:
    # The reason the gates must check: recomputation alone cannot tell them apart.
    dup = [*honest, honest[-1]]
    assert vrp.behavioral_merkle_root(dup) == vrp.behavioral_merkle_root(honest)
    assert vrp.reputation_score_v2(dup, is_valid=arp_valid) > vrp.reputation_score_v2(
        honest, is_valid=arp_valid
    )


@pytest.mark.parametrize("gate", [admit_inline, admit_pointer], ids=["inline", "pointer"])
def test_a_ledger_that_repeats_its_last_receipt_is_refused(
    gate: Any, honest: list[dict[str, Any]]
) -> None:
    res = gate(ledger_of([*honest, honest[-1]]))
    assert (res.ok, res.stage) == (False, "malformed")
    assert "repeats" in res.detail


@pytest.mark.parametrize("gate", [admit_inline, admit_pointer], ids=["inline", "pointer"])
def test_a_ledger_that_repeats_a_receipt_anywhere_is_refused(
    gate: Any, honest: list[dict[str, Any]]
) -> None:
    res = gate(ledger_of([honest[0], *honest, honest[1]]))
    assert (res.ok, res.stage) == (False, "malformed")


@pytest.mark.parametrize("gate", [admit_inline, admit_pointer], ids=["inline", "pointer"])
def test_a_repeat_with_other_bytes_under_the_same_id_is_refused(
    gate: Any, honest: list[dict[str, Any]]
) -> None:
    # The key is (issuer_did, receipt_id), not the leaf: a second receipt reusing an
    # id is a repeat even when its bytes differ.
    again = copy.deepcopy(honest[-1])
    again["action"]["human_summary"] = "different bytes, same id"
    res = gate(ledger_of([*honest, again]))
    assert (res.ok, res.stage) == (False, "malformed")


@pytest.mark.parametrize("gate", [admit_inline, admit_pointer], ids=["inline", "pointer"])
def test_the_same_ledger_without_the_repeat_is_admitted(
    gate: Any, honest: list[dict[str, Any]]
) -> None:
    res = gate(ledger_of(honest))
    assert res.ok, res


def test_the_same_receipt_id_from_two_issuers_is_not_a_repeat() -> None:
    a, b = receipt(AGENT, 7), receipt(OTHER, 7)
    assert a["receipt_id"] == b["receipt_id"]
    assert _repeated_receipt([a, b]) is None
    assert _repeated_receipt([a, b, a]) is not None


def test_a_pointer_ledger_with_a_shared_id_across_issuers_is_admitted(
    honest: list[dict[str, Any]],
) -> None:
    # A community ledger is multi-issuer: another agent may use the same receipt_id.
    community = [*honest, corroborated(OTHER, 1)]
    assert community[-1]["receipt_id"] in {r["receipt_id"] for r in honest}
    res = admit_pointer(ledger_of(community))
    assert res.ok, res


@pytest.mark.parametrize("rid", [None, 7, ["x"], {"k": 1}])
def test_the_repeat_check_never_raises_on_odd_ids(rid: Any) -> None:
    assert _repeated_receipt([{"issuer_did": AGENT.did, "receipt_id": rid}] * 2) is not None

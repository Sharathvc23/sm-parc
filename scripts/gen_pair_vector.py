"""Write (or with ``--check`` verify) ``vectors/parc/0.1/sm-rep-03-inline-pair.json``.

One ``sm-rep/0.3`` credential over a ledger in which the subject recorded four
interactions: three it issued the first receipt for, and one where the other agent
did and the subject's receipt is the counterpart (it carries the counterpart link).
All four receipts are corroborated. Under ``sm-rep/0.3`` the counterpart earns
nothing, so the score counts three receipts; under ``sm-rep/0.2`` it would count four.

Deterministic: fixed keys, fixed timestamps, Ed25519. Run from the repository root:

    python scripts/gen_pair_vector.py           # write
    python scripts/gen_pair_vector.py --check   # verify the stored file
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import jcs
from sm_arp.vrp import SCORING_METHOD_V3 as ARP_V3
from sm_arp.vrp import build_ledger, cosign_receipt, reputation_score_v2

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sm_parc import SCORING_METHOD_V3, build_reputation_credential
from tests import pq_support as s

PAIR_VECTOR = s.PLAIN_VECTORS_DIR / "sm-rep-03-inline-pair.json"
COUNTERPART_KEY = "stellarminds.ai.counterpart"
CREDENTIAL_ID = "urn:uuid:00000000-0000-4000-8000-000000000003"


def counterpart_receipt() -> dict[str, Any]:
    """The subject's own record of a payment the counterparty already recorded."""
    r: dict[str, Any] = {
        "version": "arp/0.1",
        "receipt_id": "00000009-2222-4222-8222-222222222222",
        "issuer_did": s.SUBJECT,
        "principal_did": s.SUBJECT,
        "issued_at": "2026-06-07T00:00:09Z",
        "action": {
            "category": "payment_received",
            "human_summary": "payment received for stationery order 9",
            "outcome": "completed",
            "counterparty_did": s.COUNTERPARTY,
        },
        "extensions": {
            COUNTERPART_KEY: {
                "v": 1,
                "receipt_hash": hashlib.sha256(b"the counterparty's receipt").hexdigest(),
                "receipt_id": "00000009-3333-4333-8333-333333333333",
                "issuer_did": s.COUNTERPARTY,
            }
        },
        "signature": "AA==",
    }
    r["evidence"] = {"witness_signatures": [cosign_receipt(r, signing_key_bytes=s.COUNTERPARTY_SK)]}
    return r


def pair_ledger() -> dict[str, Any]:
    assert ARP_V3 == SCORING_METHOD_V3
    return build_ledger(
        subject=s.SUBJECT,
        receipts=[s.receipt(0), s.receipt(1), s.receipt(2), counterpart_receipt()],
        is_valid=s.always,
        as_of="2026-06-07T00:00:10Z",
        method=SCORING_METHOD_V3,
    )


def pair_vector() -> dict[str, Any]:
    ledger = pair_ledger()
    vc = build_reputation_credential(
        ledger=ledger,
        issuer_sk=s.ISSUER_A_SK,
        valid_from=s.VALID_FROM,
        valid_until=s.VALID_UNTIL,
        credential_id=CREDENTIAL_ID,
    )
    return {
        "description": "A sm-rep/0.3 credential over a subject's own ledger of four "
        "corroborated receipts, one of which carries the counterpart link. The "
        "counterpart earns nothing: reputation_score counts three receipts. A gate "
        "admits it only under a policy that names sm-rep/0.3 "
        "(required_scoring_method or additional_scoring_methods), and recomputes "
        "it with the 0.3 rules.",
        "inputs": {
            "issuer_sk_hex": s.ISSUER_A_SK.hex(),
            "valid_from": s.VALID_FROM,
            "valid_until": s.VALID_UNTIL,
            "credential_id": CREDENTIAL_ID,
            "presenter_did": s.SUBJECT,
            "now": s.NOW,
        },
        "ledger": ledger,
        "credential": vc,
        "credential_jcs_sha256": hashlib.sha256(jcs.canonicalize(vc)).hexdigest(),
        "proof_value": vc["proof"]["proofValue"],
        "score_under_sm_rep_0_2": reputation_score_v2(ledger["receipts"], is_valid=s.always),
        "expected": {
            "policy_requires_sm_rep_0_3": "admitted",
            "policy_requires_sm_rep_0_2_and_adds_0_3": "admitted",
            "policy_default": "scoring_method_unsupported",
        },
    }


def _dump(obj: dict[str, Any]) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=True) + "\n"


def main(argv: list[str]) -> int:
    text = _dump(pair_vector())
    if "--check" in argv:
        if not PAIR_VECTOR.exists() or PAIR_VECTOR.read_text(encoding="utf-8") != text:
            print(f"{PAIR_VECTOR.name} is not what this script writes; re-run it without --check")
            return 1
        print("1 vector checked")
        return 0
    PAIR_VECTOR.write_text(text, encoding="utf-8")
    print("1 vector written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

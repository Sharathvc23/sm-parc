"""The stored vectors under ``vectors/parc/``.

``vectors/parc/0.1-pq-signatures/`` holds hybrid credentials (and forgeries of
them) with, for each of six verifier configurations, the verdict of
``verify_credential`` and of the admission gate. ``expected_parc_0_3_0`` is what
the released sm-parc 0.3.0 decides; the proof part of it is re-checked here against
a frozen copy of the 0.3.0 check (``tests/verifier_0_3_0.py``).

``vectors/parc/0.1/legacy-01-inline.json`` is a credential made without a
post-quantum signer. Rebuilding it must give the identical bytes: the default
output has not changed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import jcs
import pytest

from sm_parc import (
    PQ_EXTENSION_KEY,
    build_reputation_credential,
    pq_signing_input,
    verify_credential,
)
from tests import verifier_0_3_0
from tests.pq_support import PLAIN_VECTORS_DIR, PQ_VECTORS_DIR, load_vector, require_pq
from tests.pq_vector_eval import CONFIGURATIONS, evaluate

PQ_VECTOR_PATHS = sorted(PQ_VECTORS_DIR.glob("*.json"))
LEGACY_PATH = PLAIN_VECTORS_DIR / "legacy-01-inline.json"


def _cases() -> list[Any]:
    return [
        pytest.param(path, name, id=f"{path.stem}/{name}")
        for path in PQ_VECTOR_PATHS
        for name in load_vector(path)["expected"]
    ]


def test_the_vector_set_is_complete() -> None:
    assert len(PQ_VECTOR_PATHS) == 10
    for path in PQ_VECTOR_PATHS:
        assert set(load_vector(path)["expected"]) == set(CONFIGURATIONS), path.name


@pytest.mark.parametrize(("path", "name"), _cases())
def test_vector_verdict(path: Path, name: str) -> None:
    require_pq()
    vector = load_vector(path)
    want = vector["expected"][name]
    got = evaluate(vector, name)
    assert got["credential"] == want
    assert got["admission"] == ("admitted" if want["ok"] else want["stage"])


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=lambda p: p.stem)
def test_vector_signing_input_digest(path: Path) -> None:
    require_pq()
    vector = load_vector(path)
    digest = vector["pq_signing_input_sha256"]
    if digest is None:
        with pytest.raises(ValueError):  # a broken container has no signing input
            pq_signing_input(vector["credential"])
        return
    assert hashlib.sha256(pq_signing_input(vector["credential"])).hexdigest() == digest
    assert pq_signing_input(vector["credential"]).startswith(b"sm-signing/hybrid/v1\x00")


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=lambda p: p.stem)
def test_released_0_3_0_proof_verdict(path: Path) -> None:
    """A 0.3.0 verifier ignores the container: it accepts every vector whose Ed25519
    proof is intact, forgeries made with the Ed25519 key included, and rejects only
    the one whose container was stripped without re-signing."""
    vector = load_vector(path)
    expected = vector["expected_parc_0_3_0"]["verify_credential_proof"]
    assert verifier_0_3_0.verify_credential_proof(vector["credential"]) is expected


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=lambda p: p.stem)
def test_vector_keys_are_consistent(path: Path) -> None:
    require_pq()
    from sm_signing import SigAlg, key_id, load_signer, multikey_decode

    for key in load_vector(path)["pq_keys"].values():
        signer = load_signer(SigAlg(key["alg"]), bytes.fromhex(key["seed_hex"]))
        alg, raw = multikey_decode(key["pub"])
        assert str(alg) == key["alg"]
        assert bytes(raw) == signer.public_key_bytes()
        assert key_id(raw) == key["kid"]


def test_vectors_carry_no_container_member_outside_the_profile() -> None:
    for path in PQ_VECTOR_PATHS:
        vc = load_vector(path)["credential"]
        extra = set(vc) - {
            "@context",
            "id",
            "type",
            "issuer",
            "validFrom",
            "validUntil",
            "credentialSubject",
            "proof",
            PQ_EXTENSION_KEY,
        }
        assert not extra, (path.name, extra)


# ── legacy vector: the default output is byte-identical ──────────────


def test_legacy_vector_rebuilds_byte_identical() -> None:
    vector = load_vector(LEGACY_PATH)
    inputs = vector["inputs"]
    rebuilt = build_reputation_credential(
        ledger=vector["ledger"],
        issuer_sk=bytes.fromhex(inputs["issuer_sk_hex"]),
        valid_from=inputs["valid_from"],
        valid_until=inputs["valid_until"],
        credential_id=inputs["credential_id"],
    )
    assert json.dumps(rebuilt) == json.dumps(vector["credential"])
    assert PQ_EXTENSION_KEY not in rebuilt
    assert hashlib.sha256(jcs.canonicalize(rebuilt)).hexdigest() == vector["credential_jcs_sha256"]
    assert rebuilt["proof"]["proofValue"] == vector["proof_value"]


def test_legacy_vector_verifies_as_before() -> None:
    vc = load_vector(LEGACY_PATH)["credential"]
    assert verifier_0_3_0.verify_credential_proof(vc) is True
    for policy in ("classical", "auto"):
        result = verify_credential(vc, pq_policy=policy)
        assert result.ok and result.classical_ok and not result.pq_present
        assert result.pq_verified is None
    required = verify_credential(vc, pq_policy="pq-required")
    assert not required.ok
    assert (required.stage, required.pq_reason) == ("pq_signature", "no-container")

"""The stored vectors under ``vectors/parc/``.

``vectors/parc/0.1-pq-signatures/`` holds hybrid credentials (and forgeries of
them) with, for each of six verifier configurations, the verdict of
``verify_credential`` and of the admission gate. ``expected_parc_0_3_0`` is what
the released sm-parc 0.3.0 decides; the proof part of it is re-checked here against
a frozen copy of the 0.3.0 check (``tests/verifier_0_3_0.py``).

``vectors/parc/0.1/legacy-01-inline.json`` is a credential made without a
post-quantum signer. Rebuilding it must give the identical bytes: the default
output has not changed.

Since 0.5.0 there are two sets. The legacy set (``0.1-pq-signatures/`` and
``legacy-01-inline.json``) was written with the scoring method's old name,
``nanda-rep/0.2``; it is pinned by SHA-256 below and must keep verifying byte for
byte. The current set (``0.1-pq-signatures-sm-rep/`` and ``sm-rep-01-inline.json``)
carries ``sm-rep/0.2``. Every check below runs over both sets.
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
from tests.pq_support import (
    ALL_PQ_VECTORS_DIRS,
    LEGACY_PLAIN_VECTOR,
    PQ_VECTORS_DIR,
    SM_REP_PLAIN_VECTOR,
    SM_REP_PQ_VECTORS_DIR,
    load_vector,
    require_pq,
)
from tests.pq_vector_eval import CONFIGURATIONS, evaluate

PQ_VECTOR_PATHS = sorted(p for d in ALL_PQ_VECTORS_DIRS for p in d.glob("*.json"))
LEGACY_PATH = LEGACY_PLAIN_VECTOR
PLAIN_PATHS = (LEGACY_PLAIN_VECTOR, SM_REP_PLAIN_VECTOR)

# The legacy set, written before the rename. These digests must never change.
LEGACY_SHA256 = {
    "legacy-01-inline.json": "7f7e76c015abeb541d9c049a68d8178c38dcc44b5a587513c338c3b7b926e49b",
    "pq-01-hybrid-with-pub.json": (
        "2daa08793e83771a6fcf425860eb22c042a9df589fa39cf7b8d5a79734357518"
    ),
    "pq-02-hybrid-without-pub.json": (
        "588222e777db16a19dd11835c48ed344af2d8e5547cc6a7e7c9481b632ca549c"
    ),
    "pq-03-pq-signature-tampered.json": (
        "598784f6c18133452c6018e0cd8005dd7cd8eb00734d79822176813479c78adc"
    ),
    "pq-04-kid-mismatch.json": "5e1255062363bb6c7aadd2b440443fdabe508517814f790db599e196ff905406",
    "pq-05-unknown-alg.json": "05e528c0ffef05387263b2e6b847d8a27c70422acf52330cff7f31df41b4b747",
    "pq-06-malformed-container.json": (
        "aa7d8335c180fd1f62a2395cd2a942183283a1c419281293db3bdacc04645a19"
    ),
    "pq-07-no-container.json": "5a5e8cef0b88ab9fd14011769f4e9f601bf46303d74253cbd3a95508fd24255f",
    "pq-08-container-stripped.json": (
        "bb03b6896cb22793174eb9f12e55ba81ec1b36ea47b7e751cc18c3c11cc285b5"
    ),
    "pq-09-cross-issuer.json": "93c23da3cb524d0931f34e3d610bc7db21b3e05fc925e7368a2d48497bea2196",
    "pq-10-hybrid-pointer-mode.json": (
        "3f1f782126cda0bd00864faa30bd9c18ccaacbea9111b5314f692c672d320a72"
    ),
}


def _id(path: Path) -> str:
    return f"{path.parent.name}/{path.stem}"


def _cases() -> list[Any]:
    return [
        pytest.param(path, name, id=f"{_id(path)}/{name}")
        for path in PQ_VECTOR_PATHS
        for name in load_vector(path)["expected"]
    ]


def test_the_vector_set_is_complete() -> None:
    for directory in ALL_PQ_VECTORS_DIRS:
        assert len(list(directory.glob("*.json"))) == 10, directory.name
    legacy = {p.name for p in PQ_VECTORS_DIR.glob("*.json")}
    current = {p.name for p in SM_REP_PQ_VECTORS_DIR.glob("*.json")}
    assert legacy == current
    for path in PQ_VECTOR_PATHS:
        assert set(load_vector(path)["expected"]) == set(CONFIGURATIONS), path.name


def test_legacy_set_is_byte_identical() -> None:
    """The vectors written before the rename are pinned: not one byte changes."""
    stored = {p.name: p for p in PQ_VECTORS_DIR.glob("*.json")}
    stored[LEGACY_PLAIN_VECTOR.name] = LEGACY_PLAIN_VECTOR
    assert set(stored) == set(LEGACY_SHA256)
    for name, path in stored.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == LEGACY_SHA256[name], name


def _scoring_methods(vector: dict[str, Any]) -> set[str]:
    return {
        vector["ledger"]["scoring_method"],
        vector["credential"]["credentialSubject"]["scoring_method"],
    }


def test_each_set_carries_its_own_name() -> None:
    for path in PQ_VECTORS_DIR.glob("*.json"):
        assert _scoring_methods(load_vector(path)) == {"nanda-rep/0.2"}, path.name
    for path in SM_REP_PQ_VECTORS_DIR.glob("*.json"):
        assert _scoring_methods(load_vector(path)) == {"sm-rep/0.2"}, path.name
    assert _scoring_methods(load_vector(LEGACY_PLAIN_VECTOR)) == {"nanda-rep/0.2"}
    assert _scoring_methods(load_vector(SM_REP_PLAIN_VECTOR)) == {"sm-rep/0.2"}


@pytest.mark.parametrize(("path", "name"), _cases())
def test_vector_verdict(path: Path, name: str) -> None:
    require_pq()
    vector = load_vector(path)
    want = vector["expected"][name]
    got = evaluate(vector, name)
    assert got["credential"] == want
    assert got["admission"] == ("admitted" if want["ok"] else want["stage"])


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=_id)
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


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=_id)
def test_released_0_3_0_proof_verdict(path: Path) -> None:
    """A 0.3.0 verifier ignores the container: it accepts every vector whose Ed25519
    proof is intact, forgeries made with the Ed25519 key included, and rejects only
    the one whose container was stripped without re-signing."""
    vector = load_vector(path)
    expected = vector["expected_parc_0_3_0"]["verify_credential_proof"]
    assert verifier_0_3_0.verify_credential_proof(vector["credential"]) is expected


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=_id)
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


@pytest.mark.parametrize("path", PLAIN_PATHS, ids=lambda p: p.stem)
def test_plain_vector_rebuilds_byte_identical(path: Path) -> None:
    """The credential mirrors the ledger's own ``scoring_method``: an old-name ledger
    still gives the old bytes, a new-name ledger the new ones."""
    vector = load_vector(path)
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


@pytest.mark.parametrize("path", PLAIN_PATHS, ids=lambda p: p.stem)
def test_plain_vector_verifies_as_before(path: Path) -> None:
    vc = load_vector(path)["credential"]
    assert verifier_0_3_0.verify_credential_proof(vc) is True
    for policy in ("classical", "auto"):
        result = verify_credential(vc, pq_policy=policy)
        assert result.ok and result.classical_ok and not result.pq_present
        assert result.pq_verified is None
    required = verify_credential(vc, pq_policy="pq-required")
    assert not required.ok
    assert (required.stage, required.pq_reason) == ("pq_signature", "no-container")

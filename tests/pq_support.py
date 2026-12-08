"""Support for the post-quantum signature tests.

The hybrid tests need the ``pq`` extra (``pip install -e '.[pq]'``): a working
ML-DSA backend. Where it is missing they are skipped. A skip must never be how CI
goes green, so CI sets ``SM_PARC_REQUIRE_PQ=1``, and then a missing or unusable
extra is an error instead of a skip (:func:`require_pq`).

Nothing in this module imports the extra at import time, so the test modules that
use it can be collected in an environment without it.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import jcs
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sm_arp.vrp import build_ledger, cosign_receipt, did_from_sk

from sm_parc import (
    LEGACY_SCORING_METHOD_V2,
    PQ_EXTENSION_KEY,
    SCORING_METHOD_V2,
    AdmissionPolicy,
    PQKeyResolver,
    build_reputation_credential,
    did_from_private_key,
    pq_available,
)

if TYPE_CHECKING:
    from sm_signing import Signer

REQUIRE_PQ_ENV = "SM_PARC_REQUIRE_PQ"
EXPECT_NO_PQ_ENV = "SM_PARC_EXPECT_NO_PQ"

REPO_ROOT = Path(__file__).resolve().parents[1]
PLAIN_VECTORS_DIR = REPO_ROOT / "vectors" / "parc" / "0.1"
# Pinned legacy set: written before 0.5.0 with the scoring method's old name
# (nanda-rep/0.2). Never re-generated; its bytes must not change.
PQ_VECTORS_DIR = REPO_ROOT / "vectors" / "parc" / "0.1-pq-signatures"
# The same vectors with the current name (sm-rep/0.2), written by
# scripts/gen_pq_vectors.py since 0.5.0.
SM_REP_PQ_VECTORS_DIR = REPO_ROOT / "vectors" / "parc" / "0.1-pq-signatures-sm-rep"
ALL_PQ_VECTORS_DIRS = (PQ_VECTORS_DIR, SM_REP_PQ_VECTORS_DIR)
LEGACY_PLAIN_VECTOR = PLAIN_VECTORS_DIR / "legacy-01-inline.json"
SM_REP_PLAIN_VECTOR = PLAIN_VECTORS_DIR / "sm-rep-01-inline.json"

# Two issuing chapters, an agent and its counterparty. Test-only keys.
ISSUER_A_SK = hashlib.sha256(b"parc-pq-issuer-a").digest()
ISSUER_A = did_from_private_key(ISSUER_A_SK)
ISSUER_B_SK = hashlib.sha256(b"parc-pq-issuer-b").digest()
ISSUER_B = did_from_private_key(ISSUER_B_SK)
SUBJECT_SK = hashlib.sha256(b"parc-pq-subject").digest()
SUBJECT = did_from_sk(SUBJECT_SK)
COUNTERPARTY_SK = hashlib.sha256(b"parc-pq-counterparty").digest()
COUNTERPARTY = did_from_sk(COUNTERPARTY_SK)
VALID_FROM, VALID_UNTIL = "2026-06-07T00:00:00Z", "2026-07-07T00:00:00Z"
NOW = "2026-06-08T00:00:00Z"

# ML-DSA-65 seeds for the two issuers' post-quantum keys. Test-only.
PQ_SEED_A = hashlib.sha256(b"parc-pq-mldsa-issuer-a").digest()
PQ_SEED_B = hashlib.sha256(b"parc-pq-mldsa-issuer-b").digest()

NON_CLASSICAL_POLICIES = ("auto", "pq-required")


def pq_usable() -> Exception | None:
    """``None`` when hybrid credentials can be issued and checked here, else why not."""
    if not pq_available():
        return RuntimeError("sm_parc.pq_available() is False: the 'pq' extra is missing or too old")
    try:
        from sm_signing import SigAlg, load_signer

        load_signer(SigAlg.ML_DSA_65, bytes(32)).sign(b"probe")
    except Exception as exc:  # the probe reports why ML-DSA is unusable
        return exc
    return None


def require_pq() -> None:
    """Skip the calling test without the ``pq`` extra; fail it when
    ``SM_PARC_REQUIRE_PQ=1`` says the extra must be there."""
    problem = pq_usable()
    if problem is None:
        return
    if os.environ.get(REQUIRE_PQ_ENV) == "1":
        raise RuntimeError(
            f"{REQUIRE_PQ_ENV}=1 but ML-DSA is not usable here; install the 'pq' extra"
        ) from problem
    pytest.skip("needs the 'pq' extra (pip install -e '.[pq]')")


def pq_signer(seed: bytes = PQ_SEED_A, alg: str = "ml-dsa-65") -> Signer:
    from sm_signing import SigAlg, load_signer

    return load_signer(SigAlg(alg), seed)


def kid_of(signer: Signer) -> str:
    from sm_signing import key_id

    return str(key_id(signer.public_key_bytes()))


def pub_of(signer: Signer) -> str:
    from sm_signing import multikey_encode

    return str(multikey_encode(signer.alg, signer.public_key_bytes()))


def keys_resolver(keys: dict[str, dict[str, bytes]], *, exact: bool = False) -> PQKeyResolver:
    """The reference key resolver over ``{issuer: {kid: raw public key}}``.

    A key is trusted for the issuer it is listed under and for nobody else: an
    unlisted issuer gets ``None``; a listed issuer and one of its ``kid`` values
    gets that key; a listed issuer and any other ``kid`` gets the issuer's (first)
    key, so the entry fails ``kid-mismatch`` instead of being left to ``pub``.
    ``exact=True`` gives a bare lookup that answers ``None`` in that last case.
    """

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        held = keys.get(issuer)
        if not held:
            return None
        if kid in held or exact:
            return held.get(kid)
        return next(iter(held.values()))

    return resolve


def resolver_for(*trusted: tuple[str, Signer], exact: bool = False) -> PQKeyResolver:
    """Trust each ``(issuer, signer)`` pair: the signer's key **for that issuer only**."""
    keys: dict[str, dict[str, bytes]] = {}
    for issuer, signer in trusted:
        keys.setdefault(issuer, {})[kid_of(signer)] = bytes(signer.public_key_bytes())
    return keys_resolver(keys, exact=exact)


def receipt(n: int) -> dict[str, Any]:
    """An ARP-shaped receipt issued by the subject and co-signed by the counterparty."""
    r: dict[str, Any] = {
        "version": "arp/0.1",
        "receipt_id": f"{n:08d}-2222-4222-8222-222222222222",
        "issuer_did": SUBJECT,
        "principal_did": SUBJECT,
        "issued_at": f"2026-06-07T00:00:0{n}Z",
        "action": {
            "category": "purchase",
            "human_summary": f"stationery order {n}",
            "outcome": "completed",
            "counterparty_did": COUNTERPARTY,
        },
        "signature": "AA==",
    }
    r["evidence"] = {"witness_signatures": [cosign_receipt(r, signing_key_bytes=COUNTERPARTY_SK)]}
    return r


#: The label ``ledger()`` gives by default. sm-parc's own default (``nanda-rep/0.2``
#: in 0.5.x); scripts/gen_pq_vectors.py sets it to the new name for the new set.
DEFAULT_LEDGER_METHOD = SCORING_METHOD_V2


def ledger(n: int = 3, *, method: str | None = None) -> dict[str, Any]:
    """A corroborated ledger labelled ``method`` (default ``DEFAULT_LEDGER_METHOD``).

    It is scored by the installed sm-arp under ``nanda-rep/0.2``, the one name of the
    corroborated method that every supported sm-arp release scores as such, then
    labelled ``method``. The two names score identically, so only the label differs.
    """
    led = build_ledger(
        subject=SUBJECT,
        receipts=[receipt(i) for i in range(n)],
        is_valid=always,
        as_of="2026-06-07T00:00:00Z",
        method=LEGACY_SCORING_METHOD_V2,
    )
    led["scoring_method"] = DEFAULT_LEDGER_METHOD if method is None else method
    return led


def always(_r: dict[str, Any]) -> bool:
    return True


def credential(
    *,
    issuer_sk: bytes = ISSUER_A_SK,
    signer: Signer | list[Signer] | None = None,
    include_pub: bool = True,
    **kw: Any,
) -> dict[str, Any]:
    args: dict[str, Any] = {
        "ledger": ledger(),
        "issuer_sk": issuer_sk,
        "valid_from": VALID_FROM,
        "valid_until": VALID_UNTIL,
        "credential_id": "urn:uuid:00000000-0000-4000-8000-000000000001",
    }
    args.update(kw)
    if signer is not None:
        args["pq_signer"] = signer
        args["include_pq_pub"] = include_pub
    return build_reputation_credential(**args)


def policy(**kw: Any) -> AdmissionPolicy:
    kw.setdefault("trusted_issuers", {ISSUER_A, ISSUER_B})
    return AdmissionPolicy(**kw)


def container(vc: dict[str, Any]) -> dict[str, Any]:
    return cast(dict[str, Any], vc[PQ_EXTENSION_KEY])


def entry(vc: dict[str, Any], index: int = 0) -> dict[str, Any]:
    return cast(dict[str, Any], container(vc)["signatures"][index])


def resign(vc: dict[str, Any], issuer_sk: bytes) -> dict[str, Any]:
    """(Re)compute the Ed25519 proof the way every issuer does, in place."""
    body = {k: v for k, v in vc.items() if k != "proof"}
    sig = Ed25519PrivateKey.from_private_bytes(issuer_sk).sign(jcs.canonicalize(body))
    vc["proof"]["proofValue"] = base64.b64encode(sig).decode("ascii")
    return vc


def forge(
    vc: dict[str, Any], issuer_sk: bytes, mutate: Callable[[dict[str, Any]], None]
) -> dict[str, Any]:
    """Model an attacker who holds (or can break) the Ed25519 key only: change a
    copy of ``vc`` and re-sign it classically, so the post-quantum check is all that
    stands between the forgery and acceptance."""
    forged = copy.deepcopy(vc)
    mutate(forged)
    return resign(forged, issuer_sk)


def flip_pq_signature(vc: dict[str, Any]) -> None:
    """Flip one byte of the first entry's ML-DSA signature, keeping valid base64."""
    target = entry(vc)
    sig = bytearray(base64.b64decode(target["sig"]))
    sig[0] ^= 0xFF
    target["sig"] = base64.b64encode(bytes(sig)).decode("ascii")


def load_vector(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))

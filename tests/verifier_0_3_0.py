"""The credential proof check of the released sm-parc 0.3.0, frozen.

Copied from ``sm_parc/credential.py`` at 0.3.0 (the code in the published wheel)
so the suite can state, for every stored vector, what a verifier that has never
heard of post-quantum signatures decides. Do not edit it to match the current
code: its whole value is that it does not change.
"""

from __future__ import annotations

import base64
from typing import Any

import base58
import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_DID_PREFIX = b"\xed\x01"


def _pubkey_from_did(did_key: str) -> Ed25519PublicKey:
    if not did_key.startswith("did:key:z"):
        raise ValueError(f"unsupported DID method: {did_key!r}")
    decoded = base58.b58decode(did_key[len("did:key:z") :])
    if len(decoded) != 34 or decoded[:2] != _DID_PREFIX:
        raise ValueError("not a did:key Ed25519 record")
    return Ed25519PublicKey.from_public_bytes(decoded[2:])


def _canonical_bytes_for_signing(vc: dict[str, Any]) -> bytes:
    return bytes(jcs.canonicalize({k: v for k, v in vc.items() if k != "proof"}))


def verify_credential_proof(vc: dict[str, Any]) -> bool:
    proof = vc.get("proof")
    issuer = vc.get("issuer")
    if not isinstance(proof, dict) or not isinstance(issuer, str):
        return False
    proof_value = proof.get("proofValue")
    if not isinstance(proof_value, str):
        return False
    try:
        pubkey = _pubkey_from_did(issuer)
        pubkey.verify(base64.b64decode(proof_value), _canonical_bytes_for_signing(vc))
    except (InvalidSignature, ValueError):
        return False
    except Exception:
        return False
    return True

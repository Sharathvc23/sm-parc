"""Evaluate a stored post-quantum vector under one of its named configurations.

Shared by ``tests/test_pq_vectors.py`` and ``scripts/gen_pq_vectors.py``, so the
generator and the suite cannot disagree about what a configuration means.
"""

from __future__ import annotations

from typing import Any

from sm_parc import (
    AdmissionPolicy,
    PQKeyResolver,
    admit,
    admit_over_published_ledger,
    verify_credential,
)
from tests.pq_support import always, keys_resolver

#: name -> the verifier settings it stands for. ``resolver`` means the vector's
#: ``pq_trusted_keys`` (each key trusted for its own issuer only).
CONFIGURATIONS: dict[str, dict[str, Any]] = {
    "classical": {"pq_policy": "classical", "resolver": False, "trust_inline_pub": False},
    "auto": {"pq_policy": "auto", "resolver": False, "trust_inline_pub": False},
    "auto+resolver": {"pq_policy": "auto", "resolver": True, "trust_inline_pub": False},
    "pq-required": {"pq_policy": "pq-required", "resolver": False, "trust_inline_pub": False},
    "pq-required+resolver": {
        "pq_policy": "pq-required",
        "resolver": True,
        "trust_inline_pub": False,
    },
    "pq-required+trust_inline_pub": {
        "pq_policy": "pq-required",
        "resolver": False,
        "trust_inline_pub": True,
    },
}


def vector_resolver(vector: dict[str, Any]) -> PQKeyResolver:
    """The resolver over the vector's ``pq_trusted_keys`` (``{issuer: {kid: multibase}}``)."""
    from sm_signing import multikey_decode

    keys = {
        issuer: {kid: bytes(multikey_decode(pub)[1]) for kid, pub in held.items()}
        for issuer, held in vector["pq_trusted_keys"].items()
    }
    return keys_resolver(keys)


def pq_kwargs(vector: dict[str, Any], name: str) -> dict[str, Any]:
    config = CONFIGURATIONS[name]
    kwargs: dict[str, Any] = {"pq_policy": config["pq_policy"]}
    if config["resolver"]:
        kwargs["pq_key_resolver"] = vector_resolver(vector)
    if config["trust_inline_pub"]:
        kwargs["pq_trust_inline_pub"] = True
    return kwargs


def evaluate(vector: dict[str, Any], name: str) -> dict[str, Any]:
    """``{"credential": <verify_credential row>, "admission": <stage>}``."""
    kwargs = pq_kwargs(vector, name)
    vc = vector["credential"]
    result = verify_credential(vc, **kwargs)
    row = {
        "ok": result.ok,
        "stage": result.stage,
        "pq_status": result.pq_status,
        "pq_reason": result.pq_reason,
        "pq_key_source": result.pq_key_source,
    }
    policy = AdmissionPolicy(trusted_issuers=set(vector["trusted_issuers"]))
    if vector["mode"] == "pointer":
        ledgers = {vector["ledger_uri"]: vector["ledger"]}
        admission = admit_over_published_ledger(
            vc,
            policy=policy,
            presenter_did=vector["presenter_did"],
            fetch=ledgers.__getitem__,
            is_valid=always,
            now=vector["now"],
            **kwargs,
        )
    else:
        admission = admit(
            vc,
            policy=policy,
            presenter_did=vector["presenter_did"],
            ledger=vector["ledger"],
            is_valid=always,
            now=vector["now"],
            **kwargs,
        )
    # The gate reports the same post-quantum outcome as the credential check.
    assert (admission.pq_status, admission.pq_reason, admission.pq_key_source) == (
        result.pq_status,
        result.pq_reason,
        result.pq_key_source,
    )
    return {"credential": row, "admission": admission.stage}

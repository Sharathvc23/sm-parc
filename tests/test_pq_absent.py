"""Behaviour without the ``pq`` extra.

``sm_parc`` must import and behave exactly as before when ``sm-signing`` is not
installed: a credential without a container verifies as it always has, a container
is reported as ``not-checked`` / ``backend-unavailable`` under ``auto`` (never as
verified) and is rejected under ``pq-required``. Fail closed.

These tests hide ``sm_signing`` from the import system, so they run (and mean the
same) whether or not the extra is installed. CI also runs the whole suite once with
the extra uninstalled and ``SM_PARC_EXPECT_NO_PQ=1``; then the last test checks that
the extra really is absent.
"""

from __future__ import annotations

import os
import subprocess
import sys
from typing import Any

import pytest

import sm_parc
from sm_parc import (
    PQ_EXTENSION_KEY,
    PQ_ISSUER_AWARE_MARKER,
    PQUnavailableError,
    admit,
    build_reputation_credential,
    pq_available,
    pq_issuer_key_resolver,
    pq_signing_input,
    verify_credential,
)
from tests.pq_support import (
    EXPECT_NO_PQ_ENV,
    ISSUER_A,
    NOW,
    PQ_VECTORS_DIR,
    SUBJECT,
    VALID_FROM,
    VALID_UNTIL,
    always,
    credential,
    ledger,
    load_vector,
    policy,
)

HYBRID = PQ_VECTORS_DIR / "pq-01-hybrid-with-pub.json"
TAMPERED = PQ_VECTORS_DIR / "pq-03-pq-signature-tampered.json"


@pytest.fixture
def no_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every ``import sm_signing`` fail, as it does without the extra."""
    for name in [m for m in sys.modules if m == "sm_signing" or m.startswith("sm_signing.")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "sm_signing", None)


class _Store:
    """A minimal binding store (the real one lives in the missing extra)."""

    def __init__(self, pinned: dict[str, Any] | None = None) -> None:
        self.pinned = dict(pinned or {})

    def get(self, subject: str) -> Any:
        return self.pinned.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        raise AssertionError("nothing may be pinned without the extra")


def test_pq_available_is_false(no_extra: None) -> None:
    assert pq_available() is False


def test_legacy_credential_verifies_as_before(no_extra: None) -> None:
    vc = credential()
    for policy_name in ("classical", "auto"):
        assert verify_credential(vc, pq_policy=policy_name).ok
    required = verify_credential(vc, pq_policy="pq-required")
    assert not required.ok and required.pq_reason == "no-container"
    result = admit(
        vc, policy=policy(), presenter_did=SUBJECT, ledger=ledger(), is_valid=always, now=NOW
    )
    assert result.ok and result.pq_reason == "no-container"


def test_hybrid_is_not_checked_under_auto(no_extra: None) -> None:
    result = verify_credential(load_vector(HYBRID)["credential"])
    assert result.ok and result.classical_ok and result.pq_present
    assert (result.pq_status, result.pq_reason) == ("not-checked", "backend-unavailable")
    assert result.pq_verified is None
    assert "pip install 'sm-parc[pq]'" in result.pq_detail


def test_tampered_hybrid_cannot_be_told_apart_without_the_extra(no_extra: None) -> None:
    """Stated limitation: with no backend, ``auto`` accepts on Ed25519 and says so."""
    result = verify_credential(load_vector(TAMPERED)["credential"])
    assert result.ok and result.pq_status == "not-checked"


def test_missing_backend_under_pq_required_rejects(no_extra: None) -> None:
    for path in (HYBRID, TAMPERED):
        vc = load_vector(path)["credential"]

        def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
            return b"\x00" * 1952

        result = verify_credential(vc, pq_policy="pq-required", pq_key_resolver=resolver)
        assert not result.ok and result.stage == "pq_signature"
        assert result.pq_reason == "backend-unavailable"


def test_missing_backend_at_the_gate(no_extra: None) -> None:
    vector = load_vector(HYBRID)
    kw: dict[str, Any] = {
        "policy": policy(),
        "presenter_did": SUBJECT,
        "ledger": vector["ledger"],
        "is_valid": always,
        "now": NOW,
    }
    auto = admit(vector["credential"], **kw)
    assert auto.ok and auto.pq_reason == "backend-unavailable"
    required = admit(vector["credential"], pq_policy="pq-required", **kw)
    assert not required.ok and required.stage == "pq_signature"


def test_a_pin_is_not_undone_by_a_missing_extra(no_extra: None) -> None:
    store = _Store({ISSUER_A: object()})
    result = verify_credential(load_vector(HYBRID)["credential"], pq_binding_store=store)
    assert not result.ok and result.pq_pin_required
    legacy = verify_credential(credential(), pq_binding_store=store)
    assert not legacy.ok and legacy.pq_reason == "no-container"
    assert verify_credential(credential(), pq_binding_store=_Store()).ok


def test_a_store_that_raises_is_a_rejection_without_the_extra(no_extra: None) -> None:
    class Broken(_Store):
        def get(self, subject: str) -> Any:
            raise OSError("store unavailable")

    for vc in (credential(), load_vector(HYBRID)["credential"]):
        result = verify_credential(vc, pq_binding_store=Broken())
        assert not result.ok and result.stage == "pq_signature"
        assert (result.pq_status, result.pq_reason) == ("failed", "store-error")


def test_issuing_a_hybrid_credential_needs_the_extra(no_extra: None) -> None:
    with pytest.raises(PQUnavailableError, match=r"sm-parc\[pq\]"):
        build_reputation_credential(
            ledger=ledger(),
            issuer_sk=bytes(32),
            valid_from=VALID_FROM,
            valid_until=VALID_UNTIL,
            pq_signer=object(),  # type: ignore[arg-type]
        )


def test_signing_input_needs_the_extra(no_extra: None) -> None:
    with pytest.raises(PQUnavailableError):
        pq_signing_input(load_vector(HYBRID)["credential"])


def test_importing_and_verifying_never_imports_the_extra() -> None:
    """A fresh interpreter: import, issue and verify a plain credential."""
    code = (
        "import sys, hashlib\n"
        "from sm_arp.vrp import SCORING_METHOD_V2, build_ledger\n"
        "import sm_parc\n"
        "led = build_ledger(subject='did:key:zX', receipts=[], is_valid=lambda r: True,"
        " as_of='2026-06-07T00:00:00Z', method=SCORING_METHOD_V2)\n"
        "vc = sm_parc.build_reputation_credential(ledger=led, issuer_sk=bytes(32),"
        " valid_from='2026-06-07T00:00:00Z', valid_until='2026-07-07T00:00:00Z')\n"
        "assert sm_parc.verify_credential(vc).ok\n"
        "assert 'sm_signing' not in sys.modules, 'imported sm_signing'\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_the_container_member_name() -> None:
    assert PQ_EXTENSION_KEY == "stellarminds.ai.hybrid_signatures"
    assert sm_parc.PQ_PROFILE == "sm-signing/hybrid/v1"


@pytest.mark.skipif(os.environ.get(EXPECT_NO_PQ_ENV) != "1", reason="only in the no-extra CI run")
def test_the_no_extra_run_really_has_no_extra() -> None:
    assert pq_available() is False


def test_without_the_extra_trust_on_first_use_still_needs_an_issuer_aware_resolver(
    no_extra: None,
) -> None:
    vc = load_vector(HYBRID)["credential"]

    def bare(issuer: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        verify_credential(vc, pq_key_resolver=bare, pq_trust_inline_pub=True)
    setattr(bare, PQ_ISSUER_AWARE_MARKER, True)
    result = verify_credential(vc, pq_key_resolver=bare, pq_trust_inline_pub=True)
    assert result.ok and (result.pq_status, result.pq_reason) == (
        "not-checked",
        "backend-unavailable",
    )
    with pytest.raises(PQUnavailableError):
        pq_issuer_key_resolver({ISSUER_A: []})

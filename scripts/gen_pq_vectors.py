"""Generate the stored test vectors under ``vectors/parc/``.

    python scripts/gen_pq_vectors.py            # write the vectors
    python scripts/gen_pq_vectors.py --check    # verify the stored vectors, write nothing

Needs the ``pq`` extra. ML-DSA signing is randomized, so a re-run produces
different (equally valid) signature bytes; the stored files are the vectors, and
``tests/test_pq_vectors.py`` verifies them as they are. Re-generate only on purpose.

``vectors/parc/0.1/`` holds credentials made WITHOUT a post-quantum signer. Their
bytes are fixed: ``tests/test_pq_vectors.py`` rebuilds each and requires the
identical bytes, which is the proof that the default output did not change.

Two sets exist since 0.5.0, when the scoring method was renamed from
``nanda-rep/0.2`` to ``sm-rep/0.2``:

- the pinned legacy set, ``vectors/parc/0.1-pq-signatures/`` and
  ``vectors/parc/0.1/legacy-01-inline.json``, written before the rename. This
  script never writes it again; ``--check`` still verifies it, and the suite pins
  its SHA-256 digests.
- the current set, ``vectors/parc/0.1-pq-signatures-sm-rep/`` and
  ``vectors/parc/0.1/sm-rep-01-inline.json``, which is what this script writes.

Every expectation below is written by hand. The generator evaluates each one with
the current implementation and refuses to write a vector that disagrees.
All keys here are test-only.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import jcs

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sm_parc import NEUTRAL_SCORING_METHOD_V2, PQ_EXTENSION_KEY, pq_signing_input  # noqa: E402
from tests import pq_support as s  # noqa: E402
from tests.pq_vector_eval import CONFIGURATIONS, evaluate  # noqa: E402

LEDGER_URI = "https://ledger.example/community/2026-06.json"


def _keys(*signers: Any) -> dict[str, dict[str, str]]:
    return {
        name: {
            "alg": str(sig.alg),
            "kid": s.kid_of(sig),
            "pub": s.pub_of(sig),
            "seed_hex": seed.hex(),
        }
        for name, sig, seed in signers
    }


def _row(ok: bool, stage: str, status: str, reason: str, source: str | None) -> dict[str, Any]:
    return {
        "ok": ok,
        "stage": stage,
        "pq_status": status,
        "pq_reason": reason,
        "pq_key_source": source,
    }


CLASSICAL = _row(True, "verified", "not-checked", "policy-classical", None)
STRIPPED = _row(False, "signature", "not-checked", "not-evaluated", None)


def _fail(reason: str, source: str | None, status: str = "failed") -> dict[str, Any]:
    return _row(False, "pq_signature", status, reason, source)


def _ok(source: str | None, status: str = "verified", reason: str = "verified") -> dict[str, Any]:
    return _row(True, "verified", status, reason, source)


def build() -> dict[str, dict[str, Any]]:
    signer_a = s.pq_signer(s.PQ_SEED_A)
    signer_b = s.pq_signer(s.PQ_SEED_B)
    keys = _keys(("issuer_a", signer_a, s.PQ_SEED_A), ("issuer_b", signer_b, s.PQ_SEED_B))
    trusted = {
        s.ISSUER_A: {s.kid_of(signer_a): s.pub_of(signer_a)},
        s.ISSUER_B: {s.kid_of(signer_b): s.pub_of(signer_b)},
    }
    common: dict[str, Any] = {
        "profile": "sm-signing/hybrid/v1",
        "extension_member": PQ_EXTENSION_KEY,
        "presenter_did": s.SUBJECT,
        "now": s.NOW,
        "trusted_issuers": [s.ISSUER_A, s.ISSUER_B],
        "pq_keys": keys,
        "pq_trusted_keys": trusted,
        "configurations": CONFIGURATIONS,
    }
    led = s.ledger()
    with_pub = s.credential(signer=signer_a)
    without_pub = s.credential(signer=signer_a, include_pub=False)
    legacy = s.credential()

    def unknown_alg(vc: dict[str, Any]) -> None:
        s.entry(vc)["alg"] = "ml-dsa-99"

    def kid_of_b(vc: dict[str, Any]) -> None:
        s.entry(vc)["kid"] = s.kid_of(signer_b)

    def malformed(vc: dict[str, Any]) -> None:
        vc[PQ_EXTENSION_KEY] = {"v": 2, "signatures": s.container(vc)["signatures"]}

    stripped = copy.deepcopy(with_pub)
    del stripped[PQ_EXTENSION_KEY]

    vectors: dict[str, dict[str, Any]] = {}

    def add(
        name: str, description: str, vc: dict[str, Any], expected: dict[str, Any], **extra: Any
    ) -> None:
        vectors[name] = {
            "description": description,
            **common,
            "mode": extra.pop("mode", "inline"),
            "credential": vc,
            "ledger": extra.pop("ledger", led),
            "expected": expected,
            "expected_parc_0_3_0": extra.pop(
                "legacy", {"verify_credential_proof": True, "admit": True}
            ),
            **extra,
        }

    add(
        "pq-01-hybrid-with-pub",
        "Hybrid credential from issuer A, ML-DSA-65 key A, public key in the container.",
        with_pub,
        {
            "classical": CLASSICAL,
            "auto": _ok("inline"),
            "auto+resolver": _ok("resolver"),
            "pq-required": _fail("key-untrusted", "inline", "not-checked"),
            "pq-required+resolver": _ok("resolver"),
            "pq-required+trust_inline_pub": _ok("inline"),
        },
    )
    add(
        "pq-02-hybrid-without-pub",
        "Hybrid credential from issuer A without the public key (include_pq_pub=False).",
        without_pub,
        {
            "classical": CLASSICAL,
            "auto": _ok(None, "not-checked", "key-unavailable"),
            "auto+resolver": _ok("resolver"),
            "pq-required": _fail("key-unavailable", None, "not-checked"),
            "pq-required+resolver": _ok("resolver"),
            "pq-required+trust_inline_pub": _fail("key-unavailable", None, "not-checked"),
        },
    )
    add(
        "pq-03-pq-signature-tampered",
        "pq-01 with one byte of the ML-DSA signature flipped, Ed25519 proof re-made "
        "(an attacker who holds the Ed25519 key only).",
        s.forge(with_pub, s.ISSUER_A_SK, s.flip_pq_signature),
        {
            "classical": CLASSICAL,
            "auto": _fail("bad-signature", "inline"),
            "auto+resolver": _fail("bad-signature", "resolver"),
            "pq-required": _fail("bad-signature", "inline"),
            "pq-required+resolver": _fail("bad-signature", "resolver"),
            "pq-required+trust_inline_pub": _fail("bad-signature", "inline"),
        },
    )
    add(
        "pq-04-kid-mismatch",
        "pq-01 with the entry's kid replaced by issuer B's kid, Ed25519 proof re-made.",
        s.forge(with_pub, s.ISSUER_A_SK, kid_of_b),
        {
            "classical": CLASSICAL,
            "auto": _fail("kid-mismatch", "inline"),
            "auto+resolver": _fail("kid-mismatch", "resolver"),
            "pq-required": _fail("kid-mismatch", "inline"),
            "pq-required+resolver": _fail("kid-mismatch", "resolver"),
            "pq-required+trust_inline_pub": _fail("kid-mismatch", "inline"),
        },
    )
    add(
        "pq-05-unknown-alg",
        "pq-01 with the entry's alg set to an algorithm outside the v1 set, Ed25519 proof re-made.",
        s.forge(with_pub, s.ISSUER_A_SK, unknown_alg),
        {
            "classical": CLASSICAL,
            **{
                name: _fail("unknown-alg", None)
                for name in (
                    "auto",
                    "auto+resolver",
                    "pq-required",
                    "pq-required+resolver",
                    "pq-required+trust_inline_pub",
                )
            },
        },
    )
    add(
        "pq-06-malformed-container",
        "pq-01 with the container's v set to 2, Ed25519 proof re-made.",
        s.forge(with_pub, s.ISSUER_A_SK, malformed),
        {
            "classical": CLASSICAL,
            **{
                name: _fail("malformed-container", None)
                for name in (
                    "auto",
                    "auto+resolver",
                    "pq-required",
                    "pq-required+resolver",
                    "pq-required+trust_inline_pub",
                )
            },
        },
    )
    add(
        "pq-07-no-container",
        "A credential made without a post-quantum signer (as by sm-parc 0.3.0).",
        legacy,
        {
            "classical": CLASSICAL,
            "auto": _ok(None, "not-checked", "no-container"),
            "auto+resolver": _ok(None, "not-checked", "no-container"),
            "pq-required": _fail("no-container", None, "not-checked"),
            "pq-required+resolver": _fail("no-container", None, "not-checked"),
            "pq-required+trust_inline_pub": _fail("no-container", None, "not-checked"),
        },
    )
    add(
        "pq-08-container-stripped",
        "pq-01 with the container removed and the Ed25519 proof NOT re-made.",
        stripped,
        dict.fromkeys(CONFIGURATIONS, STRIPPED),
        legacy={"verify_credential_proof": False, "admit": False},
    )
    add(
        "pq-09-cross-issuer",
        "A credential from issuer B carrying a valid ML-DSA signature by issuer A's key. "
        "A resolver that trusts A's key for A only must not accept it for B.",
        s.credential(issuer_sk=s.ISSUER_B_SK, signer=signer_a),
        {
            "classical": CLASSICAL,
            "auto": _ok("inline"),
            "auto+resolver": _fail("kid-mismatch", "resolver"),
            "pq-required": _fail("key-untrusted", "inline", "not-checked"),
            "pq-required+resolver": _fail("kid-mismatch", "resolver"),
            "pq-required+trust_inline_pub": _ok("inline"),
        },
    )
    pointer_ledger = s.ledger()
    add(
        "pq-10-hybrid-pointer-mode",
        "A hybrid POINTER-mode credential (ledger_uri), admitted through "
        "admit_over_published_ledger under the same policies.",
        s.credential(signer=signer_a, ledger=pointer_ledger, ledger_uri=LEDGER_URI),
        {
            "classical": CLASSICAL,
            "auto": _ok("inline"),
            "auto+resolver": _ok("resolver"),
            "pq-required": _fail("key-untrusted", "inline", "not-checked"),
            "pq-required+resolver": _ok("resolver"),
            "pq-required+trust_inline_pub": _ok("inline"),
        },
        mode="pointer",
        ledger=pointer_ledger,
        ledger_uri=LEDGER_URI,
    )
    for vector in vectors.values():
        # The signing input exists only for a well-formed container.
        try:
            digest = hashlib.sha256(pq_signing_input(vector["credential"])).hexdigest()
        except Exception:
            digest = None
        vector["pq_signing_input_sha256"] = digest
    return vectors


def plain_vector() -> dict[str, Any]:
    vc = s.credential()
    return {
        "description": "A credential made WITHOUT a post-quantum signer, scoring method "
        "sm-rep/0.2. Rebuilding it with the same inputs must give these exact bytes.",
        "inputs": {
            "issuer_sk_hex": s.ISSUER_A_SK.hex(),
            "valid_from": s.VALID_FROM,
            "valid_until": s.VALID_UNTIL,
            "credential_id": vc["id"],
        },
        "ledger": s.ledger(),
        "credential": vc,
        "credential_jcs_sha256": hashlib.sha256(jcs.canonicalize(vc)).hexdigest(),
        "proof_value": vc["proof"]["proofValue"],
    }


def _dump(obj: dict[str, Any]) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=True) + "\n"


def main(argv: list[str]) -> int:
    s.require_pq()
    # The set this script writes carries the new name (sm-rep/0.2), opted in.
    s.DEFAULT_LEDGER_METHOD = NEUTRAL_SCORING_METHOD_V2
    check_only = "--check" in argv
    problems = 0
    vectors = (
        {
            f"{d.name}/{p.stem}": s.load_vector(p)
            for d in s.ALL_PQ_VECTORS_DIRS
            for p in sorted(d.glob("*.json"))
        }
        if check_only
        else build()
    )
    for name, vector in vectors.items():
        for config, want in vector["expected"].items():
            got = evaluate(vector, config)
            if got != {"credential": want, "admission": got["admission"]} or got["admission"] != (
                "admitted" if want["ok"] else want["stage"]
            ):
                print(f"{name} [{config}]: expected {want}, got {got}")
                problems += 1
    if problems:
        print(f"{problems} disagreement(s); nothing written")
        return 1
    if not check_only:
        # Only the current set is written. The legacy set is pinned and never rewritten.
        s.SM_REP_PQ_VECTORS_DIR.mkdir(parents=True, exist_ok=True)
        for name, vector in vectors.items():
            (s.SM_REP_PQ_VECTORS_DIR / f"{name}.json").write_text(_dump(vector), encoding="utf-8")
        s.SM_REP_PLAIN_VECTOR.write_text(_dump(plain_vector()), encoding="utf-8")
    print(f"{len(vectors)} vector(s) {'checked' if check_only else 'written'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

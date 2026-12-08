"""PARC — Portable Agent Reputation Credential.

A verifiable, recomputable reputation Verifiable Credential (a W3C VC over a VRP
Receipts Ledger) consumed at chapter admission. The admitting chapter verifies the
issuer signature and recomputes the ledger itself — it never trusts the issuing
chapter's live server.

    from sm_parc import build_reputation_credential, verify_credential_proof
    from sm_parc import AdmissionPolicy, admit

Composes ``sm_arp.vrp`` (behavioral_merkle_root + sm-rep/0.2 corroborated,
collusion-resistant scoring + ledger verify) from the public ``sm-arp`` package.
The scoring method is named ``sm-rep/0.2``; the deprecated name ``nanda-rep/0.2``
is accepted as the same method (``sm_parc.scoring``).

Optional post-quantum (ML-DSA, FIPS 204) signatures next to the Ed25519 proof come
with the ``pq`` extra (``pip install 'sm-parc[pq]'``); see ``sm_parc.pq``.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError as _PackageNotFoundError
from importlib.metadata import version as _dist_version

from .admission import (
    WARNING_ANCHOR_CHECK_DISABLED,
    AdmissionPolicy,
    AdmissionResult,
    admit,
    admit_over_published_ledger,
    subject_severed_score,
)
from .credential import (
    CredentialVerifyResult,
    build_reputation_credential,
    did_from_private_key,
    parse_rfc3339_instant,
    pq_signing_input,
    verify_credential,
    verify_credential_proof,
)
from .disclosure import InclusionProof, inclusion_proof, verify_inclusion
from .pq import (
    PQ_EXTENSION_KEY,
    PQ_FAILED,
    PQ_ISSUER_AWARE_MARKER,
    PQ_KEY_INLINE,
    PQ_KEY_PINNED,
    PQ_KEY_RESOLVER,
    PQ_NOT_CHECKED,
    PQ_NOT_EVALUATED,
    PQ_POLICIES,
    PQ_PROFILE,
    PQ_VERIFIED,
    PQKeyResolver,
    PQUnavailableError,
    is_issuer_aware,
    pq_available,
    pq_issuer_key_resolver,
)
from .scoring import (
    LEGACY_SCORING_METHOD,
    LEGACY_SCORING_METHOD_V2,
    SCORING_METHOD,
    SCORING_METHOD_ALIASES,
    SCORING_METHOD_V2,
    canonical_scoring_method,
    same_scoring_method,
)

# Derived from installed distribution metadata, never hand-maintained. A literal
# here is a second copy of pyproject's ``version`` with nothing comparing them —
# the shape that shipped sm-provision 0.1.0 reporting "0.0.1" and sm-authority
# 0.1.0 reporting the same wrong value from the same template. Correct today is
# not the test; it drifts at the next bump.
try:  # pragma: no cover - trivial branch, both sides asserted in tests
    __version__ = _dist_version("sm-parc")
except _PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0.dev0"

__all__ = [
    "LEGACY_SCORING_METHOD",
    "LEGACY_SCORING_METHOD_V2",
    "PQ_EXTENSION_KEY",
    "PQ_FAILED",
    "PQ_ISSUER_AWARE_MARKER",
    "PQ_KEY_INLINE",
    "PQ_KEY_PINNED",
    "PQ_KEY_RESOLVER",
    "PQ_NOT_CHECKED",
    "PQ_NOT_EVALUATED",
    "PQ_POLICIES",
    "PQ_PROFILE",
    "PQ_VERIFIED",
    "SCORING_METHOD",
    "SCORING_METHOD_ALIASES",
    "SCORING_METHOD_V2",
    "WARNING_ANCHOR_CHECK_DISABLED",
    "AdmissionPolicy",
    "AdmissionResult",
    "CredentialVerifyResult",
    "InclusionProof",
    "PQKeyResolver",
    "PQUnavailableError",
    "admit",
    "admit_over_published_ledger",
    "build_reputation_credential",
    "canonical_scoring_method",
    "did_from_private_key",
    "inclusion_proof",
    "is_issuer_aware",
    "parse_rfc3339_instant",
    "pq_available",
    "pq_issuer_key_resolver",
    "pq_signing_input",
    "same_scoring_method",
    "subject_severed_score",
    "verify_credential",
    "verify_credential_proof",
    "verify_inclusion",
]

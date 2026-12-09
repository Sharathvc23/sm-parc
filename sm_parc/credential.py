"""The reputation credential — build + verify a W3C VC over a VRP ledger.

A ReputationCredential wraps a VRP Receipts Ledger's commitment + scores
(``behavioral_merkle_root`` + the ``nanda-rep/0.2`` ``reputation_score`` /
``validity_rate`` / ``corroboration_rate``) as a W3C Verifiable Credential, signed
by the originating chapter or a credentialed auditor. The proof is Ed25519 over the
JCS-canonical VC sans-``proof`` — the same canonical signing path as ARP receipts
and DATs, so the whole stack verifies signatures one way.

A credential MAY also carry post-quantum (ML-DSA, FIPS 204) signatures next to the
Ed25519 proof: ``build_reputation_credential(..., pq_signer=...)`` adds them, and the
``pq_policy`` argument of :func:`verify_credential` (and of the admission gates)
decides what they must establish. Without ``pq_signer`` a credential is
byte-for-byte what it always was. See ``sm_parc.pq`` and ``SPEC.md`` §3.4.

The credential is the *portable* form: an agent carries it to a new chapter, which
verifies the proof and recomputes the ledger (see ``sm_parc.admission``) without
trusting the issuing chapter's live server. The default scoring method is the
corroborated, collusion-resistant ``nanda-rep/0.2`` — a wash-trading ring's score
is severed to ~0, so it cannot buy its way past the gate.
"""

from __future__ import annotations

import base64
import re
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import base58
import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import pq as _pq
from .context import CONTEXT_V2, CREDENTIAL_TYPE, PARC_CONTEXT, PROOF_TYPE
from .pq import PQ_EXTENSION_KEY, PQKeyResolver
from .scoring import is_known_scoring_method, is_pair_aware_method, same_scoring_method

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

_DID_PREFIX = b"\xed\x01"

# Bounds applied to text taken from a credential BEFORE it is decoded. An Ed25519
# did:key is 56 characters and an Ed25519 proofValue 88; both bounds leave room
# for every value 0.3.0 accepted, and refuse megabytes of base58/base64 outright.
_MAX_ISSUER_CHARS = 64
_MAX_PROOF_VALUE_CHARS = 256

# RFC 3339 `date-time`: full date, "T", full time (optional fraction), and a MANDATORY
# offset ("Z" or ±hh:mm). Stricter than ``datetime.fromisoformat`` on purpose: that
# parser also accepts a bare date, a space separator and an offset-less (naive) time,
# none of which name an instant.
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$"
)


def parse_rfc3339_instant(value: object) -> datetime | None:
    """Parse ``value`` as an RFC 3339 ``date-time`` naming a definite instant.

    Returns an offset-aware :class:`datetime` (comparable across offsets, so
    ``2026-07-07T05:00:00+05:00`` and ``2026-07-07T00:00:00Z`` are the same instant),
    or ``None`` when ``value`` is not a string, does not match the RFC 3339 grammar,
    carries no offset, or is otherwise unparseable. The gate compares instants, never
    strings: a string comparison is defeated by any offset other than ``Z``.
    """
    if not isinstance(value, str) or not _RFC3339_RE.match(value):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.utcoffset() is None:  # pragma: no cover - the regex forces an offset
        return None
    return parsed


def did_from_private_key(sk_bytes: bytes) -> str:
    """did:key for a 32-byte Ed25519 seed."""
    pk = Ed25519PrivateKey.from_private_bytes(sk_bytes).public_key().public_bytes_raw()
    return "did:key:z" + base58.b58encode(_DID_PREFIX + pk).decode("ascii")


#: The y-coordinates (bit 255, the sign of x, cleared) of the eight edwards25519
#: points of order 1, 2, 4 or 8, with the non-canonical encodings ``p`` and
#: ``p + 1``: with either sign bit, the 14 encodings of a small-order point. No
#: private key exists for such a point, and one constant signature verifies every
#: message under it.
_SMALL_ORDER_Y = frozenset(
    bytes.fromhex(encoded)
    for encoded in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)


def ed25519_key_problem(public_key: bytes) -> str | None:
    """Why ``public_key`` is refused as an issuer's Ed25519 key, or ``None``.

    Refused: anything but 32 bytes, a small-order point (it identifies nobody),
    and a y-coordinate that is not below 2^255 - 19 (RFC 8032 §5.1.3 makes its
    decoding fail; libraries that reduce it instead would disagree with ones that
    do not).
    """
    if len(public_key) != 32:
        return f"an Ed25519 public key is 32 bytes, got {len(public_key)}"
    if bytes(public_key[:31]) + bytes([public_key[31] & 0x7F]) in _SMALL_ORDER_Y:
        return "Ed25519 public key is a small-order point; it identifies nobody"
    if int.from_bytes(public_key, "little") & ((1 << 255) - 1) >= 2**255 - 19:
        return "Ed25519 public key is not canonically encoded (y >= p)"
    return None


def _pubkey_from_did(did_key: str) -> Ed25519PublicKey:
    if len(did_key) > _MAX_ISSUER_CHARS:
        raise ValueError("did:key is longer than any Ed25519 did:key")
    if not did_key.startswith("did:key:z"):
        raise ValueError(f"unsupported DID method: {did_key!r}")
    decoded = base58.b58decode(did_key[len("did:key:z") :])
    if len(decoded) != 34 or decoded[:2] != _DID_PREFIX:
        raise ValueError("not a did:key Ed25519 record")
    problem = ed25519_key_problem(decoded[2:])
    if problem is not None:
        raise ValueError(problem)
    return Ed25519PublicKey.from_public_bytes(decoded[2:])


def _canonical_bytes_for_signing(vc: dict[str, Any]) -> bytes:
    """JCS-canonical bytes of the VC with the ``proof`` removed."""
    return bytes(jcs.canonicalize({k: v for k, v in vc.items() if k != "proof"}))


def _canonical_for(vc: dict[str, Any]) -> Callable[[dict[str, Any]], bytes]:
    """``container -> bytes``: the JCS bytes of ``vc`` without ``proof`` and with
    ``container`` at the extension point (the post-quantum signing input's ``C``)."""

    def canonical_for(container: dict[str, Any]) -> bytes:
        body = {k: v for k, v in vc.items() if k != "proof"}
        body[PQ_EXTENSION_KEY] = container
        return bytes(jcs.canonicalize(body))

    return canonical_for


def pq_signing_input(vc: dict[str, Any]) -> bytes:
    """The exact bytes the ML-DSA key(s) of a hybrid credential sign.

    ``b"sm-signing/hybrid/v1\x00"`` followed by the JCS bytes of ``vc`` without
    ``proof`` and with every container entry's ``sig`` removed. Provided for
    implementers in other languages and for test vectors. Raises ``ValueError``
    when ``vc`` carries no container, and :class:`sm_parc.PQUnavailableError`
    without the ``pq`` extra.
    """
    present, container = _pq.find_container(vc)
    if not present or not isinstance(container, dict):
        raise ValueError(f"credential has no {PQ_EXTENSION_KEY!r} container")
    return _pq.signing_input(container, _canonical_for(vc))


def build_reputation_credential(
    *,
    ledger: dict[str, Any],
    issuer_sk: bytes,
    issuer_did: str | None = None,
    valid_from: str,
    valid_until: str,
    credential_id: str | None = None,
    ledger_uri: str | None = None,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
    scoring_method: str | None = None,
) -> dict[str, Any]:
    """Build + sign a ReputationCredential over ``ledger``.

    ``credentialSubject.scoring_method`` is, by default, the ledger's own
    ``scoring_method`` as written. A ledger without one raises ``ValueError``: sm-arp
    scores such a ledger with the 0.1 formula, so it cannot be labelled. Pass
    ``scoring_method`` to write another name of the SAME method, for example
    ``NEUTRAL_SCORING_METHOD_V2`` (``sm-rep/0.2``) to opt in to the new name over a
    ledger that sm-arp labelled ``nanda-rep/0.2``. It must be one of the five known
    names and name the ledger's method, else ``ValueError``. A ledger scored with
    ``sm-rep/0.3`` gives a ``sm-rep/0.3`` credential; that method has one name, and
    it is defined for a subject's own ledger, so combining it with ``ledger_uri``
    (a pointer to a community ledger) raises ``ValueError``.

    The credential ALWAYS carries an ``id``: ``credential_id`` when supplied (a
    non-empty string), else a freshly generated ``urn:uuid:<uuid4>``. Revocation at
    the gate is keyed on ``vc.id`` (``policy.revocation``), so an id-less credential
    would be unrevocable — the gate rejects one (``missing_id``), and this builder
    never mints one.

    Pass ``ledger_uri`` to mint a POINTER-mode credential: the facet then carries a
    handle to a published community ledger instead of expecting the subject's receipts
    to be presented inline. A pointer credential is what
    :func:`sm_parc.admit_over_published_ledger` consumes — the verifier fetches that
    ledger and re-runs collusion severance itself (see ``THREATMODEL.md``).

    ``credentialSubject`` IS the VRP facet: the ledger's
    ``behavioral_merkle_root`` + reputation scores + subject + ledger pointer. The
    facet mirrors the ledger's own ``scoring_method`` (defaulting to the
    corroborated ``nanda-rep/0.2``); when the ledger is ``nanda-rep/0.2`` the facet
    also carries its ``corroboration_rate`` (the 0.2 collusion-resistance signal).
    The issuer (``issuer_did``, defaulting to the key's own did) is the chapter
    (self-attested) or an auditor. ``valid_from`` / ``valid_until`` are RFC 3339
    ``date-time`` strings WITH an offset (caller-supplied; this module takes no
    wall-clock) and ``valid_from`` MUST NOT be after ``valid_until``; anything else
    raises ``ValueError`` here rather than minting a credential every gate rejects as
    ``malformed``.

    ``pq_signer`` (one ML-DSA ``sm_signing.Signer`` or several, from the ``pq``
    extra) makes the credential a **hybrid** credential: the ML-DSA key(s) sign the
    credential first, the container is stored under the top-level member
    ``"stellarminds.ai.hybrid_signatures"``, and the Ed25519 proof is then computed
    exactly as before over a body that includes the container (``SPEC.md`` §3.4).
    ``include_pq_pub=False`` leaves the ML-DSA public key out of the container (it
    is 1,952 bytes for ML-DSA-65); a verifier then needs a key resolver or a pin.
    Without ``pq_signer`` the credential is byte-for-byte what it always was.
    Raises :class:`sm_parc.PQUnavailableError` when ``pq_signer`` is given and the
    ``pq`` extra is not installed.
    """
    if not isinstance(include_pq_pub, bool):
        raise ValueError("include_pq_pub must be a bool")
    if credential_id is None:
        credential_id = f"urn:uuid:{uuid.uuid4()}"
    elif not credential_id:
        raise ValueError("credential_id must be a non-empty string")
    window_start = parse_rfc3339_instant(valid_from)
    window_end = parse_rfc3339_instant(valid_until)
    if window_start is None:
        raise ValueError(f"valid_from {valid_from!r} is not an RFC 3339 instant with offset")
    if window_end is None:
        raise ValueError(f"valid_until {valid_until!r} is not an RFC 3339 instant with offset")
    if window_start > window_end:
        raise ValueError("valid_from is after valid_until")
    issuer_did = issuer_did or did_from_private_key(issuer_sk)
    if "scoring_method" not in ledger:
        # sm-arp scores a ledger without a method with the 0.1 formula; labelling it
        # 0.2 here would mint a credential for a method the ledger was not scored with.
        raise ValueError(
            "ledger has no scoring_method; build it with sm-arp's build_ledger, which "
            "always records the method"
        )
    method = ledger["scoring_method"]
    if scoring_method is not None:
        if not is_known_scoring_method(scoring_method):
            raise ValueError(f"unknown scoring method {scoring_method!r}")
        if not same_scoring_method(scoring_method, method):
            raise ValueError(
                f"scoring_method {scoring_method!r} does not name the ledger's method {method!r}"
            )
        method = scoring_method
    if ledger_uri is not None and is_pair_aware_method(method):
        # No gate admits this (sm-rep/0.3 has no ledger-wide score), so do not mint it.
        raise ValueError(
            "sm-rep/0.3 is defined for a subject's own ledger; a pointer credential "
            "(ledger_uri) over a community ledger carries sm-rep/0.2"
        )
    subject: dict[str, Any] = {
        "id": ledger["subject"],
        "behavioral_merkle_root": ledger.get("behavioral_merkle_root"),
        "scoring_method": method,
        "reputation_score": ledger.get("reputation_score"),
        "validity_rate": ledger.get("validity_rate"),
        "receipt_count": ledger.get("receipt_count"),
        "as_of": ledger.get("as_of"),
    }
    # nanda-rep/0.2 facets carry the corroboration rate (the collusion-resistance
    # signal); a 0.1 ledger has none, so the field is omitted there.
    if "corroboration_rate" in ledger:
        subject["corroboration_rate"] = ledger.get("corroboration_rate")
    # Pointer mode: the facet names the published community ledger the verifier must
    # fetch + re-sever, rather than carrying the subject's receipts inline.
    if ledger_uri is not None:
        subject["ledger_uri"] = ledger_uri
    vc: dict[str, Any] = {
        "@context": [CONTEXT_V2, PARC_CONTEXT],
        "id": credential_id,
        "type": list(CREDENTIAL_TYPE),
        "issuer": issuer_did,
        "validFrom": valid_from,
        "validUntil": valid_until,
        "credentialSubject": subject,
    }
    if pq_signer is not None:
        # Nested order (sm-signing/hybrid/v1): the ML-DSA keys sign the body with
        # the container's sig members absent; the Ed25519 proof below then covers
        # the completed container.
        vc[PQ_EXTENSION_KEY] = _pq.sign_container(
            pq_signer, _canonical_for(vc), include_pub=include_pq_pub
        )
    sig = Ed25519PrivateKey.from_private_bytes(issuer_sk).sign(_canonical_bytes_for_signing(vc))
    vc["proof"] = {
        "type": PROOF_TYPE,
        "verificationMethod": issuer_did,
        "proofValue": base64.b64encode(sig).decode("ascii"),
    }
    return vc


@dataclass(frozen=True)
class CredentialVerifyResult:
    """What :func:`verify_credential` established about a credential's signatures.

    ``ok`` is the decision under the post-quantum policy. The other fields say what
    was actually established and are independent of each other: ``ok=True`` with
    ``pq_status="not-checked"`` means the credential rests on its Ed25519 proof
    alone, and :attr:`pq_reason` says why.
    """

    ok: bool
    #: ``signature`` (the Ed25519 proof failed) | ``pq_signature`` (the
    #: post-quantum policy rejected the credential) | ``verified``.
    stage: str
    detail: str
    #: The Ed25519 proof verified under ``issuer``.
    classical_ok: bool = False
    #: The credential carries the ``stellarminds.ai.hybrid_signatures`` member.
    pq_present: bool = False
    #: ``verified`` / ``failed`` / ``not-checked``. Never collapse ``not-checked``
    #: into success: see :attr:`pq_verified`.
    pq_status: str = _pq.PQ_NOT_CHECKED
    #: Why ``pq_status`` is what it is (``verified``, ``no-container``,
    #: ``backend-unavailable``, ``key-unavailable``, ``key-untrusted``,
    #: ``bad-signature``, ``kid-mismatch``, ``unknown-alg``,
    #: ``malformed-container``, ``binding-mismatch``, ``invalid-subject``,
    #: ``store-error``, ...). ``not-evaluated`` when the Ed25519 proof failed first
    #: (or, at an admission gate, the issuer is not trusted).
    pq_reason: str = _pq.PQ_NOT_EVALUATED
    pq_detail: str = ""
    #: ``resolver`` / ``pinned`` / ``inline``: where the ML-DSA key behind
    #: ``pq_status`` came from. ``inline`` means only the credential vouches for it.
    pq_key_source: str | None = None
    #: The binding store held a pin for the issuer, so a verified signature from
    #: the pinned key was required.
    pq_pin_required: bool = False

    @property
    def pq_verified(self) -> bool | None:
        """``True`` verified under a key the verifier vouches for
        (``pq_key_source`` ``resolver`` or ``pinned``), ``False`` failed, ``None``
        otherwise: not checked, or verified only under the credential's own ``pub``
        (``pq_key_source == "inline"``), which anyone who can forge the Ed25519
        proof can produce. ``pq_status`` still says ``verified`` for the latter."""
        if self.pq_status == _pq.PQ_VERIFIED and self.pq_key_source == _pq.PQ_KEY_INLINE:
            return None
        if self.pq_status == _pq.PQ_VERIFIED:
            return True
        if self.pq_status == _pq.PQ_FAILED:
            return False
        return None


def _require_issuer_aware(resolver: object, trust_inline_pub: object) -> None:
    """Raise ``ValueError`` when ``trust_inline_pub`` is truthy and ``resolver`` is
    given but not marked issuer-aware. Any truthy switch counts as trust here."""
    if trust_inline_pub and resolver is not None and not _pq.is_issuer_aware(resolver):
        raise ValueError(
            "pq_trust_inline_pub=True with a pq_key_resolver needs an issuer-aware resolver: "
            "build it with sm_parc.pq_issuer_key_resolver(...), or set "
            f"{_pq.PQ_ISSUER_AWARE_MARKER} = True on a resolver that never returns None for "
            "an issuer it holds keys for"
        )


def _check_pq_args(
    pq_policy: object,
    pq_key_resolver: object,
    pq_binding_store: object,
    pq_trust_inline_pub: object,
    pq_pin_new: object,
) -> None:
    """Refuse a mistake in the call itself (never a property of the credential)."""
    _pq.check_policy(pq_policy)
    _require_issuer_aware(pq_key_resolver, pq_trust_inline_pub)
    for name, value in (("pq_trust_inline_pub", pq_trust_inline_pub), ("pq_pin_new", pq_pin_new)):
        if not isinstance(value, bool):
            raise ValueError(f"{name} must be a bool")
    if pq_pin_new and pq_binding_store is None:
        raise ValueError("pq_pin_new needs pq_binding_store: there is nowhere to pin a key")
    if pq_policy == "classical":
        for name, value in (
            ("pq_key_resolver", pq_key_resolver),
            ("pq_binding_store", pq_binding_store),
            ("pq_trust_inline_pub", pq_trust_inline_pub),
            ("pq_pin_new", pq_pin_new),
        ):
            if value not in (None, False):
                raise ValueError(f"{name} has no effect under pq_policy='classical'")
    if pq_key_resolver is not None and not callable(pq_key_resolver):
        raise ValueError(
            "pq_key_resolver must be callable: (issuer, alg, kid) -> public key bytes or None"
        )
    if pq_binding_store is not None and not (
        callable(getattr(pq_binding_store, "get", None))
        and callable(getattr(pq_binding_store, "pin", None))
    ):
        raise ValueError(
            "pq_binding_store must provide get(subject) and pin(subject, alg, kid, *, pub=None)"
        )


@dataclass
class PQOptions:
    """The post-quantum settings of one verification, carried to every check in it.

    Built once per call by :meth:`of`; every path that verifies a credential signature
    (the proof check, both admission gates) receives the same instance, so no path
    falls back to defaults. With ``pq_pin_new`` the store is wrapped in a
    :class:`sm_parc.pq.PinStage` and nothing is written until :meth:`commit`.
    """

    policy: str = "auto"
    resolver: PQKeyResolver | None = None
    store: _pq.PinStage | _pq.GuardedStore | None = None
    trust_inline_pub: bool = False
    stage: _pq.PinStage | None = None

    def __post_init__(self) -> None:
        # Built directly, the options get the checks :meth:`of` makes on the same
        # values: a mistake in the call raises, it never selects a weaker check.
        _pq.check_policy(self.policy)
        _require_issuer_aware(self.resolver, self.trust_inline_pub)
        if not isinstance(self.trust_inline_pub, bool):
            raise ValueError("trust_inline_pub must be a bool")
        if self.policy == "classical":
            for name, value in (
                ("resolver", self.resolver),
                ("store", self.store),
                ("trust_inline_pub", self.trust_inline_pub),
                ("stage", self.stage),
            ):
                if value not in (None, False):
                    raise ValueError(f"{name} has no effect under policy 'classical'")
        if self.resolver is not None and not callable(self.resolver):
            raise ValueError(
                "resolver must be callable: (issuer, alg, kid) -> public key bytes or None"
            )
        for name, value in (("store", self.store), ("stage", self.stage)):
            if value is not None and not (
                callable(getattr(value, "get", None)) and callable(getattr(value, "pin", None))
            ):
                raise ValueError(
                    f"{name} must provide get(subject) and pin(subject, alg, kid, *, pub=None)"
                )

    @classmethod
    def of(
        cls,
        *,
        pq_policy: str = "auto",
        pq_key_resolver: PQKeyResolver | None = None,
        pq_binding_store: BindingStore | None = None,
        pq_trust_inline_pub: bool = False,
        pq_pin_new: bool = False,
    ) -> PQOptions:
        _check_pq_args(
            pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new
        )
        # Store failures become rejections (``store-error``), never exceptions.
        guarded = _pq.GuardedStore(pq_binding_store) if pq_binding_store is not None else None
        stage = _pq.PinStage(guarded) if pq_pin_new and guarded is not None else None
        store = stage if stage is not None else guarded
        return cls(pq_policy, pq_key_resolver, store, pq_trust_inline_pub, stage)

    def commit(self) -> _pq.PinRefusal | None:
        """Write staged pins (call only after every check accepted). ``None`` = ok."""
        if self.stage is None or not self.stage.pending:
            return None
        return self.stage.commit()

    def discard(self) -> None:
        if self.stage is not None:
            self.stage.discard()


def _classical(vc: object) -> tuple[bool, str]:
    """The Ed25519 proof check, exactly as sm-parc 0.3.0 made it (plus input bounds)."""
    if not isinstance(vc, dict):
        return False, "credential is not a JSON object"
    proof = vc.get("proof")
    issuer = vc.get("issuer")
    if not isinstance(proof, dict) or not isinstance(issuer, str):
        return False, "credential has no proof object or no issuer string"
    proof_value = proof.get("proofValue")
    if not isinstance(proof_value, str):
        return False, "proof.proofValue is not a string"
    if len(proof_value) > _MAX_PROOF_VALUE_CHARS:
        return False, "proof.proofValue is longer than any Ed25519 signature"
    try:
        pubkey = _pubkey_from_did(issuer)
        # validate=True: one spelling per proof (characters outside the base64
        # alphabet are refused, not skipped).
        pubkey.verify(
            base64.b64decode(proof_value, validate=True), _canonical_bytes_for_signing(vc)
        )
    except (InvalidSignature, ValueError):
        return False, "credential proof does not verify"
    except Exception:
        return False, "credential proof does not verify"
    return True, "credential proof verifies"


def _verify(
    vc: object, opts: PQOptions, *, issuer_trusted: Callable[[str], bool] | None = None
) -> CredentialVerifyResult:
    """Ed25519 proof, then the post-quantum policy. Writes no pin (see ``commit``).

    ``issuer_trusted`` (the admission gates' ``trusted_issuers`` test) runs after the
    Ed25519 proof and before the post-quantum policy: a credential from an issuer
    the caller does not trust is rejected (stage ``untrusted_issuer``) without
    asking the key resolver or the binding store about an issuer it chose itself.
    """
    classical_ok, detail = _classical(vc)
    present, container = _pq.find_container(vc)
    if not classical_ok:
        return CredentialVerifyResult(False, "signature", detail, pq_present=present)
    assert isinstance(vc, dict)  # _classical accepted it
    if issuer_trusted is not None and not issuer_trusted(vc["issuer"]):
        return CredentialVerifyResult(
            False,
            "untrusted_issuer",
            f"issuer {vc['issuer']} not in policy.trusted_issuers",
            classical_ok=True,
            pq_present=present,
        )
    checked = _pq.check(
        present,
        container,
        _canonical_for(vc),
        policy=opts.policy,
        resolver=opts.resolver,
        binding_store=opts.store,
        subject=vc["issuer"],
        trust_inline_pub=opts.trust_inline_pub,
        pin_new=opts.stage is not None,
    )
    return CredentialVerifyResult(
        checked.accepted,
        "verified" if checked.accepted else "pq_signature",
        detail if checked.accepted else checked.detail,
        classical_ok=True,
        pq_present=checked.present,
        pq_status=checked.status,
        pq_reason=checked.reason,
        pq_detail=checked.detail,
        pq_key_source=checked.key_source,
        pq_pin_required=checked.pin_required,
    )


def pin_conflict(result: CredentialVerifyResult, refusal: _pq.PinRefusal) -> CredentialVerifyResult:
    """``result`` turned into a rejection because its staged pin was not written:
    it lost a race (``binding-mismatch``) or the store failed (``store-error``)."""
    return replace(
        result,
        ok=False,
        stage="pq_signature",
        detail=refusal.detail,
        pq_status=_pq.PQ_FAILED,
        pq_reason=refusal.reason,
        pq_detail=refusal.detail,
        pq_key_source=None,
    )


def _resolve_instant(now: object) -> datetime | None:
    """``now`` as an offset-aware instant: ``None`` is the UTC wall clock, a string
    is parsed as RFC 3339, a :class:`datetime` must carry an offset. ``None`` when
    ``now`` names no instant."""
    if now is None:
        return datetime.now(UTC)
    if isinstance(now, datetime):
        return now if now.utcoffset() is not None else None
    return parse_rfc3339_instant(now)


def _inside_window(vc: dict[str, Any], instant: datetime) -> bool:
    """Whether ``instant`` lies inside the credential's ``validFrom``..``validUntil``."""
    start = parse_rfc3339_instant(vc.get("validFrom"))
    end = parse_rfc3339_instant(vc.get("validUntil"))
    return start is not None and end is not None and start <= instant <= end


def verify_credential(
    vc: dict[str, Any],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
    now: str | datetime | None = None,
) -> CredentialVerifyResult:
    """Verify the credential's Ed25519 proof under its ``issuer`` did:key, then what
    its optional post-quantum container must establish under ``pq_policy``.

    * ``"classical"`` — the container is ignored (sm-parc 0.3.0 behaviour).
    * ``"auto"`` (default) — the Ed25519 proof must verify. A container that can be
      checked (``pq`` extra installed and a key available) must verify; a wrong
      signature, a ``kid`` that does not match the key, an unknown ``alg`` or a
      malformed container rejects (stage ``pq_signature``). One that cannot be
      checked is accepted on the Ed25519 proof with ``pq_status="not-checked"``
      and the reason. Without a resolver, a key from the credential's own
      ``pub`` counts here and is reported as ``pq_key_source="inline"``:
      ``verified`` then means "some ML-DSA key signed this", not "the issuer's
      key did"; read ``pq_key_source``. With a resolver that holds no key for
      the issuer's ``kid``, such a signature is ``not-checked`` /
      ``key-untrusted`` instead.
    * ``"pq-required"`` — a container must be present and an entry must verify
      under a key the verifier trusts for this issuer: one ``pq_key_resolver``
      returned or the one pinned for the issuer in ``pq_binding_store``. Missing
      container, missing extra, missing key and a key only the credential vouches
      for all reject. Fail closed.

    ``pq_key_resolver(issuer, alg, kid)`` is asked for every entry with the
    credential's ``issuer``; its key wins over ``pub``. ``pq_binding_store`` is read
    under the ``issuer``; a pin makes ``auto`` as strict as ``pq-required`` for that
    issuer. With a resolver or a store, ``issuer`` must be the canonical spelling
    of its ``did:key`` (otherwise ``invalid-subject``). ``pq_trust_inline_pub=True``
    lets a key from ``pub`` alone be trusted (trust on first use): it satisfies
    ``pq-required`` and may be pinned.

    ``pq_pin_new=True`` pins the issuer's key once the credential is accepted, and
    only then, and only when every entry verified under a key the verifier vouches
    for (``resolver`` or already ``pinned``) or ``pq_trust_inline_pub=True``. A key
    that only the credential's own ``pub`` vouches for is never pinned otherwise,
    under ``auto`` as under ``pq-required``. This function checks signatures and,
    for pinning only, the validity window at ``now`` (default: the UTC wall clock):
    a credential outside its window is verified as usual but pins nothing. It does
    not check revocation, the trusted issuers or anything else the admission gates
    check, so enrol keys through a gate where you can. A pin is never replaced or
    removed by verification: rotating an issuer's key is an operator action in the
    store.

    Never raises for a bad credential, nor for a binding store that raises (that is
    a rejection, ``pq_reason="store-error"``). An unknown policy, a non-``bool``
    switch, ``pq_pin_new`` without a store, a resolver/store argument under
    ``"classical"`` or a ``now`` that names no instant raise ``ValueError``: they
    are mistakes in the call.
    """
    opts = PQOptions.of(
        pq_policy=pq_policy,
        pq_key_resolver=pq_key_resolver,
        pq_binding_store=pq_binding_store,
        pq_trust_inline_pub=pq_trust_inline_pub,
        pq_pin_new=pq_pin_new,
    )
    instant = _resolve_instant(now)
    if instant is None:
        raise ValueError(f"now {now!r} is not an RFC 3339 instant with offset")
    result = _verify(vc, opts)
    if not result.ok:
        opts.discard()
        return result
    if opts.stage is not None and opts.stage.pending and not _inside_window(vc, instant):
        # Signatures alone never enrol a key: an expired (or not yet valid)
        # credential may carry a key the issuer has since replaced.
        opts.discard()
        note = (
            "no pin was written: the credential is outside its validity window "
            f"at {instant.isoformat()}"
        )
        return replace(result, pq_detail=f"{result.pq_detail}; {note}")
    refusal = opts.commit()
    return result if refusal is None else pin_conflict(result, refusal)


def verify_credential_proof(
    vc: dict[str, Any],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
    now: str | datetime | None = None,
) -> bool:
    """True iff the VC's Ed25519 proof verifies under its ``issuer`` did:key over
    the JCS-canonical VC sans-``proof`` AND the optional post-quantum container is
    acceptable under ``pq_policy`` (default ``"auto"``; see :func:`verify_credential`,
    which also says *what* was verified)."""
    return verify_credential(
        vc,
        pq_policy=pq_policy,
        pq_key_resolver=pq_key_resolver,
        pq_binding_store=pq_binding_store,
        pq_trust_inline_pub=pq_trust_inline_pub,
        pq_pin_new=pq_pin_new,
        now=now,
    ).ok


__all__ = [
    "CredentialVerifyResult",
    "PQOptions",
    "build_reputation_credential",
    "did_from_private_key",
    "parse_rfc3339_instant",
    "pq_signing_input",
    "verify_credential",
    "verify_credential_proof",
]

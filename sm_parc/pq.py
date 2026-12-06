"""Optional post-quantum signatures on reputation credentials.

A ReputationCredential keeps its Ed25519 ``proof`` and MAY carry one or more
ML-DSA (FIPS 204) signatures next to it, in a container stored under one
top-level member of the credential::

    "stellarminds.ai.hybrid_signatures": {
      "v": 1,
      "signatures": [
        {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
      ]
    }

The Ed25519 proof signs the JCS bytes of the whole credential except ``proof``,
so it covers the container. A verifier that has never heard of the container
(sm-parc 0.3.0 and earlier) ignores the member and verifies the credential as it
always has. The post-quantum signature covers ``issuer``, because ``issuer`` is
part of the signed body. See ``SPEC.md`` §3.4.

This module is the only place ``sm_parc`` touches the hybrid profile
``sm-signing/hybrid/v1``. The profile itself (container layout, signing input,
policies, key binding) is implemented by the ``sm-signing`` package, installed
by the ``pq`` extra (``pip install 'sm-parc[pq]'``). It is imported lazily:
importing ``sm_parc``, and issuing or verifying a credential that has no
container, never imports it (unless a binding store is given, whose pins also
govern a credential without a container). Without it a container cannot be
checked, which is reported as ``not-checked`` / ``backend-unavailable``, never as
verified.

A key is trusted **for one issuer**. The verifier's key resolver is asked
``(issuer, alg, kid)`` with the ``issuer`` of the credential being checked, and a
pin is looked up under that ``issuer``. A key the verifier holds for another
issuer is not a trusted key for this one.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, cast

import base58

if TYPE_CHECKING:
    from sm_signing import BindingStore, PinnedBinding, SigAlg, Signer

#: The top-level credential member that holds the hybrid container.
PQ_EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"

#: Identifier of the hybrid profile the container follows. The post-quantum
#: signing input is this identifier, one zero byte, then the credential's JCS
#: bytes without ``proof`` and without any entry's ``sig``
#: (see :func:`sm_parc.pq_signing_input`).
PQ_PROFILE = "sm-signing/hybrid/v1"

#: Verification policies. ``auto`` is the default.
PQ_POLICIES = ("classical", "auto", "pq-required")

#: ``pq_status`` values. ``not-checked`` is never ``verified``.
PQ_VERIFIED = "verified"
PQ_FAILED = "failed"
PQ_NOT_CHECKED = "not-checked"
PQ_STATUSES = (PQ_VERIFIED, PQ_FAILED, PQ_NOT_CHECKED)

#: ``pq_reason`` when the post-quantum check did not run at all: verification
#: stopped before it (the Ed25519 proof failed, or, at an admission gate, the
#: issuer is not in ``policy.trusted_issuers``).
PQ_NOT_EVALUATED = "not-evaluated"

#: ``pq_key_source`` values: where the ML-DSA key behind ``pq_status`` came from.
#: ``resolver``: the verifier's key resolver returned it. ``pinned``: it is the
#: key pinned for the issuer in the binding store. ``inline``: only the
#: credential's own ``pub`` vouches for it.
PQ_KEY_RESOLVER = "resolver"
PQ_KEY_PINNED = "pinned"
PQ_KEY_INLINE = "inline"
PQ_KEY_SOURCES = (PQ_KEY_RESOLVER, PQ_KEY_PINNED, PQ_KEY_INLINE)

#: ``resolver(issuer, alg, kid) -> bytes | None``: the raw ML-DSA public key the
#: verifier trusts **for that issuer**, or ``None`` when it holds none.
#:
#: ``issuer`` is the Ed25519 ``did:key`` that signed the credential being checked
#: (its ``issuer`` member); ``alg`` and ``kid`` are those of the container entry,
#: as plain strings. A key is trusted only for the issuer it was registered for: a
#: resolver must never answer for one issuer with a key it holds for another, or
#: any issuer whose key the verifier holds could sign as any other.
#:
#: It is asked for every container entry, with or without ``pub``, and a key it
#: returns is the key that is used: it is checked against ``kid``, and an entry
#: whose ``pub`` is a different key fails (``key-conflict``). A resolver that
#: holds a key for the issuer and is asked about another ``kid`` should return the
#: issuer's key all the same: the entry then fails (``kid-mismatch``) under
#: ``auto`` as well as ``pq-required``, instead of being left to the credential's
#: own ``pub``. The simplest resolver, a map from issuer to that issuer's key, does
#: exactly that. If it raises, or returns anything but key bytes or ``None``, the
#: credential is rejected (``resolver-error``).
PQKeyResolver = Callable[[str, str, str], bytes | None]

# Ed25519 did:key multicodec prefix and the bound on a did:key before it is decoded.
_ED25519_MULTICODEC = b"\xed\x01"
_MAX_DID_CHARS = 64

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-parc[pq]'"


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


@dataclass(frozen=True)
class PQCheck:
    """What the container establishes for a credential whose Ed25519 proof verified."""

    #: The decision under the policy (the Ed25519 proof is already known good).
    accepted: bool
    #: The credential carries the container member.
    present: bool
    #: ``verified`` / ``failed`` / ``not-checked``.
    status: str
    #: Why ``status`` is what it is.
    reason: str
    #: One sentence for a human.
    detail: str
    #: ``resolver`` / ``pinned`` / ``inline``, or ``None`` when no key was used.
    key_source: str | None = None
    #: The binding store held a pin for the issuer, so a verified signature from
    #: the pinned key was required, under ``auto`` as well.
    pin_required: bool = False


def check_policy(policy: object) -> str:
    """Return ``policy`` if it names a policy; raise ``ValueError`` otherwise.

    A policy is the verifier's choice, never the credential's, and an unknown name
    is a programming error: it must not silently select a weaker policy.
    """
    if not isinstance(policy, str) or policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    return policy


def pq_available() -> bool:
    """Whether the hybrid profile implementation (the ``pq`` extra) can be imported.

    ``True`` does not promise that ML-DSA itself is usable: that also needs a
    ``cryptography`` build with ML-DSA support, which the extra requires. A
    container whose signature cannot be checked for that reason is reported as
    ``not-checked`` / ``backend-unavailable``.

    An installed ``sm-signing`` older than the version the extra requires does not
    count: it does not apply the key-trust rules this module relies on.
    """
    return _load_verify_hybrid() is not None


def _load_verify_hybrid() -> Callable[..., Any] | None:
    """``sm_signing.verify_hybrid``, or ``None`` when the ``pq`` extra is missing.

    ``KeySource`` is imported with it on purpose. It exists only in the releases
    that apply the trusted-key rule of ``pq-required``, never pin implicitly and
    bound their input; an older install is treated as absent instead of being
    asked to enforce rules it does not have.
    """
    try:
        from sm_signing import KeySource, verify_hybrid  # noqa: F401
    except ImportError:
        return None
    return cast(Callable[..., Any], verify_hybrid)


def _require_implementation(what: str) -> None:
    """Raise :class:`PQUnavailableError` unless the profile implementation that
    verification uses is installed. Issuing is gated on the same probe as
    verifying, so an issuer cannot produce credentials it could not check itself."""
    if _load_verify_hybrid() is None:
        raise PQUnavailableError(f"{what} needs the hybrid profile implementation; {_INSTALL_HINT}")


def canonical_ed25519_did(subject: object) -> bool:
    """Whether ``subject`` is an Ed25519 ``did:key`` in its one canonical spelling.

    The text is bounded before it is decoded. Never raises.
    """
    if not isinstance(subject, str) or len(subject) > _MAX_DID_CHARS:
        return False
    if not subject.startswith("did:key:z"):
        return False
    try:
        decoded = base58.b58decode(subject[len("did:key:z") :])
    except Exception:
        return False
    if len(decoded) != 34 or decoded[:2] != _ED25519_MULTICODEC:
        return False
    return subject == "did:key:z" + base58.b58encode(decoded).decode("ascii")


#: ``pq_reason`` when the verifier's binding store raised. The credential is
#: rejected: a pin that cannot be read cannot be honoured, and a pin that cannot
#: be written was not written.
PQ_STORE_ERROR = "store-error"


class StoreError(Exception):
    """The verifier's binding store raised. Carried out of the profile
    implementation by :class:`GuardedStore` and turned into a rejection
    (``store-error``) by :func:`check` and :meth:`PinStage.commit`."""


class GuardedStore:
    """The verifier's binding store, with its own failures made recognisable.

    Any exception from ``get`` or ``pin`` is re-raised as :class:`StoreError`,
    except ``BindingConflict`` from ``pin``, which is the store's answer to a
    concurrent pin and keeps its meaning.
    """

    def __init__(self, store: BindingStore) -> None:
        self._store = store

    def get(self, subject: str) -> PinnedBinding | None:
        try:
            return self._store.get(subject)
        except Exception as exc:
            raise StoreError(f"binding store get() raised {type(exc).__name__}: {exc}") from exc

    def pin(self, subject: str, alg: SigAlg, kid: str, *, pub: str | None = None) -> PinnedBinding:
        # Only the profile implementation calls this, so it is importable here.
        from sm_signing import BindingConflict

        try:
            return self._store.pin(subject, alg, kid, pub=pub)
        except BindingConflict:
            raise
        except Exception as exc:
            raise StoreError(f"binding store pin() raised {type(exc).__name__}: {exc}") from exc


@dataclass(frozen=True)
class PinRefusal:
    """Why :meth:`PinStage.commit` did not write a staged pin."""

    #: ``binding-mismatch`` (another key was pinned for the issuer meanwhile) or
    #: ``store-error`` (the store raised).
    reason: str
    detail: str


class PinStage:
    """A binding store that holds new pins back until the verdict is in.

    Reads go through to the verifier's store. A pin requested during a
    verification (``pq_pin_new``) is recorded here instead of being written.
    :meth:`commit` writes the staged pins, and is called only after every check
    of the whole verification has accepted the credential (for the admission
    gate: after the agent is admitted). A rejected credential, at whatever stage
    it is rejected, leaves the verifier's store as it was.
    """

    def __init__(self, store: BindingStore | GuardedStore) -> None:
        self._store: GuardedStore = (
            store if isinstance(store, GuardedStore) else GuardedStore(store)
        )
        self._staged: dict[str, PinnedBinding] = {}

    def get(self, subject: str) -> PinnedBinding | None:
        staged = self._staged.get(subject)
        return staged if staged is not None else self._store.get(subject)

    def pin(self, subject: str, alg: SigAlg, kid: str, *, pub: str | None = None) -> PinnedBinding:
        # Only the profile implementation calls this, so it is importable here.
        from sm_signing import BindingConflict, PinnedBinding

        existing = self.get(subject)
        if existing is not None:
            if (existing.alg, existing.kid) == (alg, kid):
                return existing
            raise BindingConflict(
                f"{subject} is already pinned to {existing.alg} {existing.kid}; "
                f"refusing {alg} {kid}"
            )
        binding = PinnedBinding(subject=subject, alg=alg, kid=kid, first_seen=time.time(), pub=pub)
        self._staged[subject] = binding
        return binding

    @property
    def pending(self) -> bool:
        """Whether any pin is waiting to be written."""
        return bool(self._staged)

    def discard(self) -> None:
        """Drop the staged pins without writing them."""
        self._staged = {}

    def unstage(self, subject: str) -> bool:
        """Drop the pin staged for ``subject``, if any. Returns whether there was one."""
        return self._staged.pop(subject, None) is not None

    def commit(self) -> PinRefusal | None:
        """Write the staged pins to the verifier's store.

        Returns ``None`` when every pin was written, otherwise why one was
        refused: another verification pinned a different key for that issuer in
        the meantime (``binding-mismatch``), or the store raised
        (``store-error``). The store is read for every staged issuer before
        anything is written, so a conflict that already exists writes nothing.
        Each write is the store's own atomic compare-and-set. Never raises.
        """
        from sm_signing import BindingConflict

        staged, self._staged = self._staged, {}
        try:
            for subject, binding in staged.items():
                current = self._store.get(subject)
                if current is not None and (current.alg, current.kid) != (
                    binding.alg,
                    binding.kid,
                ):
                    return PinRefusal(
                        "binding-mismatch",
                        f"{subject} was pinned to {current.alg} {current.kid} while this "
                        f"credential was being verified; refusing {binding.alg} {binding.kid}",
                    )
            for subject, binding in staged.items():
                try:
                    written = self._store.pin(subject, binding.alg, binding.kid, pub=binding.pub)
                except BindingConflict as exc:
                    return PinRefusal("binding-mismatch", str(exc))
                if (written.alg, written.kid) != (binding.alg, binding.kid):
                    return PinRefusal(
                        "binding-mismatch",
                        f"{subject} is pinned to {written.alg} {written.kid}; "
                        f"refusing {binding.alg} {binding.kid}",
                    )
        except StoreError as exc:
            return PinRefusal(PQ_STORE_ERROR, f"the pin was not written: {exc}")
        return None


def resolver_for_issuer(
    resolver: PQKeyResolver | None, issuer: str
) -> Callable[[Any, str], bytes | None] | None:
    """The verifier's resolver, narrowed to one issuer.

    The profile implementation asks ``(alg, kid)``. What it is given is a closure
    over the ``issuer`` of the credential being checked, so the verifier's
    resolver always answers the question "is this the key of *this* issuer".
    """
    if resolver is None:
        return None

    def resolve(alg: Any, kid: str) -> bytes | None:
        return resolver(issuer, str(alg), kid)

    return resolve


def _check_without_implementation(
    present: bool,
    *,
    required: bool,
    binding_store: PinStage | GuardedStore | None,
    subject: str,
) -> PQCheck:
    """The verdict of a verifier that has no profile implementation. Nothing in
    the container is examined.

    A binding store is still honoured as far as it can be: a pin is a commitment
    that a signature from the pinned key verifies, and that cannot be established
    here, so a credential from a pinned issuer is rejected under ``auto`` too. The
    alternative, accepting it as "not checked", would let a missing dependency
    silently undo the pin.
    """
    status, reason = PQ_NOT_CHECKED, "backend-unavailable" if present else "no-container"
    detail = (
        f"the post-quantum container was not checked; {_INSTALL_HINT}"
        if present
        else "the credential carries no post-quantum container"
    )
    if binding_store is None:
        return PQCheck(not required, present, status, reason, detail)
    if not canonical_ed25519_did(subject):
        return PQCheck(
            False,
            present,
            PQ_FAILED,
            "invalid-subject",
            "a binding store needs issuer to be a canonical Ed25519 did:key",
        )
    pinned = binding_store.get(subject) is not None
    if pinned:
        detail = (
            f"{subject} has a pinned post-quantum key, so a verified signature from "
            f"that key is required; {detail}"
        )
    return PQCheck(
        not required and not pinned, present, status, reason, detail, pin_required=pinned
    )


def find_container(vc: object) -> tuple[bool, Any]:
    """``(present, value)`` for the hybrid container of ``vc``.

    ``present`` is true when ``vc`` is an object that has the
    :data:`PQ_EXTENSION_KEY` member, whatever its value. Never raises.
    """
    if not isinstance(vc, dict) or PQ_EXTENSION_KEY not in vc:
        return False, None
    return True, vc[PQ_EXTENSION_KEY]


def sign_container(
    signers: Signer | Sequence[Signer],
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    include_pub: bool,
) -> dict[str, Any]:
    """Build the signed container for a credential.

    ``canonical_for(container)`` returns the credential's JCS bytes with
    ``container`` embedded and without ``proof``. It is called once, with the
    container whose entries have no ``sig`` yet.
    """
    _require_implementation("issuing a hybrid credential")
    from sm_signing import complete_container, prepare_container

    prepared: dict[str, Any] = prepare_container(signers, include_pub=include_pub)
    completed: dict[str, Any] = complete_container(prepared, signers, canonical_for(prepared))
    return completed


def signing_input(container: Any, canonical_for: Callable[[dict[str, Any]], bytes]) -> bytes:
    """The exact bytes an ML-DSA key signs for a credential that carries ``container``."""
    _require_implementation("computing the post-quantum signing input")
    from sm_signing import hybrid_signing_input, strip_signatures

    message: bytes = hybrid_signing_input(canonical_for(strip_signatures(container)))
    return message


def check(
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    binding_store: BindingStore | None,
    subject: str,
    trust_inline_pub: bool = False,
    pin_new: bool = False,
) -> PQCheck:
    """Decide what the container adds, under ``policy``, for a credential whose
    Ed25519 proof has already verified.

    ``subject`` is the credential's ``issuer``: the Ed25519 identity whose key
    verified the proof. It is the issuer ``resolver`` is asked about, and what a
    pin in ``binding_store`` is looked up (and, with ``pin_new``, recorded) under,
    so with a store it must be the canonical spelling of that ``did:key``; any
    other spelling is rejected (``invalid-subject``).

    With a ``resolver`` or a ``binding_store``, ``subject`` must be the canonical
    spelling of an Ed25519 ``did:key``; any other spelling is rejected
    (``invalid-subject``) before the resolver or the store is consulted, so they
    are only ever asked about the exact string the caller's own issuer checks see.

    ``trust_inline_pub`` lets a key that only the credential's own ``pub`` vouches
    for be trusted: it satisfies ``pq-required``, it counts under ``auto`` when a
    resolver holds no key for the issuer, and ``pin_new`` may pin it (trust on
    first use). Without it:

    * when a ``resolver`` is given and holds no key for this issuer's ``kid``, an
      entry that verifies only under its own ``pub`` is reported as
      ``not-checked`` / ``key-untrusted``, under ``auto`` as under
      ``pq-required``; an unknown key is not an inline key;
    * ``pin_new`` pins only when every entry verified under a key the verifier
      vouches for (``resolver`` or ``pinned``), never a key only the credential
      carries.

    ``pin_new`` lets an accepted credential pin its issuer's key when the issuer
    has no pin yet. A caller that still has checks to make passes a
    :class:`PinStage` as ``binding_store`` and commits it when the last check has
    passed; given a plain store, the pin is written before this returns.

    Never raises for a bad credential, nor for a resolver or a binding store
    that raises: a store failure is a rejection with reason ``store-error``.
    """
    if policy == "classical":
        return PQCheck(
            True,
            present,
            PQ_NOT_CHECKED,
            "policy-classical",
            "policy 'classical' ignores the post-quantum container",
        )
    required = policy == "pq-required"
    if (resolver is not None or binding_store is not None) and not canonical_ed25519_did(subject):
        return PQCheck(
            False,
            present,
            PQ_FAILED,
            "invalid-subject",
            "a key resolver or a binding store needs issuer to be a canonical Ed25519 did:key",
        )
    if not present and binding_store is None:
        # Nothing to check and no pin to consult: the profile implementation is
        # not needed, and not imported.
        return PQCheck(
            not required,
            False,
            PQ_NOT_CHECKED,
            "no-container",
            "the credential carries no post-quantum container",
        )
    store: PinStage | GuardedStore | None = None
    if binding_store is not None:
        store = (
            binding_store
            if isinstance(binding_store, PinStage | GuardedStore)
            else GuardedStore(binding_store)
        )
    try:
        return _check_guarded(
            present,
            container,
            canonical_for,
            policy=policy,
            resolver=resolver,
            store=store,
            subject=subject,
            trust_inline_pub=trust_inline_pub,
            pin_new=pin_new,
        )
    except StoreError as exc:
        return PQCheck(
            False,
            present,
            PQ_FAILED,
            PQ_STORE_ERROR,
            f"the binding store could not be used, so no pin could be honoured: {exc}",
        )


def _check_guarded(
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    store: PinStage | GuardedStore | None,
    subject: str,
    trust_inline_pub: bool,
    pin_new: bool,
) -> PQCheck:
    """:func:`check` after the argument checks; a store failure raises :class:`StoreError`."""
    required = policy == "pq-required"
    verify_hybrid = _load_verify_hybrid()
    if verify_hybrid is None:
        return _check_without_implementation(
            present, required=required, binding_store=store, subject=subject
        )
    if present and container is None:
        return PQCheck(
            False, True, PQ_FAILED, "malformed-container", "container must be a JSON object"
        )
    # Pins are always staged here, so a pin can be withdrawn below before it is
    # written. A stage the caller passed in is committed by the caller.
    own_stage: PinStage | None = None
    stage: PinStage | None = None
    if pin_new and store is not None:
        if isinstance(store, PinStage):
            stage = store
        else:
            stage = own_stage = PinStage(store)
    try:
        result = verify_hybrid(
            container if present else None,
            canonical_for,
            classical_ok=True,
            policy=policy,
            resolver=resolver_for_issuer(resolver, subject),
            binding_store=stage if stage is not None else store,
            subject=subject if store is not None else None,
            trust_inline_pub=trust_inline_pub,
            pin_new=pin_new,
        )
    except RecursionError:
        return PQCheck(
            False,
            present,
            PQ_FAILED,
            "malformed-container",
            "container is nested too deeply to process",
        )
    checked = PQCheck(
        bool(result.accepted),
        present,
        str(result.pq_status),
        str(result.reason),
        str(result.detail),
        key_source=None if result.key_source is None else str(result.key_source),
        pin_required=bool(result.pin_required),
    )
    if not trust_inline_pub:
        checked = _distrust_inline(
            checked, result.entries, resolver=resolver, stage=stage, subject=subject
        )
    if own_stage is not None:
        if checked.accepted:
            refusal = own_stage.commit()
            if refusal is not None:
                return replace(
                    checked,
                    accepted=False,
                    status=PQ_FAILED,
                    reason=refusal.reason,
                    detail=refusal.detail,
                    key_source=None,
                )
        else:
            own_stage.discard()
    return checked


def _distrust_inline(
    checked: PQCheck,
    entries: Sequence[Any],
    *,
    resolver: PQKeyResolver | None,
    stage: PinStage | None,
    subject: str,
) -> PQCheck:
    """Apply the rule for a key only the credential carries, when the verifier
    has not opted in to trusting such a key (``trust_inline_pub=False``).

    1. With a resolver, an entry that verified only under its own ``pub`` is not
       trusted: the resolver was asked and holds no key for this issuer's
       ``kid``. Under ``auto`` the result becomes ``not-checked`` /
       ``key-untrusted`` unless another entry verified under a trusted key.
       (Under ``pq-required``, and for a pinned issuer, the profile
       implementation already reports such an entry as ``key-untrusted``.)
    2. A pin staged on the strength of such an entry is withdrawn: a pin is
       written only when every entry verified under a key the verifier vouches
       for. Otherwise whoever holds the Ed25519 key could pin an ML-DSA key of
       their own and lock the real issuer out.
    """
    inline_only = [
        e
        for e in entries
        if str(e.status) == PQ_VERIFIED
        and e.key_source is not None
        and str(e.key_source) == PQ_KEY_INLINE
    ]
    if not inline_only:
        return checked
    if resolver is not None and checked.accepted and checked.status == PQ_VERIFIED:
        trusted = [
            e
            for e in entries
            if str(e.status) == PQ_VERIFIED
            and e.key_source is not None
            and str(e.key_source) != PQ_KEY_INLINE
        ]
        if trusted:
            checked = replace(
                checked,
                key_source=str(trusted[0].key_source),
                detail=f"accepted under 'auto': {trusted[0].detail}",
            )
        else:
            checked = replace(
                checked,
                accepted=not checked.pin_required,
                status=PQ_NOT_CHECKED,
                reason="key-untrusted",
                detail=(
                    "accepted under 'auto': the ML-DSA signature verifies only under the "
                    "credential's own 'pub', and the key resolver holds no key for this "
                    "issuer and kid, so the post-quantum signature is not trusted"
                ),
                key_source=PQ_KEY_INLINE,
            )
    if stage is not None and stage.unstage(subject):
        checked = replace(
            checked,
            detail=(
                f"{checked.detail}; no pin was written: only the credential's own 'pub' "
                "vouches for its key (pq_trust_inline_pub=True pins it on first use)"
            ),
        )
    return checked


__all__ = [
    "PQ_EXTENSION_KEY",
    "PQ_FAILED",
    "PQ_KEY_INLINE",
    "PQ_KEY_PINNED",
    "PQ_KEY_RESOLVER",
    "PQ_KEY_SOURCES",
    "PQ_NOT_CHECKED",
    "PQ_NOT_EVALUATED",
    "PQ_POLICIES",
    "PQ_PROFILE",
    "PQ_STATUSES",
    "PQ_STORE_ERROR",
    "PQ_VERIFIED",
    "GuardedStore",
    "PQCheck",
    "PQKeyResolver",
    "PQUnavailableError",
    "PinRefusal",
    "PinStage",
    "StoreError",
    "check",
    "check_policy",
    "find_container",
    "pq_available",
    "sign_container",
    "signing_input",
]

"""Names of the VRP scoring methods a reputation credential carries (SPEC.md §2.1).

The corroborated, collusion-resistant method is ``sm-rep/0.2``
(:data:`SCORING_METHOD_V2`); the self-attested one is ``sm-rep/0.1``. Until
sm-parc 0.4.x they were called ``nanda-rep/0.2`` and ``nanda-rep/0.1``. The old
names are deprecated aliases: the admission gate treats each exactly as its new
name, and they are accepted at least until 0.6.0.

These names are defined here, not imported from ``sm_arp.vrp``, so that the gate
accepts both names whichever sm-arp release is installed: sm-arp before 0.6.0
writes the old names, sm-arp 0.6.0 and later the new ones. A value already in a
ledger or a signed credential is never rewritten.
"""

from __future__ import annotations

SCORING_METHOD = "sm-rep/0.1"
SCORING_METHOD_V2 = "sm-rep/0.2"

# Deprecated aliases: accepted on input, never written by default.
LEGACY_SCORING_METHOD = "nanda-rep/0.1"
LEGACY_SCORING_METHOD_V2 = "nanda-rep/0.2"

#: Old name -> new name, for every renamed scoring method.
SCORING_METHOD_ALIASES: dict[str, str] = {
    LEGACY_SCORING_METHOD: SCORING_METHOD,
    LEGACY_SCORING_METHOD_V2: SCORING_METHOD_V2,
}


def canonical_scoring_method(method: object) -> object:
    """The current name of ``method`` (``nanda-rep/0.2`` -> ``sm-rep/0.2``,
    ``nanda-rep/0.1`` -> ``sm-rep/0.1``). Anything else, including a value that is
    not a string, is returned unchanged."""
    if isinstance(method, str):
        return SCORING_METHOD_ALIASES.get(method, method)
    return method


def same_scoring_method(a: object, b: object) -> bool:
    """True when ``a`` and ``b`` name the same scoring method under either name.
    Only strings name a method: a non-string never matches anything."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return canonical_scoring_method(a) == canonical_scoring_method(b)


__all__ = [
    "LEGACY_SCORING_METHOD",
    "LEGACY_SCORING_METHOD_V2",
    "SCORING_METHOD",
    "SCORING_METHOD_ALIASES",
    "SCORING_METHOD_V2",
    "canonical_scoring_method",
    "same_scoring_method",
]

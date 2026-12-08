"""Names of the VRP scoring methods a reputation credential carries (SPEC.md §2.1).

Each method has an old name and a new one:

    nanda-rep/0.1  ->  sm-rep/0.1   (self-attested)
    nanda-rep/0.2  ->  sm-rep/0.2   (corroborated, collusion-resistant)

The rename happens in two phases. In 0.5.x (phase 1) credentials and policies are
written with the old names by default (:data:`SCORING_METHOD_V2` is
``nanda-rep/0.2``, as in 0.4.x), and the new names are opt-in
(:data:`NEUTRAL_SCORING_METHOD_V2`). In 0.6.0 (phase 2) the new names become the
default. The admission gate always accepts both names and treats each old name
exactly as its new name. Any other string is not a scoring method.

These names are defined here, never taken from ``sm_arp.vrp``: the defaults of
sm-parc do not depend on which sm-arp release is installed. A value already in a
ledger or a signed credential is never rewritten.
"""

from __future__ import annotations

# The old names (deprecated). What sm-parc 0.4.x and sm-arp 0.5.x write.
LEGACY_SCORING_METHOD = "nanda-rep/0.1"
LEGACY_SCORING_METHOD_V2 = "nanda-rep/0.2"

# The new names. Opt-in for writing in 0.5.x; the default from 0.6.0.
NEUTRAL_SCORING_METHOD = "sm-rep/0.1"
NEUTRAL_SCORING_METHOD_V2 = "sm-rep/0.2"

# The names WRITTEN BY DEFAULT: the old names throughout 0.5.x.
SCORING_METHOD = LEGACY_SCORING_METHOD
SCORING_METHOD_V2 = LEGACY_SCORING_METHOD_V2

#: Old name -> new name, for every renamed scoring method.
SCORING_METHOD_ALIASES: dict[str, str] = {
    LEGACY_SCORING_METHOD: NEUTRAL_SCORING_METHOD,
    LEGACY_SCORING_METHOD_V2: NEUTRAL_SCORING_METHOD_V2,
}

#: The only scoring methods: both names of 0.1 and of 0.2.
KNOWN_SCORING_METHODS: frozenset[str] = frozenset(
    (
        LEGACY_SCORING_METHOD,
        LEGACY_SCORING_METHOD_V2,
        NEUTRAL_SCORING_METHOD,
        NEUTRAL_SCORING_METHOD_V2,
    )
)


def is_known_scoring_method(method: object) -> bool:
    """True for either name of the 0.1 or the 0.2 method, and for nothing else."""
    return isinstance(method, str) and method in KNOWN_SCORING_METHODS


def canonical_scoring_method(method: object) -> object:
    """The new name of ``method`` (``nanda-rep/0.2`` -> ``sm-rep/0.2``,
    ``nanda-rep/0.1`` -> ``sm-rep/0.1``). Anything else, including a value that is
    not a string, is returned unchanged."""
    if isinstance(method, str):
        return SCORING_METHOD_ALIASES.get(method, method)
    return method


def same_scoring_method(a: object, b: object) -> bool:
    """True when ``a`` and ``b`` are names of the same scoring method. Both must be
    one of the four known names: an unknown name never matches anything, not even
    itself."""
    if not is_known_scoring_method(a) or not is_known_scoring_method(b):
        return False
    return canonical_scoring_method(a) == canonical_scoring_method(b)


__all__ = [
    "KNOWN_SCORING_METHODS",
    "LEGACY_SCORING_METHOD",
    "LEGACY_SCORING_METHOD_V2",
    "NEUTRAL_SCORING_METHOD",
    "NEUTRAL_SCORING_METHOD_V2",
    "SCORING_METHOD",
    "SCORING_METHOD_ALIASES",
    "SCORING_METHOD_V2",
    "canonical_scoring_method",
    "is_known_scoring_method",
    "same_scoring_method",
]

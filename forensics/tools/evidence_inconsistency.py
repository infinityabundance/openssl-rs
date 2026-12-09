"""evidence_inconsistency.py -- root-cause buckets for INCONSISTENT records.

``evidence_currency.py --freshness`` answers *whether* a record is current.  It
does not answer *why* an ``INCONSISTENT`` record is inconsistent, and the
``reasons``/``differing_inputs`` it emits are symptoms (``absent-at-observed``,
``digest-mismatch-at-observed``, ``observed-at-not-ancestor-of-head``), not
causes.  Repairing records under Option D requires the cause: a self-
contradictory observation must be superseded by a *new* observation, whereas a
tooling defect must be fixed in the tool, and an observation on a now-diverged
lineage is not a record defect at all.

This module is the deterministic classifier that assigns one bucket per
observation from facts the caller has already measured (blob digests at the
declared observation commit and at HEAD, plus structure).  It performs no git
access and no I/O, so it can be exercised on synthetic records.

Option D -- a correction preserves what was believed
---------------------------------------------------
Nothing here rewrites a historical observation.  The buckets separate the
remediations:

``producer-pinned-base`` / ``digest-uncommitted``
    the record's recorded bytes do not describe its declared ``observed_at``.
    The correction is a **new observation** in the current tree that declares
    the identity it actually hashed and ``supersedes`` the old observation;
    the old record keeps its ``observed_at`` unchanged.
``nested-history-flattening`` / ``alias-path``
    the record is not self-contradictory; the *tool* could not resolve it.  The
    correction is a **tooling fix**, and no new observation is required.
``history-divergence``
    the observation is internally consistent but sits on a commit that is no
    longer an ancestor of ``HEAD`` (a rewritten/abandoned line).  It is valid
    for the candidate it measured; re-observation at the current candidate is a
    separate decision, not a repair.
``malformed`` / ``output-in-inputs`` / ``digest-stale``
    a genuinely defective record: supersede it with a new observation.

``UNCLASSIFIED`` is returned whenever the facts do not establish one of the
buckets.  The classifier never returns ``CURRENT``: an unknown cause is never
silently promoted to currency.

Kept intentionally pure so the negative control in
``forensics/tools/tests/test_evidence_inconsistency.py`` can assert that an
empty or ambiguous fact set is ``UNCLASSIFIED``.
"""

from __future__ import annotations

import dataclasses

# One bucket per observation.  These are causes, not the freshness classes.
UNCLASSIFIED = "UNCLASSIFIED"
MALFORMED = "malformed"
OUTPUT_IN_INPUTS = "output-in-inputs"
NESTED_HISTORY = "nested-history-flattening"
ALIAS_PATH = "alias-path"
PRODUCER_PINNED_BASE = "producer-pinned-base"
DIGEST_STALE = "digest-stale"
DIGEST_UNCOMMITTED = "digest-uncommitted"
HISTORY_DIVERGENCE = "history-divergence"

BUCKETS: tuple[str, ...] = (
    MALFORMED,
    OUTPUT_IN_INPUTS,
    NESTED_HISTORY,
    ALIAS_PATH,
    PRODUCER_PINNED_BASE,
    DIGEST_STALE,
    DIGEST_UNCOMMITTED,
    HISTORY_DIVERGENCE,
    UNCLASSIFIED,
)

#: The observable signature of ``PRODUCER_PINNED_BASE``.  Reported alongside
#: the cause; it is not a separate primary bucket.
INPUT_ABSENT_AT_OBSERVED = "input-absent-at-observed"

#: Relations between the commit that contains the recorded blob and the
#: declared observation commit.
MATCH_ANCESTOR = "ancestor"
MATCH_DESCENDANT = "descendant"
MATCH_UNRELATED = "unrelated"


@dataclasses.dataclass(frozen=True)
class InputObservation:
    """One declared ``{path, sha256}`` input, measured by the caller.

    ``at_observed``/``at_head`` are the blob digests at the declared
    observation commit and at ``HEAD`` (or the working tree); ``None`` means
    the path did not resolve there.  ``matched_commit_relation`` records where
    the *recorded* digest was found in history, independent of ``observed_at``:
    ``"ancestor"`` (recorded an older state), ``"descendant"`` (recorded a
    later state), ``"unrelated"``, or ``None`` when it was found nowhere.
    """

    path: str
    recorded: str | None
    at_observed: str | None
    at_head: str | None
    matched_commit_relation: str | None = None

    @property
    def absent_at_observed(self) -> bool:
        return self.at_observed is None and self.at_head is not None

    @property
    def unresolvable(self) -> bool:
        return self.at_observed is None and self.at_head is None

    @property
    def differs_from_observed(self) -> bool:
        return self.recorded is not None and self.recorded != self.at_observed


@dataclasses.dataclass(frozen=True)
class InconsistencyFacts:
    """Everything the classifier is allowed to consider.

    ``input_conflicts`` names paths for which the record's *declared* inputs
    carry more than one distinct digest.  Historical containers
    (``history``/``superseded``/``oldValue``/``newValue``) are excluded when
    the facts are derived (``record_identity.HISTORICAL_CONTAINER_KEYS``), so a
    faithful history is not flattened into a conflict; ``self_referential`` is
    true only when the declared inputs include the record's own path.
    """

    record_path: str
    observed_at: str | None
    observed_resolvable: bool
    observed_is_ancestor: bool
    inputs: tuple[InputObservation, ...] = ()
    input_conflicts: tuple[str, ...] = ()
    self_referential: bool = False


def classify(facts: InconsistencyFacts) -> str:
    """Return the single primary bucket for ``facts``.

    Order is part of the contract: structural defects (malformed, self-
    reference, duplicated historical digests) are decided before content
    defects, and content defects before lineage.  Any fact set that does not
    establish a bucket yields :data:`UNCLASSIFIED`.
    """
    if facts.observed_at is None or not facts.observed_resolvable:
        return MALFORMED

    # A record that declares its own bytes as an input cannot describe itself.
    if facts.self_referential:
        return OUTPUT_IN_INPUTS

    # The tool flattens nested historical snapshots into simultaneous inputs;
    # that is a tooling artefact, not a contradictory record.
    if facts.input_conflicts:
        return NESTED_HISTORY

    # Every declared input is a non-repo path: nothing is verifiable at all.
    if facts.inputs and all(i.unresolvable for i in facts.inputs):
        return ALIAS_PATH

    # The producer declared an old base but recorded a tree that only exists
    # later: either the input was absent at the observed commit, or its
    # recorded digest is the content at HEAD / a descendant commit.
    for item in facts.inputs:
        if item.absent_at_observed:
            return PRODUCER_PINNED_BASE
    for item in facts.inputs:
        if (
            item.differs_from_observed
            and item.at_observed is not None
            and (
                item.recorded == item.at_head
                or item.matched_commit_relation == MATCH_DESCENDANT
            )
        ):
            return PRODUCER_PINNED_BASE

    # The recorded digest is the content of an *older* commit: the record
    # measured a stale input and declared a newer observation.
    for item in facts.inputs:
        if (
            item.differs_from_observed
            and item.at_observed is not None
            and item.recorded != item.at_head
            and item.matched_commit_relation == MATCH_ANCESTOR
        ):
            return DIGEST_STALE

    # The recorded digest exists at no commit: the producer hashed an
    # uncommitted working-tree state.
    for item in facts.inputs:
        if (
            item.differs_from_observed
            and item.at_observed is not None
            and item.recorded != item.at_head
            and item.matched_commit_relation in (None, MATCH_UNRELATED)
        ):
            return DIGEST_UNCOMMITTED

    # Internally consistent, but the observation commit is not an ancestor of
    # HEAD: a rewritten or abandoned lineage, not a record defect.
    if not facts.observed_is_ancestor:
        return HISTORY_DIVERGENCE

    return UNCLASSIFIED

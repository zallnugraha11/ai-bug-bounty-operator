"""Shared runtime engines for the Autonomous Bug Bounty Operator.

Used by CLI helpers in ``core/scripts`` and by agents through those helpers.
"""

from .hackerone_client import HackerOneClient
from .hackerone_models import (
    NormalizedAsset,
    NormalizedProgram,
    ScopeExclusion,
    Weakness,
    parse_assets,
    parse_program,
    partition_assets,
)
from .hypothesis_engine import AdaptiveHypothesisEngine
from .program_intelligence import (
    SNAPSHOT_TTL_HOURS,
    build_manifest,
    fetch_program_snapshot,
    snapshot_is_stale,
    write_workspace,
)
from .proof_validation import ProofValidationEngine, ValidationLifecycle
from .rate_budget import RateBudgetController, RateBudgetDecision

__all__ = [
    "AdaptiveHypothesisEngine",
    "HackerOneClient",
    "NormalizedAsset",
    "NormalizedProgram",
    "ProofValidationEngine",
    "RateBudgetController",
    "RateBudgetDecision",
    "SNAPSHOT_TTL_HOURS",
    "ScopeExclusion",
    "ValidationLifecycle",
    "Weakness",
    "build_manifest",
    "fetch_program_snapshot",
    "parse_assets",
    "parse_program",
    "partition_assets",
    "snapshot_is_stale",
    "write_workspace",
]

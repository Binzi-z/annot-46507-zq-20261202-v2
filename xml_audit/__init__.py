# -*- coding: utf-8 -*-
"""纯数据防御审计包：离线事故记录公开投影的次序泄露分析（仅 Windows Python 标准库）。"""

from .audit import (
    AuditReport,
    SubsetVerdict,
    Witness,
    audit,
    audit_with_merging,
    find_minimal_witness,
    find_witness_for_subset,
)
from .cases import (
    ALL_TEMPLATES,
    LARGE_LOOSE,
    LARGE_TIGHT,
    SMALL_LOOSE,
    SMALL_TIGHT,
)
from .experiments import (
    RuleRun,
    delta_lines,
    format_experiment_table,
    run_rule_change_experiment,
)
from .merger import (
    EnumerationCounters,
    MergeReport,
    MergingEnumerator,
    OutputTrie,
    build_merge_report,
)
from .model import (
    Event,
    IncidentTree,
    Template,
    count_completions,
    flip_paths,
)
from .projection import (
    PIPELINE_PRIMITIVES,
    Projector,
    VisitStats,
    xml_tokens,
)
from .verify import Proof, verify_witness

__all__ = [
    "AuditReport", "SubsetVerdict", "Witness", "audit", "audit_with_merging",
    "find_minimal_witness", "find_witness_for_subset",
    "ALL_TEMPLATES", "SMALL_LOOSE", "SMALL_TIGHT",
    "LARGE_LOOSE", "LARGE_TIGHT",
    "RuleRun", "delta_lines", "format_experiment_table",
    "run_rule_change_experiment",
    "EnumerationCounters", "MergeReport", "MergingEnumerator",
    "OutputTrie", "build_merge_report",
    "Event", "IncidentTree", "Template", "count_completions", "flip_paths",
    "PIPELINE_PRIMITIVES", "Projector", "VisitStats", "xml_tokens",
    "Proof", "verify_witness",
]

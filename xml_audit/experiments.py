# -*- coding: utf-8 -*-
"""
规则变更实测：在同一大模板上对比属性/发布规则变更前后的实际访问节点数。

两类变更
--------
A. 次序键规则变更（V1 -> V2）：受限位 sev 退出次序键。
   访问口径记录每个投影器的 roots/events/field_reads/constraints/emitted，
   以及合并枚举器的朴素赋值数、实际展开状态数、备忘命中数。
B. 上层约束收紧（loose -> tight）：计量位合法空间收缩，
   合法原输入数与约束检查访问量随之变化。

所有数字来自真实运行计数，而非估算。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from .merger import MergingEnumerator, OutputTrie
from .model import Template
from .projection import Projector, VisitStats, xml_tokens


@dataclass
class RuleRun:
    label: str
    version: str
    constraint_name: str
    valid_inputs: int
    aggregate: VisitStats
    expanded_states: int
    memo_hits: int
    trie_states: int
    equivalence_classes: int
    distinct_outputs: int


def measure_rule(
    label: str, template: Template, version: str
) -> RuleRun:
    projector = Projector(version, template)

    # 单次全量遍历：累计访问埋点并同步构造输出 trie，避免重复枚举
    total = VisitStats()
    trie = OutputTrie()
    valid_inputs = 0
    for tree in template.enumerate_trees():
        valid_inputs += 1
        result = projector.project(tree)
        s = result.stats
        total.roots_visited += s.roots_visited
        total.events_visited += s.events_visited
        total.field_reads += s.field_reads
        total.restricted_reads += s.restricted_reads
        total.constraints_checked += s.constraints_checked
        total.emitted_events += s.emitted_events
        if result.allowed:
            trie.insert(xml_tokens(result.xml))

    enumerator = MergingEnumerator(template, projector)
    counters = enumerator.run()
    equivalence_classes, distinct_outputs = trie.minimize()

    return RuleRun(
        label=label,
        version=version,
        constraint_name=template.constraint_name,
        valid_inputs=valid_inputs,
        aggregate=total,
        expanded_states=counters.expanded_states,
        memo_hits=counters.memo_hits,
        trie_states=trie.trie_states,
        equivalence_classes=equivalence_classes,
        distinct_outputs=distinct_outputs,
    )


def run_rule_change_experiment(template_loose: Template,
                               template_tight: Template) -> List[RuleRun]:
    """同一槽位规模下，两版投影 x 两套约束的 2x2 实测。"""
    runs: List[RuleRun] = []
    runs.append(measure_rule("V1 遗留次序键 + 宽松约束", template_loose, "V1"))
    runs.append(measure_rule("V2 加固次序键 + 宽松约束", template_loose, "V2"))
    runs.append(measure_rule("V1 遗留次序键 + 紧致约束", template_tight, "V1"))
    runs.append(measure_rule("V2 加固次序键 + 紧致约束", template_tight, "V2"))
    return runs


def format_experiment_table(runs: List[RuleRun]) -> List[str]:
    header = (
        f"{'规则':<26}{'合法输入':>9}{'根访问':>8}{'event访问':>10}"
        f"{'字段读':>9}{'受限读':>8}{'约束检查':>9}{'输出event':>9}{'展开状态':>9}"
        f"{'备忘命中':>9}{'trie态':>8}{'等价类':>8}{'不同输出':>9}"
    )
    lines = [header, "-" * len(header)]
    for r in runs:
        a = r.aggregate
        lines.append(
            f"{r.label:<26}{r.valid_inputs:>9}{a.roots_visited:>8}"
            f"{a.events_visited:>10}{a.field_reads:>9}{a.restricted_reads:>8}"
            f"{a.constraints_checked:>9}{a.emitted_events:>9}{r.expanded_states:>9}"
            f"{r.memo_hits:>9}{r.trie_states:>8}{r.equivalence_classes:>8}"
            f"{r.distinct_outputs:>9}"
        )
    return lines


def delta_lines(before: RuleRun, after: RuleRun) -> List[str]:
    """规则变更前后关键访问指标的实际差值。"""
    def d(name: str, b: int, a: int) -> str:
        sign = "+" if a - b > 0 else ""
        return f"  {name:<18} {b:>8} -> {a:>8}   ({sign}{a - b})"

    return [
        f"变更：{before.label}  ==>  {after.label}",
        d("合法原输入数", before.valid_inputs, after.valid_inputs),
        d("根节点访问", before.aggregate.roots_visited,
          after.aggregate.roots_visited),
        d("event 节点访问", before.aggregate.events_visited,
          after.aggregate.events_visited),
        d("字段读取次数", before.aggregate.field_reads,
          after.aggregate.field_reads),
        d("受限字段读取", before.aggregate.restricted_reads,
          after.aggregate.restricted_reads),
        d("约束检查次数", before.aggregate.constraints_checked,
          after.aggregate.constraints_checked),
        d("输出 event 数", before.aggregate.emitted_events,
          after.aggregate.emitted_events),
        d("合并后展开状态", before.expanded_states, after.expanded_states),
        d("备忘命中", before.memo_hits, after.memo_hits),
        d("trie 状态", before.trie_states, after.trie_states),
        d("分区细化等价类", before.equivalence_classes,
          after.equivalence_classes),
    ]

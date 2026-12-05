# -*- coding: utf-8 -*-
"""
纯数据防御审计：判定受限位能否从公开投影的输出次序被推断。

安全性质（非干扰）
------------------
固定全部公开字段（mode + 每个 event 的 code/id），任意改变受限字段
（sev/meter），只要两棵原输入都合法，公开投影的确定性 token 流必须相同。
若不同，则受限位经“重复子节点的稳定次序”泄露。

审计输出
--------
* 每个受限路径子集是“安全 / 可分别推断 / 仅可联合推断”中的哪一种；
* 最小泄露子集（极小不可满足意义下：自身泄露，去掉任一路径即不泄露）；
* 最小反例（树规模最小、且差异路径最少的一对仅受限位不同的原输入）。
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from itertools import combinations
from typing import Dict, List, Optional, Sequence, Tuple

from .merger import build_merge_report
from .model import (
    IncidentTree,
    RestrictedPath,
    Template,
    differing_paths,
    flip_paths,
)
from .projection import Projector, xml_tokens


# ---------------------------------------------------------------------------
# 结果数据结构
# ---------------------------------------------------------------------------

@dataclass
class Witness:
    """一对仅受限位不同的原输入及其投影差异。"""

    tree_a: IncidentTree
    tree_b: IncidentTree
    diff_paths: Tuple[RestrictedPath, ...]
    xml_a: str
    xml_b: str
    token_diff_index: int

    def size(self) -> int:
        return len(self.tree_a.events)


@dataclass
class SubsetVerdict:
    subset: Tuple[RestrictedPath, ...]
    leaks: bool
    kind: str                       # "safe" | "individual" | "joint"
    witness: Optional[Witness] = None


@dataclass
class AuditReport:
    version: str
    constraint_name: str
    template_n: int
    total_valid_inputs: int
    noninterferent: bool
    subset_verdicts: Dict[Tuple[RestrictedPath, ...], SubsetVerdict]
    minimal_leaking_subsets: List[Tuple[RestrictedPath, ...]]
    minimal_witness: Optional[Witness]
    frame_count: int
    frames_with_multiple_outputs: int

    def summary_lines(self) -> List[str]:
        lines = [
            f"投影版本 {self.version} / 约束 {self.constraint_name} "
            f"/ 模板 event 数 {self.template_n}",
            f"合法原输入总数 {self.total_valid_inputs}，公开框架数 {self.frame_count}，"
            f"多输出框架 {self.frames_with_multiple_outputs} 个",
            f"非干扰结论：{'成立（无次序泄露）' if self.noninterferent else '不成立（存在次序泄露）'}",
        ]
        if self.minimal_leaking_subsets:
            lines.append("最小泄露受限子集：")
            for ss in self.minimal_leaking_subsets:
                kind = _subset_kind(ss)
                lines.append(f"  - {_fmt_subset(ss)}  [{kind}]")
        else:
            lines.append("最小泄露受限子集：无")
        return lines


# ---------------------------------------------------------------------------
# 工具
# ---------------------------------------------------------------------------

def _fmt_path(p: RestrictedPath) -> str:
    _tag, idx, name = p
    return f"event[{idx}].{name}"


def _fmt_subset(paths: Sequence[RestrictedPath]) -> str:
    return "{" + ", ".join(_fmt_path(p) for p in paths) + "}"


def _subset_kind(paths: Sequence[RestrictedPath]) -> str:
    return "individual（可分别推断）" if len(paths) == 1 else "joint（仅可联合推断）"


def _first_token_diff(
    ta: Tuple[Tuple[str, str], ...], tb: Tuple[Tuple[str, str], ...]
) -> int:
    for i, (x, y) in enumerate(zip(ta, tb)):
        if x != y:
            return i
    return min(len(ta), len(tb))


# ---------------------------------------------------------------------------
# 核心：按公开框架分组投影
# ---------------------------------------------------------------------------

def _frame_outputs(
    template: Template, projector: Projector
) -> Tuple[
    Dict[object, Dict[bytes, IncidentTree]],
    int,
    int,
    int,
]:
    """
    返回 (框架 -> {token 流字节 -> 代表树}, 框架数, 多输出框架数, 合法输入数)。
    """
    frames: Dict[object, Dict[bytes, IncidentTree]] = defaultdict(dict)
    total = 0
    for mode, frame_events in template.public_frames():
        frame_key = (mode, tuple(e.public_view() for e in frame_events))
        for tree in template.completions(mode, frame_events):
            total += 1
            tokens = xml_tokens(projector.project(tree).xml)
            frames[frame_key][tokens] = tree
    multi = sum(1 for outs in frames.values() if len(outs) > 1)
    return frames, len(frames), multi, total


# ---------------------------------------------------------------------------
# 最小反例搜索
# ---------------------------------------------------------------------------

def find_witness_for_subset(
    template: Template,
    projector: Projector,
    subset: Sequence[RestrictedPath],
) -> Optional[Witness]:
    """
    在模板上寻找恰好只翻转 subset 这些受限路径、且投影输出不同的合法对。

    BFS 按 event 槽位推进，天然优先命中差异路径最少的反例。
    """
    subset_set = set(subset)
    paths = template.restricted_paths()

    # 确认 subset 属于本模板路径
    if not subset_set.issubset(set(paths)):
        return None

    for mode, frame_events in template.public_frames():
        for base in template.completions(mode, frame_events):
            twin = flip_paths(base, subset)
            if not template.is_valid(twin):
                continue
            ra = projector.project(base)
            rb = projector.project(twin)
            ta, tb = xml_tokens(ra.xml), xml_tokens(rb.xml)
            if ta != tb:
                return Witness(
                    tree_a=base,
                    tree_b=twin,
                    diff_paths=tuple(subset),
                    xml_a=ra.xml,
                    xml_b=rb.xml,
                    token_diff_index=_first_token_diff(ta, tb),
                )
    return None


def find_minimal_witness(
    template: Template, projector: Projector
) -> Optional[Witness]:
    """
    全局最小反例：差异路径数最少（BFS 1..k），同长度取字典序最小。
    """
    paths = template.restricted_paths()
    best: Optional[Witness] = None
    for size in range(1, len(paths) + 1):
        candidates: List[Witness] = []
        for subset in combinations(paths, size):
            w = find_witness_for_subset(template, projector, subset)
            if w is not None:
                candidates.append(w)
        if candidates:
            candidates.sort(
                key=lambda w: (
                    w.size(),
                    tuple(_fmt_path(p) for p in w.diff_paths),
                )
            )
            return candidates[0]
    return best


# ---------------------------------------------------------------------------
# 子集判定与极小性
# ---------------------------------------------------------------------------

def _all_subsets(paths: Sequence[RestrictedPath]):
    for r in range(1, len(paths) + 1):
        for combo in combinations(paths, r):
            yield combo


def audit(template: Template, projector: Projector) -> AuditReport:
    """对单个 (模板, 投影版本) 执行完整差分审计。"""
    frames, frame_count, multi_frames, total_inputs = _frame_outputs(
        template, projector
    )
    noninterferent = multi_frames == 0

    paths = template.restricted_paths()
    verdicts: Dict[Tuple[RestrictedPath, ...], SubsetVerdict] = {}
    leaking: List[Tuple[RestrictedPath, ...]] = []

    for subset in _all_subsets(paths):
        witness = find_witness_for_subset(template, projector, subset)
        leaks = witness is not None
        if leaks:
            leaking.append(subset)
        verdicts[subset] = SubsetVerdict(
            subset=subset,
            leaks=leaks,
            kind="safe" if not leaks else _subset_kind(subset),
            witness=witness,
        )

    # 极小泄露子集：自身泄露，且任何真子集都不泄露
    minimal: List[Tuple[RestrictedPath, ...]] = []
    for subset in leaking:
        proper = [
            other
            for other in leaking
            if len(other) < len(subset) and set(other).issubset(set(subset))
        ]
        if not proper:
            minimal.append(subset)
    minimal.sort(key=lambda ss: (len(ss), tuple(map(str, ss))))

    minimal_witness = (
        find_minimal_witness(template, projector) if leaking else None
    )

    return AuditReport(
        version=projector.version,
        constraint_name=template.constraint_name,
        template_n=template.n_events,
        total_valid_inputs=total_inputs,
        noninterferent=noninterferent,
        subset_verdicts=verdicts,
        minimal_leaking_subsets=minimal,
        minimal_witness=minimal_witness,
        frame_count=frame_count,
        frames_with_multiple_outputs=multi_frames,
    )


# ---------------------------------------------------------------------------
# 大输入：等价状态合并版规模指标
# ---------------------------------------------------------------------------

def audit_with_merging(template: Template, projector: Projector):
    """在审计同时返回等价状态合并报告（朴素 vs trie vs 等价类）。"""
    report = audit(template, projector)
    merge_report, _trie = build_merge_report(template, projector)
    return report, merge_report

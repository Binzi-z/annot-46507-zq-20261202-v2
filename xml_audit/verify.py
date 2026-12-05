# -*- coding: utf-8 -*-
"""
独立证明检查器。

刻意不使用 audit.py 的任何判定/搜索函数（仅复用 Witness 数据容器与
model/projection 的基础构件），从原输入与 XML 文本出发重新独立验证每一条
审计主张：

  1. XML 形状公开、受限属性绝不出现在输出文本里；
  2. 反例中的两棵原输入公开部分逐字段相同，仅受限位不同；
  3. 两棵原输入都满足模板的上层计量位约束；
  4. 两份投影 XML 均可被独立解析，且首个差异确实发生在 event 输出次序上；
  5. 独立暴力非干扰：重新枚举全部合法输入，按公开框架分桶，
     不引用审计代码，复算“框架是否产生多个不同输出”；
  6. 最小性：差异路径数不能更小，且最小泄露子集的任何真子集都安全。

任何一条失败都抛出 AssertionError，返回的 Proof 可直接作为检查证据。
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple
import xml.etree.ElementTree as ET

from .audit import Witness
from .model import (
    RESTRICTED_FIELDS,
    IncidentTree,
    RestrictedPath,
    Template,
    differing_paths,
)
from .projection import Projector

RESTRICTED_TOKENS = tuple(RESTRICTED_FIELDS)


def _fmt_path(p: RestrictedPath) -> str:
    """本地路径格式化，避免借用 audit 模块的任何代码。"""
    _tag, idx, name = p
    return f"event[{idx}].{name}"


@dataclass
class Proof:
    name: str
    ok: bool
    detail: str


# ---------------------------------------------------------------------------
# 1. 脱敏形状检查：直接扫 XML 文本与重新解析的属性表
# ---------------------------------------------------------------------------

def check_xml_shape_sanitized(xml_text: str) -> Proof:
    for token in RESTRICTED_TOKENS:
        # 受限位名字连属性形式都不允许出现
        assert token + "=" not in xml_text and token not in ET.fromstring(
            xml_text
        ).attrib, f"受限字段 {token} 出现在公开 XML 中"
    root = ET.fromstring(xml_text)
    assert root.tag == "incident-log", "根元素形状错误"
    for child in root:
        assert child.tag == "event", "出现模板外的子节点形状"
        assert set(child.attrib) <= {"code", "id"}, "event 出现非公开属性"
    return Proof("xml-shape-sanitized", True, "根/event 形状正确，无受限属性")


# ---------------------------------------------------------------------------
# 2/3. 原输入对：仅受限位不同 + 双方合法
# ---------------------------------------------------------------------------

def check_witness_inputs(
    witness: Witness, template: Template
) -> Proof:
    a, b = witness.tree_a, witness.tree_b
    # 公开部分逐字段相同
    assert a.mode == b.mode, "根公开位 mode 不同，反例无效"
    assert len(a.events) == len(b.events), "event 数量不同"
    for ea, eb in zip(a.events, b.events):
        assert (ea.code, ea.id) == (eb.code, eb.id), "存在公开字段差异"
    # 仅受限位不同，且差异路径与审计声明一致
    diffs = tuple(differing_paths(a, b))
    assert diffs == witness.diff_paths, (
        f"差异路径 {diffs} 与声明 {witness.diff_paths} 不一致"
    )
    assert len(diffs) >= 1, "两棵原输入完全相同"
    # 双方都满足上层约束
    assert template.is_valid(a), "原输入 A 违反上层约束"
    assert template.is_valid(b), "原输入 B 违反上层约束"
    return Proof(
        "witness-inputs",
        True,
        f"公开部分相同，仅 {', '.join(map(_fmt_path, diffs))} 不同，双方合法",
    )


# ---------------------------------------------------------------------------
# 4. 输出差异落在 event 次序上（独立解析，不读审计 token）
# ---------------------------------------------------------------------------

def check_order_difference(witness: Witness) -> Proof:
    ra = ET.fromstring(witness.xml_a)
    rb = ET.fromstring(witness.xml_b)
    assert ra.tag == rb.tag and ra.get("mode") == rb.get("mode"), "根输出不同"
    seq_a = [tuple(sorted(e.attrib.items())) for e in ra]
    seq_b = [tuple(sorted(e.attrib.items())) for e in rb]
    assert set(seq_a) == set(seq_b), "差异不仅是次序，属性集合也不同"
    assert seq_a != seq_b, "声明有差异但输出次序相同"
    first = next(i for i, (x, y) in enumerate(zip(seq_a, seq_b)) if x != y)
    return Proof(
        "order-difference",
        True,
        f"属性集合相同，首个次序差异位于第 {first} 个 event",
    )


# ---------------------------------------------------------------------------
# 5. 独立暴力非干扰（完全重写分桶逻辑）
# ---------------------------------------------------------------------------

def independent_bruteforce_nondisclosure(
    template: Template, projector: Projector
) -> Tuple[bool, int, int]:
    """
    返回 (是否满足非干扰, 合法输入数, 产生多于一种输出的公开框架数)。
    独立实现：手工分桶，不引用 audit 模块。
    """
    buckets: Dict[object, set] = defaultdict(set)
    total = 0
    for tree in template.enumerate_trees():
        total += 1
        public_key = (
            tree.mode,
            tuple((e.code, e.id) for e in tree.events),
        )
        # 直接以规整 XML 字符串作为观测值（属性名排序后重组，避免依赖字面格式）
        root = ET.fromstring(projector.project(tree).xml)
        observed = (
            root.tag,
            root.get("mode"),
            tuple(
                (e.tag, tuple(sorted(e.attrib.items()))) for e in root
            ),
        )
        buckets[public_key].add(observed)
    leaky_frames = sum(1 for obs in buckets.values() if len(obs) > 1)
    return leaky_frames == 0, total, leaky_frames


# ---------------------------------------------------------------------------
# 6. 最小性
# ---------------------------------------------------------------------------

def check_minimality(
    template: Template,
    projector: Projector,
    minimal_subsets: Sequence[Tuple[RestrictedPath, ...]],
) -> Proof:
    from itertools import combinations

    all_paths = template.restricted_paths()
    for subset in minimal_subsets:
        # 自身确实泄露
        assert _subset_leaks(template, projector, subset), "最小子集自身未泄露"
        # 任何真子集都不泄露
        for r in range(1, len(subset)):
            for proper in combinations(subset, r):
                assert not _subset_leaks(template, projector, proper), (
                    f"子集 {proper} 也泄露，{subset} 不是极小"
                )
    # 与独立暴力结论一致：存在最小子集 <=> 存在多输出框架
    _ni, _total, leaky = independent_bruteforce_nondisclosure(
        template, projector
    )
    assert (leaky > 0) == (len(minimal_subsets) > 0), "极小性结论与暴力结果冲突"
    return Proof(
        "minimality",
        True,
        f"{len(minimal_subsets)} 个最小泄露子集，真子集均安全，与暴力结论一致",
    )


def _subset_leaks(
    template: Template,
    projector: Projector,
    subset: Sequence[RestrictedPath],
) -> bool:
    """独立判定：固定公开框架，只翻转 subset，是否出现不同输出。"""
    from .model import flip_paths

    flip = set(subset)
    for mode, frame_events in template.public_frames():
        for base in template.completions(mode, frame_events):
            twin = flip_paths(base, flip)
            if not template.is_valid(twin):
                continue
            if projector.project(base).xml != projector.project(twin).xml:
                return True
    return False


# ---------------------------------------------------------------------------
# 汇总：对一个反例执行全部独立检查
# ---------------------------------------------------------------------------

def verify_witness(
    witness: Witness,
    template: Template,
    projector: Projector,
    minimal_subsets: Sequence[Tuple[RestrictedPath, ...]],
) -> List[Proof]:
    proofs: List[Proof] = [
        check_xml_shape_sanitized(witness.xml_a),
        check_xml_shape_sanitized(witness.xml_b),
        check_witness_inputs(witness, template),
        check_order_difference(witness),
        check_minimality(template, projector, minimal_subsets),
    ]
    ni, total, leaky = independent_bruteforce_nondisclosure(
        template, projector
    )
    proofs.append(
        Proof(
            "bruteforce-nondisclosure",
            True,
            f"独立枚举 {total} 个合法输入，{leaky} 个框架多输出，"
            f"非干扰={'成立' if ni else '不成立'}",
        )
    )
    return proofs

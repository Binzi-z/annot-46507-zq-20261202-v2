# -*- coding: utf-8 -*-
"""
领域模型：有限整数域、树形模板、上层约束、合法实例枚举。

树形模板（离线事故记录）
------------------------
incident-log                       根元素，带公开属性 mode
  event (重复子节点, 0..n 个)      每个 event 带：
      code    公开位，有限整数域
      id      公开位，有限整数域
      sev     合成受限位，{0,1}
      meter   合成受限计量位，{0,1}，受根 mode 上层约束

受限字段不出现在公开投影的属性值中（由 MASK_RESTRICTED 原语负责脱敏），
但受限字段可能通过重复子节点的稳定次序间接泄露——这正是审计目标。

两套约束
--------
loose  : mode == 0 时 meter 必须为 0；mode == 1 时 meter 自由
tight  : 每个 event 都必须满足 meter == sev XOR mode
         （此时单独翻转任一受限位都会违反约束，只有联合翻转才可能合法，
          用来构造“只能联合推断”的场景）
"""

from __future__ import annotations

from dataclasses import dataclass, field
from itertools import product
from typing import Callable, Dict, Iterable, List, Sequence, Tuple

# ---------------------------------------------------------------------------
# 基本定义
# ---------------------------------------------------------------------------

#: 合成受限字段名（位）。公开字段为 mode / code / id。
RESTRICTED_FIELDS: Tuple[str, ...] = ("sev", "meter")
PUBLIC_EVENT_FIELDS: Tuple[str, ...] = ("code", "id")

#: 受限位的路径表示：("event", 下标, 字段名)
RestrictedPath = Tuple[str, int, str]


@dataclass(frozen=True)
class Event:
    """单个 event 子节点。"""

    code: int
    id: int
    sev: int
    meter: int

    def public_view(self) -> Tuple[int, int]:
        """攻击者可见的公开部分 (code, id)。"""
        return (self.code, self.id)

    def restricted_view(self) -> Tuple[int, int]:
        """受限部分 (sev, meter)。"""
        return (self.sev, self.meter)

    def with_restricted(self, sev: int, meter: int) -> "Event":
        return Event(self.code, self.id, sev, meter)


@dataclass(frozen=True)
class IncidentTree:
    """一棵事故记录树（原输入）。"""

    mode: int
    events: Tuple[Event, ...]

    def public_signature(self) -> Tuple[int, Tuple[Tuple[int, int], ...]]:
        """固定公开部分：根 mode + 每个 event 的公开位（保持原始次序）。"""
        return (self.mode, tuple(e.public_view() for e in self.events))


# ---------------------------------------------------------------------------
# 模板 + 约束
# ---------------------------------------------------------------------------

Constraint = Callable[[IncidentTree], bool]


def constraint_loose(tree: IncidentTree) -> bool:
    """宽松上层约束：mode==0 时所有计量位 meter 必须为 0。"""
    if tree.mode == 0:
        return all(e.meter == 0 for e in tree.events)
    return True


def constraint_tight(tree: IncidentTree) -> bool:
    """紧致上层约束：每个 event 满足 meter == sev XOR mode。"""
    return all(e.meter == (e.sev ^ tree.mode) for e in tree.events)


CONSTRAINTS: Dict[str, Constraint] = {
    "loose": constraint_loose,
    "tight": constraint_tight,
}


@dataclass(frozen=True)
class Template:
    """给定树形模板：槽位数与各字段的有限整数域。"""

    n_events: int
    mode_domain: Tuple[int, ...] = (0, 1)
    code_domain: Tuple[int, ...] = (0, 1)
    id_domain: Tuple[int, ...] = (0, 1)
    bit_domain: Tuple[int, ...] = (0, 1)
    constraint_name: str = "loose"

    @property
    def constraint(self) -> Constraint:
        return CONSTRAINTS[self.constraint_name]

    def is_valid(self, tree: IncidentTree) -> bool:
        return self.constraint(tree)

    # -- 受限路径 --------------------------------------------------------

    def restricted_paths(self) -> List[RestrictedPath]:
        return [
            ("event", i, name)
            for i in range(self.n_events)
            for name in RESTRICTED_FIELDS
        ]

    # -- 枚举 ------------------------------------------------------------

    def all_events_raw(self) -> Iterable[Event]:
        """枚举一个 event 槽位的全部取值（未施加约束）。"""
        for code, eid, sev, meter in product(
            self.code_domain, self.id_domain, self.bit_domain, self.bit_domain
        ):
            yield Event(code, eid, sev, meter)

    def enumerate_trees(self) -> Iterable[IncidentTree]:
        """枚举模板下所有满足上层约束的合法原输入。"""
        event_choices = list(self.all_events_raw())
        for mode in self.mode_domain:
            for combo in product(event_choices, repeat=self.n_events):
                tree = IncidentTree(mode, tuple(combo))
                if self.is_valid(tree):
                    yield tree

    def public_frames(self) -> Iterable[Tuple[int, Tuple[Event, ...]]]:
        """
        枚举所有“公开框架”：固定 mode 与每个 event 的公开位，受限位置空。

        审计按公开框架分组——非干扰只比较公开部分相同的原输入。
        返回 (mode, 受限位置空的 event 元组)。
        """
        blank = [
            Event(code, eid, 0, 0)
            for code, eid in product(self.code_domain, self.id_domain)
        ]
        for mode in self.mode_domain:
            for combo in product(blank, repeat=self.n_events):
                yield mode, tuple(combo)

    def completions(
        self, mode: int, frame_events: Sequence[Event]
    ) -> Iterable[IncidentTree]:
        """给定公开框架，枚举所有满足约束的受限赋值（合法补全）。"""
        per_slot: List[List[Tuple[int, int]]] = []
        for e in frame_events:
            choices = [
                (sev, meter)
                for sev, meter in product(self.bit_domain, self.bit_domain)
                if self.is_valid(
                    IncidentTree(mode, (e.with_restricted(sev, meter),))
                )
            ]
            per_slot.append(choices)
        for bits in product(*per_slot):
            events = tuple(
                e.with_restricted(sev, meter)
                for e, (sev, meter) in zip(frame_events, bits)
            )
            yield IncidentTree(mode, events)


# ---------------------------------------------------------------------------
# 受限赋值的改写（构造“仅受限位不同”的原输入对）
# ---------------------------------------------------------------------------

def flip_paths(
    tree: IncidentTree, paths: Iterable[RestrictedPath]
) -> IncidentTree:
    """翻转指定受限路径上的位，其余字段（含全部公开字段）保持不变。"""
    flip = set(paths)
    new_events: List[Event] = []
    for i, e in enumerate(tree.events):
        sev = e.sev ^ (1 if ("event", i, "sev") in flip else 0)
        meter = e.meter ^ (1 if ("event", i, "meter") in flip else 0)
        new_events.append(e.with_restricted(sev, meter))
    return IncidentTree(tree.mode, tuple(new_events))


def differing_paths(a: IncidentTree, b: IncidentTree) -> List[RestrictedPath]:
    """返回两棵树之间取值不同的受限路径（公开部分假定相同）。"""
    out: List[RestrictedPath] = []
    for i, (ea, eb) in enumerate(zip(a.events, b.events)):
        if ea.sev != eb.sev:
            out.append(("event", i, "sev"))
        if ea.meter != eb.meter:
            out.append(("event", i, "meter"))
    return out


def count_completions(template: Template) -> int:
    """统计合法补全总数（跨所有公开框架），供规模报告使用。"""
    total = 0
    for mode, frame in template.public_frames():
        total += sum(1 for _ in template.completions(mode, frame))
    return total

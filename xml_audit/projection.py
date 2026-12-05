# -*- coding: utf-8 -*-
"""
发布层：5 个原语组成的脱敏流水线、两版公开投影、XML 渲染与访问埋点。

5 个原语（纯数据函数，按固定顺序套用）
--------------------------------------
1. SHAPE             只保留公开的 XML 形状：根 incident-log 与其下 event 列表
2. EMIT_PUBLIC       仅发射公开字段为属性（mode / code / id）
3. FILTER_DUP        重复子节点（完整公开键 code+id 相同）按稳定次序过滤，
                     同 code 不同 id 的节点全部保留，仅排列次序受次序键支配
4. MASK_RESTRICTED   合成受限字段（sev / meter）一律脱敏，绝不写入输出
5. CONSTRAIN_METER   计量位 meter 的上层约束检查（不合法实例拒绝发布）

两版公开投影的唯一差别在第 3 步 FILTER_DUP 的稳定次序键：
  V1 遗留规则：次序键 (code, sev) —— 受限位 sev 参与排序，可能经次序泄露
  V2 加固规则：次序键 (code, id)  —— 纯公开键，次序与受限位无关
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Sequence, Tuple
import xml.etree.ElementTree as ET

from .model import Event, IncidentTree, RESTRICTED_FIELDS, Template

# ---------------------------------------------------------------------------
# 访问计数：实测规则变更后实际访问的节点数
# ---------------------------------------------------------------------------


@dataclass
class VisitStats:
    """一次投影过程中对树节点 / 字段的实际访问计数。"""

    roots_visited: int = 0
    events_visited: int = 0          # 进入排序/过滤的 event 节点数
    field_reads: int = 0             # 读取的属性字段总数
    restricted_reads: int = 0        # 其中读取合成受限字段的次数
    constraints_checked: int = 0     # CONSTRAIN_METER 检查的 event 数
    emitted_events: int = 0          # 最终输出的 event 节点数

    def as_dict(self) -> Dict[str, int]:
        return {
            "roots_visited": self.roots_visited,
            "events_visited": self.events_visited,
            "field_reads": self.field_reads,
            "restricted_reads": self.restricted_reads,
            "constraints_checked": self.constraints_checked,
            "emitted_events": self.emitted_events,
        }

    def total_node_visits(self) -> int:
        """根节点 + 被访问 event 节点 + 输出 event 节点的合计口径。"""
        return self.roots_visited + self.events_visited + self.emitted_events


# ---------------------------------------------------------------------------
# 次序键：两版投影的唯一分歧点
# ---------------------------------------------------------------------------

OrderKey = Callable[[Event], Tuple[int, ...]]


def order_key_v1(e: Event) -> Tuple[int, ...]:
    """V1 遗留：公开 code 之后拼接受限位 sev。"""
    return (e.code, e.sev)


def order_key_v2(e: Event) -> Tuple[int, ...]:
    """V2 加固：仅使用公开字段 code、id。"""
    return (e.code, e.id)


ORDER_KEYS: Dict[str, OrderKey] = {"V1": order_key_v1, "V2": order_key_v2}

#: 发布规则只允许以下 5 个原语
PIPELINE_PRIMITIVES: Tuple[str, ...] = (
    "SHAPE",
    "EMIT_PUBLIC",
    "FILTER_DUP",
    "MASK_RESTRICTED",
    "CONSTRAIN_METER",
)


# ---------------------------------------------------------------------------
# 5 个原语
# ---------------------------------------------------------------------------

def primitive_shape(tree: IncidentTree, stats: VisitStats) -> IncidentTree:
    """原语 1 SHAPE：保留根与 event 子树形状，记录根节点访问。"""
    stats.roots_visited += 1
    return tree


def primitive_emit_public(
    events: Sequence[Event], stats: VisitStats
) -> List[Tuple[Event, Dict[str, int]]]:
    """原语 2 EMIT_PUBLIC：每个 event 只取公开字段 code/id。"""
    out: List[Tuple[Event, Dict[str, int]]] = []
    for e in events:
        stats.events_visited += 1
        stats.field_reads += 2  # code, id
        out.append((e, {"code": e.code, "id": e.id}))
    return out


def primitive_filter_dup(
    tagged: Sequence[Tuple[Event, Dict[str, int]]],
    key: OrderKey,
    stats: VisitStats,
) -> List[Tuple[Event, Dict[str, int]]]:
    """
    原语 3 FILTER_DUP：重复子节点按稳定次序过滤。

    Python 排序稳定：先按次序键排序（原下标兜底），“重复子节点”定义为
    完整公开键 (code, id) 相同——同 code 不同 id 的节点全部保留，仅次序
    受次序键支配。这样受限位参与 V1 次序键时，泄露严格表现为输出 event
    的排列次序（属性集合不变），而不是存活节点内容被替换。
    V1 的键含受限位 sev，因此排列可能依赖受限信息——次序泄露通道。
    """
    indexed = list(enumerate(tagged))
    # 稳定排序：次序键为主，原下标兜底保证完全确定
    indexed.sort(key=lambda pair: key(pair[1][0]) + (pair[0],))
    stats.field_reads += len(tagged)  # 每个节点读取次序键中的 code
    if key is order_key_v1:
        stats.field_reads += len(tagged)      # V1 额外读取受限位 sev
        stats.restricted_reads += len(tagged)
    else:
        stats.field_reads += len(tagged)      # V2 额外读取公开位 id

    kept: List[Tuple[Event, Dict[str, int]]] = []
    seen_public_keys: set = set()
    for _, item in indexed:
        public_key = (item[1]["code"], item[1]["id"])
        if public_key in seen_public_keys:
            continue  # 完整公开键重复的子节点被稳定过滤
        seen_public_keys.add(public_key)
        kept.append(item)
    return kept


def primitive_mask_restricted(
    kept: Sequence[Tuple[Event, Dict[str, int]]], stats: VisitStats
) -> List[Dict[str, int]]:
    """原语 4 MASK_RESTRICTED：受限字段绝不进入输出，只留下公开属性字典。"""
    public_attrs: List[Dict[str, int]] = []
    for _, attrs in kept:
        for name in RESTRICTED_FIELDS:
            # 显式确认受限字段不存在于发射属性中（防御性自检）
            assert name not in attrs, f"受限位 {name} 泄露到公开投影"
        public_attrs.append(dict(attrs))
        stats.emitted_events += 1
    return public_attrs


def primitive_constrain_meter(
    tree: IncidentTree, template: Template, stats: VisitStats
) -> bool:
    """原语 5 CONSTRAIN_METER：计量位上层约束；不合法则拒绝发布。"""
    ok = True
    for e in tree.events:
        stats.constraints_checked += 1
        if not template.is_valid(IncidentTree(tree.mode, (e,))):
            ok = False
    return ok


# ---------------------------------------------------------------------------
# 投影：把 5 个原语串成流水线
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProjectionResult:
    xml: str
    stats: VisitStats
    allowed: bool


class Projector:
    """一个版本的公开投影器。"""

    def __init__(self, version: str, template: Template):
        if version not in ORDER_KEYS:
            raise ValueError(f"未知投影版本: {version}")
        self.version = version
        self.template = template
        self.order_key = ORDER_KEYS[version]

    def project(self, tree: IncidentTree) -> ProjectionResult:
        stats = VisitStats()

        # 原语 5：上层约束（拒绝非法实例）
        if not primitive_constrain_meter(tree, self.template, stats):
            root = ET.Element("incident-log", {"mode": str(tree.mode)})
            return ProjectionResult(ET.tostring(root, encoding="unicode"), stats, False)

        # 原语 1：形状
        shaped = primitive_shape(tree, stats)
        # 原语 2：公开字段
        tagged = primitive_emit_public(shaped.events, stats)
        # 原语 3：稳定次序过滤重复子节点
        kept = primitive_filter_dup(tagged, self.order_key, stats)
        # 原语 4：脱敏
        public_attrs = primitive_mask_restricted(kept, stats)

        root = ET.Element("incident-log", {"mode": str(shaped.mode)})
        for attrs in public_attrs:
            ET.SubElement(root, "event", {k: str(v) for k, v in attrs.items()})
        xml_text = ET.tostring(root, encoding="unicode")
        return ProjectionResult(xml_text, stats, True)


# ---------------------------------------------------------------------------
# 确定性 token 流：供等价状态合并 / 差分比较使用
# ---------------------------------------------------------------------------

def xml_tokens(xml_text: str) -> Tuple[Tuple[str, str], ...]:
    """
    把 XML 解析为确定性 token 元组（独立于字符串空白）。

    token 形态：
      ("root", mode)
      ("event-open", "code=<c>,id=<i>")
      ("event-close", "")
      ("root-close", "")
    """
    root = ET.fromstring(xml_text)
    tokens: List[Tuple[str, str]] = [("root", root.get("mode"))]
    for child in root:
        attrs = ",".join(f"{k}={child.get(k)}" for k in sorted(child.attrib))
        tokens.append(("event-open", attrs))
        tokens.append(("event-close", ""))
    tokens.append(("root-close", ""))
    return tuple(tokens)

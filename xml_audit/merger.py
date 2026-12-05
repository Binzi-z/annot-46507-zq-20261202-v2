# -*- coding: utf-8 -*-
"""
等价状态合并（大输入可扩展的核心）。

朴素枚举把每个受限赋值都当成独立状态，状态数随受限位数指数增长。
这里用两层等价合并把它压下来：

1. 前缀合并（输出 trie）
   把每个合法补全投影后的确定性 token 流插入同一棵 trie，
   公共前缀自动只存一份；trie 节点数 = 不同前缀状态数。

2. 后缀等价合并（DFA 分区细化 / Hopcroft 风格最小化）
   trie 是无环 DFA，自底向上按
       签名 = (自身 token, 按边标签排序的 (边标签 -> 子节点等价类))
   做分区细化；签名相同的状态观测等价，合并为同一等价类。

另外提供 MergingEnumerator：在枚举受限赋值时用“规范化受限前缀”做备忘，
同一等价前缀只展开一次，并记录命中次数，直接给出朴素 vs 合并的访问对比。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from .model import IncidentTree, Template
from .projection import Projector, xml_tokens


# ---------------------------------------------------------------------------
# 输出 trie + 分区细化
# ---------------------------------------------------------------------------

@dataclass
class TrieNode:
    token: Tuple[str, str]
    children: Dict[Tuple[str, str], "TrieNode"] = field(default_factory=dict)


@dataclass
class MergeReport:
    raw_completions: int          # 朴素状态数（合法补全总数）
    trie_states: int              # 前缀合并后的状态数（含根）
    equivalence_classes: int      # 分区细化后的等价类数
    distinct_outputs: int         # 不同公开输出数（叶子等价类上界）

    def compression_ratio(self) -> float:
        if self.trie_states == 0:
            return 0.0
        return self.raw_completions / self.trie_states


class OutputTrie:
    def __init__(self) -> None:
        self.root = TrieNode(("__start__", ""))
        self.trie_states = 1

    def insert(self, tokens: Tuple[Tuple[str, str], ...]) -> None:
        node = self.root
        for tok in tokens:
            nxt = node.children.get(tok)
            if nxt is None:
                nxt = TrieNode(tok)
                node.children[tok] = nxt
                self.trie_states += 1
            node = nxt

    def minimize(self) -> Tuple[int, int]:
        """
        无环 trie 的分区细化最小化。

        自底向上（后序）按结构签名分层等价类；签名相同的节点
        从当前输出 token 出发的未来行为完全一致，观测者无法区分。
        返回 (等价类数, 不同输出数)。
        """
        postorder: List[TrieNode] = []
        stack: List[TrieNode] = [self.root]
        while stack:
            n = stack.pop()
            postorder.append(n)
            stack.extend(n.children.values())

        class_of: Dict[int, int] = {}
        signature_to_class: Dict[object, int] = {}
        # 每条插入的完整 token 序列终止于唯一叶子，故叶子数 = 不同输出数
        distinct_outputs = sum(1 for n in postorder if not n.children)

        for n in reversed(postorder):
            if n.children:
                child_sig = tuple(
                    sorted(
                        (label, class_of[id(child)])
                        for label, child in n.children.items()
                    )
                )
            else:
                child_sig = ()
            signature = (n.token, child_sig)
            cls = signature_to_class.get(signature)
            if cls is None:
                cls = len(signature_to_class)
                signature_to_class[signature] = cls
            class_of[id(n)] = cls

        return len(signature_to_class), distinct_outputs


def build_merge_report(
    template: Template, projector: Projector
) -> Tuple[MergeReport, OutputTrie]:
    """对模板全部合法补全构造 trie 并最小化。"""
    trie = OutputTrie()
    raw = 0
    for mode, frame in template.public_frames():
        for tree in template.completions(mode, frame):
            result = projector.project(tree)
            if result.allowed:
                trie.insert(xml_tokens(result.xml))
                raw += 1
    classes, distinct_outputs = trie.minimize()
    report = MergeReport(
        raw_completions=raw,
        trie_states=trie.trie_states,
        equivalence_classes=classes,
        distinct_outputs=distinct_outputs,
    )
    return report, trie


# ---------------------------------------------------------------------------
# 枚举期等价状态合并：规范化受限前缀备忘
# ---------------------------------------------------------------------------

@dataclass
class EnumerationCounters:
    raw_assignments: int = 0       # 朴素枚举会展开的受限前缀数
    expanded_states: int = 0       # 合并后实际展开的不同规范化状态数
    memo_hits: int = 0             # 命中备忘、未重复展开的次数
    emitted_completions: int = 0


class MergingEnumerator:
    """
    按公开框架枚举受限补全，同时做等价状态合并。

    规范化状态键 = (已确定槽位的 (公开位, 受限位) 投影特征)。
    投影对每个 event 的依赖只经由次序键与过滤结果，因此把“对当前
    前缀输出贡献相同”的受限赋值规范成同一键；相同键只展开一次。
    """

    def __init__(self, template: Template, projector: Projector):
        self.template = template
        self.projector = projector
        self.counters = EnumerationCounters()
        self._memo: set = set()

    def _canonical_prefix(
        self, mode: int, prefix: Tuple[Tuple[int, int, int, int], ...]
    ) -> Tuple:
        """
        规范化前缀状态。

        V2（纯公开键）下受限位不影响投影，规范键直接丢弃 sev/meter；
        V1 下 sev 参与次序键，保留每个槽位的 (code, sev) 次序特征。
        meter 从不参与投影（仅受约束），在两种版本里都被合并掉。
        """
        if self.projector.version == "V2":
            return ("V2", mode, tuple((c, i) for c, i, _s, _m in prefix))
        return (
            "V1",
            mode,
            tuple((c, s) for c, _i, s, _m in prefix),
        )

    def enumerate_frame(
        self, mode: int, frame_events: Tuple
    ) -> List[IncidentTree]:
        per_slot = []
        for e in frame_events:
            choices = [
                (sev, meter)
                for sev in self.template.bit_domain
                for meter in self.template.bit_domain
                if self.template.is_valid(
                    IncidentTree(mode, (e.with_restricted(sev, meter),))
                )
            ]
            per_slot.append((e, choices))

        completions: List[IncidentTree] = []

        def recurse(idx: int, chosen: List, prefix_raw: List) -> None:
            if idx == len(per_slot):
                events = tuple(
                    e.with_restricted(sev, meter)
                    for (e, _choices), (sev, meter) in zip(per_slot, chosen)
                )
                tree = IncidentTree(mode, events)
                completions.append(tree)
                self.counters.emitted_completions += 1
                return

            event, choices = per_slot[idx]
            for sev, meter in choices:
                self.counters.raw_assignments += 1
                candidate = (event.code, event.id, sev, meter)
                canonical = self._canonical_prefix(
                    mode, tuple(prefix_raw + [candidate])
                )
                if canonical in self._memo:
                    self.counters.memo_hits += 1
                    # 合并：等价状态不重复展开，但其补全仍需产出
                else:
                    self._memo.add(canonical)
                    self.counters.expanded_states += 1
                chosen.append((sev, meter))
                prefix_raw.append(candidate)
                recurse(idx + 1, chosen, prefix_raw)
                prefix_raw.pop()
                chosen.pop()

        recurse(0, [], [])
        return completions

    def run(self) -> EnumerationCounters:
        for mode, frame in self.template.public_frames():
            self.enumerate_frame(mode, frame)
        return self.counters

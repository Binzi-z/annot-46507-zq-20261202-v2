# -*- coding: utf-8 -*-
"""
离线事故记录公开投影 —— 纯数据防御审计入口（仅 Windows Python 标准库）。

运行：
    python run_audit.py

产出：
    1. 两版投影（V1 遗留 / V2 加固）在宽松、紧致两套上层约束下的
       非干扰结论，以及受限位“分别 / 联合”可推断性的最小泄露子集；
    2. 最小反例与一对仅受限位不同的原输入（写入 artifacts/）；
    3. verify.py 的独立检查证明；
    4. 大模板上的等价状态合并指标，与属性规则变更后的实际访问节点数。
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List

from xml_audit import (
    LARGE_LOOSE,
    LARGE_TIGHT,
    SMALL_LOOSE,
    SMALL_TIGHT,
    Projector,
    audit,
    delta_lines,
    format_experiment_table,
    run_rule_change_experiment,
)
from xml_audit.audit import AuditReport, _fmt_path, _fmt_subset
from xml_audit.model import IncidentTree
from xml_audit.verify import verify_witness

ARTIFACTS = Path("artifacts")


def _render_tree(tree: IncidentTree) -> str:
    lines = [f"IncidentTree(mode={tree.mode}, events=("]
    for i, e in enumerate(tree.events):
        lines.append(
            f"  event[{i}]: code={e.code} id={e.id} "
            f"sev={e.sev}(受限) meter={e.meter}(受限)"
        )
    lines.append("))")
    return "\n".join(lines)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def audit_small(out: List[str]) -> None:
    out.append("=" * 78)
    out.append("一、两版公开投影 × 两套上层约束的差分审计")
    out.append("=" * 78)

    cases = [
        ("宽松约束 (mode==0 ⇒ meter==0)", SMALL_LOOSE),
        ("紧致约束 (meter == sev XOR mode)", SMALL_TIGHT),
    ]
    for cname, template in cases:
        for version in ("V1", "V2"):
            projector = Projector(version, template)
            report = audit(template, projector)
            out.append("")
            out.append("-" * 78)
            out.append(f"【{cname}】")
            out.extend(report.summary_lines())

            # 全部单路径 / 多路径判定明细
            out.append("  子集判定明细：")
            for subset, verdict in report.subset_verdicts.items():
                mark = "泄露" if verdict.leaks else "安全"
                out.append(
                    f"    {_fmt_subset(subset):<28} {mark:<4} {verdict.kind}"
                )

            if report.minimal_witness is not None:
                _emit_witness(report, projector, out)


def _emit_witness(report: AuditReport, projector: Projector,
                  out: List[str]) -> None:
    w = report.minimal_witness
    tag = f"{report.version}_{report.constraint_name}"
    out.append("")
    out.append("  * 最小反例（一对仅受限位不同的原输入）：")
    out.append(f"    差异路径 {_fmt_subset(w.diff_paths)}，"
               f"首个 token 差异位置 {w.token_diff_index}")
    out.append("    原输入 A：")
    out.extend("      " + ln for ln in _render_tree(w.tree_a).splitlines())
    out.append("    原输入 B：")
    out.extend("      " + ln for ln in _render_tree(w.tree_b).splitlines())
    out.append("    投影 A XML： " + w.xml_a)
    out.append("    投影 B XML： " + w.xml_b)

    _write(ARTIFACTS / f"witness_{tag}_inputA.txt", _render_tree(w.tree_a))
    _write(ARTIFACTS / f"witness_{tag}_inputB.txt", _render_tree(w.tree_b))
    _write(ARTIFACTS / f"witness_{tag}_projA.xml", w.xml_a)
    _write(ARTIFACTS / f"witness_{tag}_projB.xml", w.xml_b)

    # 独立检查证明
    proofs = verify_witness(
        w, projector.template, projector, report.minimal_leaking_subsets
    )
    out.append("    独立检查证明：")
    for p in proofs:
        assert p.ok, f"独立检查失败: {p.name}"
        out.append(f"      [PASS] {p.name:<28} {p.detail}")


def audit_large(out: List[str]) -> None:
    out.append("")
    out.append("=" * 78)
    out.append("二、大输入等价状态合并 + 属性规则变更实测访问节点数")
    out.append("=" * 78)
    runs = run_rule_change_experiment(LARGE_LOOSE, LARGE_TIGHT)
    out.append("")
    out.extend(format_experiment_table(runs))

    out.append("")
    out.append("规则变更 A：次序键 V1 -> V2（宽松约束下，受限位 sev 退出次序键）")
    out.extend(delta_lines(runs[0], runs[1]))
    out.append("")
    out.append("规则变更 B：上层约束 loose -> tight（计量位合法空间收缩，V1）")
    out.extend(delta_lines(runs[0], runs[2]))

    # 合并收益的文字结论
    v1, v2 = runs[0], runs[1]
    out.append("")
    out.append(
        f"合并收益（V2/loose）：朴素受限赋值 {v2.valid_inputs} 个，"
        f"规范化备忘后实际展开 {v2.expanded_states} 个状态，"
        f"备忘命中 {v2.memo_hits} 次；输出 trie {v2.trie_states} 态，"
        f"分区细化后 {v2.equivalence_classes} 个等价类，"
        f"不同公开输出仅 {v2.distinct_outputs} 种。"
    )
    out.append(
        f"对照（V1/loose）：不同公开输出 {v1.distinct_outputs} 种，"
        "次序键含受限位使可观测状态膨胀，与 V2 的差值即可被推断的信息量。"
    )


def main() -> None:
    out: List[str] = []
    out.append("离线事故记录公开投影：纯数据防御审计报告")
    out.append("发布流水线 5 原语：SHAPE / EMIT_PUBLIC / FILTER_DUP / "
               "MASK_RESTRICTED / CONSTRAIN_METER")
    audit_small(out)
    audit_large(out)
    report_text = "\n".join(out)
    print(report_text)
    _write(ARTIFACTS / "audit_report.txt", report_text)
    print(f"\n反例与报告已写入目录: {os.path.abspath(str(ARTIFACTS))}")


if __name__ == "__main__":
    main()

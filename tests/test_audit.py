# -*- coding: utf-8 -*-
"""xml_audit 包的单元测试与端到端性质测试（仅标准库 unittest）。"""

import unittest
from itertools import combinations

from xml_audit import (
    LARGE_LOOSE,
    LARGE_TIGHT,
    SMALL_LOOSE,
    SMALL_TIGHT,
    Projector,
    audit,
    count_completions,
    flip_paths,
    run_rule_change_experiment,
)
from xml_audit.audit import find_witness_for_subset
from xml_audit.merger import MergingEnumerator, build_merge_report
from xml_audit.model import Event, IncidentTree, differing_paths
from xml_audit.projection import PIPELINE_PRIMITIVES, xml_tokens
from xml_audit.verify import (
    check_minimality,
    check_order_difference,
    check_witness_inputs,
    check_xml_shape_sanitized,
    independent_bruteforce_nondisclosure,
    verify_witness,
)


class ModelTests(unittest.TestCase):
    def test_loose_constraint_forces_meter_zero(self):
        bad = IncidentTree(0, (Event(0, 0, 1, 1),))
        good = IncidentTree(0, (Event(0, 0, 1, 0),))
        self.assertFalse(SMALL_LOOSE.is_valid(bad))
        self.assertTrue(SMALL_LOOSE.is_valid(good))
        # mode==1 时 meter 自由
        self.assertTrue(SMALL_LOOSE.is_valid(
            IncidentTree(1, (Event(0, 0, 1, 1),))))

    def test_tight_constraint_equation(self):
        # mode=0: meter == sev
        self.assertTrue(SMALL_TIGHT.is_valid(
            IncidentTree(0, (Event(0, 0, 1, 1),))))
        self.assertFalse(SMALL_TIGHT.is_valid(
            IncidentTree(0, (Event(0, 0, 1, 0),))))
        # mode=1: meter == 1-sev
        self.assertTrue(SMALL_TIGHT.is_valid(
            IncidentTree(1, (Event(0, 0, 1, 0),))))

    def test_enumeration_matches_completion_count(self):
        direct = sum(1 for _ in SMALL_LOOSE.enumerate_trees())
        self.assertEqual(direct, count_completions(SMALL_LOOSE))
        # 紧致约束每槽恰有 2 种受限赋值，总输入更少
        self.assertLess(
            count_completions(SMALL_TIGHT), count_completions(SMALL_LOOSE)
        )

    def test_flip_only_changes_restricted_bits(self):
        tree = IncidentTree(1, (Event(0, 1, 0, 0), Event(1, 0, 1, 1)))
        paths = [("event", 0, "sev"), ("event", 1, "meter")]
        flipped = flip_paths(tree, paths)
        self.assertEqual(tree.public_signature(), flipped.public_signature())
        self.assertEqual(
            differing_paths(tree, flipped), paths
        )


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        # 两个 event 公开 code 相同（重复子节点），sev 相反
        self.tree = IncidentTree(
            1, (Event(0, 0, 1, 0), Event(0, 1, 0, 0))
        )

    def test_pipeline_has_exactly_five_primitives(self):
        self.assertEqual(
            PIPELINE_PRIMITIVES,
            ("SHAPE", "EMIT_PUBLIC", "FILTER_DUP",
             "MASK_RESTRICTED", "CONSTRAIN_METER"),
        )

    def test_restricted_fields_never_emitted(self):
        for version in ("V1", "V2"):
            xml = Projector(version, SMALL_LOOSE).project(self.tree).xml
            self.assertNotIn("sev", xml)
            self.assertNotIn("meter", xml)
            check_xml_shape_sanitized(xml)  # 不抛异常即通过

    def test_v1_order_key_leaks_but_v2_does_not(self):
        # 交换两个 event 的 sev，公开部分不变
        twin = flip_paths(
            self.tree, [("event", 0, "sev"), ("event", 1, "sev")]
        )
        self.assertEqual(
            self.tree.public_signature(), twin.public_signature()
        )
        v1a = Projector("V1", SMALL_LOOSE).project(self.tree).xml
        v1b = Projector("V1", SMALL_LOOSE).project(twin).xml
        v2a = Projector("V2", SMALL_LOOSE).project(self.tree).xml
        v2b = Projector("V2", SMALL_LOOSE).project(twin).xml
        self.assertNotEqual(xml_tokens(v1a), xml_tokens(v1b))
        self.assertEqual(xml_tokens(v2a), xml_tokens(v2b))

    def test_leak_is_pure_reorder_same_attribute_set(self):
        """次序泄露只改变排列，不改变输出属性集合（FILTER_DUP 语义保证）。"""
        import xml.etree.ElementTree as ET

        twin = flip_paths(
            self.tree, [("event", 0, "sev"), ("event", 1, "sev")]
        )
        v1a = ET.fromstring(Projector("V1", SMALL_LOOSE).project(self.tree).xml)
        v1b = ET.fromstring(Projector("V1", SMALL_LOOSE).project(twin).xml)
        set_a = sorted(tuple(sorted(e.attrib.items())) for e in v1a)
        set_b = sorted(tuple(sorted(e.attrib.items())) for e in v1b)
        self.assertEqual(set_a, set_b)  # 属性集合相同
        order_a = [tuple(sorted(e.attrib.items())) for e in v1a]
        order_b = [tuple(sorted(e.attrib.items())) for e in v1b]
        self.assertNotEqual(order_a, order_b)  # 仅次序不同

    def test_invalid_input_rejected(self):
        bad = IncidentTree(0, (Event(0, 0, 0, 1),))
        result = Projector("V1", SMALL_LOOSE).project(bad)
        self.assertFalse(result.allowed)


class AuditTests(unittest.TestCase):
    def test_loose_v1_has_individual_sev_leak_and_v2_is_safe(self):
        report_v1 = audit(SMALL_LOOSE, Projector("V1", SMALL_LOOSE))
        report_v2 = audit(SMALL_LOOSE, Projector("V2", SMALL_LOOSE))

        self.assertFalse(report_v1.noninterferent)
        self.assertTrue(report_v2.noninterferent)

        # 存在单路径（可分别推断）的最小泄露子集
        single = [s for s in report_v1.minimal_leaking_subsets if len(s) == 1]
        self.assertTrue(single, "宽松约束下应能单独推断某个受限位")
        self.assertTrue(
            all(path[2] == "sev" for path in single[0])
        )
        # meter 单独不参与次序键，无法单独推断
        meter_only = [
            s for s in report_v1.minimal_leaking_subsets
            if len(s) == 1 and s[0][2] == "meter"
        ]
        self.assertEqual(meter_only, [])

        self.assertEqual(report_v2.minimal_leaking_subsets, [])
        self.assertIsNone(report_v2.minimal_witness)

    def test_tight_v1_only_joint_inference(self):
        report = audit(SMALL_TIGHT, Projector("V1", SMALL_TIGHT))
        self.assertFalse(report.noninterferent)
        # 紧致约束下没有任何单路径能合法翻转后仍泄露
        self.assertTrue(
            all(len(s) >= 2 for s in report.minimal_leaking_subsets)
        )
        # 任意单路径都安全
        for subset, verdict in report.subset_verdicts.items():
            if len(subset) == 1:
                self.assertFalse(verdict.leaks)

    def test_minimal_witness_inputs_differ_only_in_restricted(self):
        report = audit(SMALL_LOOSE, Projector("V1", SMALL_LOOSE))
        w = report.minimal_witness
        self.assertIsNotNone(w)
        check_witness_inputs(w, SMALL_LOOSE)
        check_order_difference(w)

    def test_witness_for_every_leaking_subset(self):
        report = audit(SMALL_TIGHT, Projector("V1", SMALL_TIGHT))
        for subset, verdict in report.subset_verdicts.items():
            if verdict.leaks:
                self.assertIsNotNone(
                    find_witness_for_subset(
                        SMALL_TIGHT, Projector("V1", SMALL_TIGHT), subset
                    )
                )


class IndependentVerifyTests(unittest.TestCase):
    def test_bruteforce_agrees_with_audit(self):
        for template in (SMALL_LOOSE, SMALL_TIGHT):
            for version in ("V1", "V2"):
                projector = Projector(version, template)
                report = audit(template, projector)
                ni, _total, leaky = independent_bruteforce_nondisclosure(
                    template, projector
                )
                self.assertEqual(ni, report.noninterferent)
                self.assertEqual(leaky > 0, not report.noninterferent)

    def test_full_proof_chain_passes(self):
        projector = Projector("V1", SMALL_LOOSE)
        report = audit(SMALL_LOOSE, projector)
        proofs = verify_witness(
            report.minimal_witness, SMALL_LOOSE, projector,
            report.minimal_leaking_subsets,
        )
        self.assertTrue(all(p.ok for p in proofs))
        self.assertEqual(len(proofs), 6)

    def test_minimality_holds_under_independent_check(self):
        projector = Projector("V1", SMALL_TIGHT)
        report = audit(SMALL_TIGHT, projector)
        check_minimality(
            SMALL_TIGHT, projector, report.minimal_leaking_subsets
        )


class MergerTests(unittest.TestCase):
    def test_trie_compresses_and_partition_refines(self):
        projector = Projector("V2", SMALL_LOOSE)
        merge_report, trie = build_merge_report(SMALL_LOOSE, projector)
        self.assertLessEqual(
            merge_report.trie_states, merge_report.raw_completions
        )
        self.assertLessEqual(
            merge_report.equivalence_classes, merge_report.trie_states
        )
        self.assertGreaterEqual(merge_report.trie_states, 1)

    def test_memoization_reduces_expanded_states(self):
        projector = Projector("V2", LARGE_LOOSE)
        counters = MergingEnumerator(LARGE_LOOSE, projector).run()
        self.assertLess(
            counters.expanded_states, counters.raw_assignments
        )
        self.assertGreater(counters.memo_hits, 0)
        # V2 次序键与受限位无关：不同公开输出数应当很少
        merge_report, _ = build_merge_report(LARGE_LOOSE, projector)
        self.assertLess(
            merge_report.distinct_outputs, merge_report.raw_completions
        )

    def test_v1_has_more_distinct_outputs_than_v2(self):
        r_v1 = build_merge_report(LARGE_LOOSE, Projector("V1", LARGE_LOOSE))[0]
        r_v2 = build_merge_report(LARGE_LOOSE, Projector("V2", LARGE_LOOSE))[0]
        self.assertGreater(
            r_v1.distinct_outputs, r_v2.distinct_outputs
        )


class RuleChangeExperimentTests(unittest.TestCase):
    def test_experiment_runs_and_change_alters_visits(self):
        runs = run_rule_change_experiment(LARGE_LOOSE, LARGE_TIGHT)
        self.assertEqual(len(runs), 4)
        v1_loose, v2_loose, v1_tight, v2_tight = runs

        # 次序键变更：受限位 sev 退出次序键，受限字段读取降为 0
        self.assertEqual(v1_loose.aggregate.restricted_reads > 0, True)
        self.assertEqual(v2_loose.aggregate.restricted_reads, 0)
        self.assertLess(
            v2_loose.aggregate.restricted_reads,
            v1_loose.aggregate.restricted_reads,
        )
        # 约束收紧：合法输入减少
        self.assertLess(v1_tight.valid_inputs, v1_loose.valid_inputs)
        # 所有版本的根访问数等于合法输入数（每输入访问一次根）
        for run in runs:
            self.assertEqual(
                run.aggregate.roots_visited, run.valid_inputs
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)

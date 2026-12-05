# -*- coding: utf-8 -*-
"""演示与测试用的给定树形模板（有限整数域 + 槽位数 + 上层约束）。"""

from .model import Template

# ---------------------------------------------------------------------------
# 小模板：用于最小反例 / 独立检查（枚举量小，可暴力交叉验证）
# ---------------------------------------------------------------------------

#: 宽松约束，2 个 event 槽位：单受限位即可触发次序泄露
SMALL_LOOSE = Template(
    n_events=2,
    mode_domain=(0, 1),
    code_domain=(0, 1),
    id_domain=(0, 1),
    bit_domain=(0, 1),
    constraint_name="loose",
)

#: 紧致约束 meter == sev XOR mode：单翻受限位非法，只能联合推断
SMALL_TIGHT = Template(
    n_events=2,
    mode_domain=(0, 1),
    code_domain=(0, 1),
    id_domain=(0, 1),
    bit_domain=(0, 1),
    constraint_name="tight",
)

# ---------------------------------------------------------------------------
# 大模板：用于等价状态合并 / 访问节点数实测
# ---------------------------------------------------------------------------

#: 4 个 event 槽位、二元域；朴素补全 loose 约 6.9e4，合并后状态数小两个量级
LARGE_LOOSE = Template(
    n_events=4,
    mode_domain=(0, 1),
    code_domain=(0, 1),
    id_domain=(0, 1),
    bit_domain=(0, 1),
    constraint_name="loose",
)

LARGE_TIGHT = Template(
    n_events=4,
    mode_domain=(0, 1),
    code_domain=(0, 1),
    id_domain=(0, 1),
    bit_domain=(0, 1),
    constraint_name="tight",
)

ALL_TEMPLATES = {
    "small_loose": SMALL_LOOSE,
    "small_tight": SMALL_TIGHT,
    "large_loose": LARGE_LOOSE,
    "large_tight": LARGE_TIGHT,
}

# 离线事故记录公开投影：纯数据防御审计

仅依赖 Windows Python 3.12 标准库（`xml.etree.ElementTree`、`dataclasses`、
`itertools`、`unittest` 等），无第三方包。

## 1. 模型（`xml_audit/model.py`）

树形模板 `incident-log(mode) -> event[*](code, id, sev, meter)`，所有字段取
有限整数域（默认 `{0,1}`）：

| 字段 | 性质 | 说明 |
|---|---|---|
| `mode` | 公开（根属性） | 上层约束参数 |
| `code`,`id` | 公开（event 属性） | 攻击者可见 |
| `sev` | **合成受限** | 二元位 |
| `meter` | **合成受限计量位** | 二元位，受 `mode` 上层约束 |

两套上层约束：

* `loose`：`mode==0 ⇒ 所有 meter==0`（`mode==1` 自由）；
* `tight`：每个 event `meter == sev XOR mode`——单独翻转任一受限位即非法，
  只有同槽 `sev,meter` 联合翻转才可能保持合法，用来构造“只能联合推断”。

枚举器按**公开框架**（固定 `mode` 与每个 event 的公开位）分组，再枚举该框架
下所有满足约束的受限补全。非干扰只比较同一框架内的原输入。

## 2. 发布流水线：恰好 5 个原语（`xml_audit/projection.py`）

`SHAPE → EMIT_PUBLIC → FILTER_DUP → MASK_RESTRICTED → CONSTRAIN_METER`

`FILTER_DUP` 对重复子节点（完整公开键 `(code,id)` 相同）按稳定次序过滤；
同 `code` 不同 `id` 的节点全部保留，仅排列次序受次序键支配，因此任何泄露都
**严格表现为输出 event 的排列次序，属性集合不变**。

两版公开投影只有次序键不同：

| 版本 | 次序键 | 受限字段读取 | 结论 |
|---|---|---|---|
| V1 遗留 | `(code, sev, 原下标)` | 每节点读 1 次 `sev` | 受限位可经次序推断 |
| V2 加固 | `(code, id, 原下标)` | 0 | 纯公开键，非干扰成立 |

## 3. 差分审计（`xml_audit/audit.py`）

* **非干扰**：固定公开框架，任意两个合法补全的确定性 XML token 流必须相同；
* 对全部受限路径子集（1..k）逐一判定 `safe / individual / joint`；
* **最小泄露子集**：自身泄露且任何真子集安全（极小不可满足意义）；
* **最小反例**：按差异路径数 BFS，返回一对仅受限位不同、双方合法、
  输出次序不同的原输入（写入 `artifacts/`）。

实测结论（小模板 n=2）：

* `loose + V1`：`event[i].sev` 可**分别**推断（单子集即泄露），`meter` 不能；
* `tight + V1`：单子集全部安全，最小泄露子集是
  `{event[i].sev, event[i].meter}` —— 只能**联合**推断；
* 任何约束下 **V2 全部子集安全**，非干扰成立。

## 4. 独立检查证明（`xml_audit/verify.py`）

不引用 `audit.py` 的判定，从原输入与 XML 文本独立重验 6 条：
XML 脱敏形状、原输入对仅受限位不同且双方合法、差异确实落在 event 次序上、
独立暴力非干扰（手工重新分桶枚举）、最小性、证明链汇总。

## 5. 等价状态合并（`xml_audit/merger.py`）

* 输出 **trie** 做前缀合并；
* 无环 DFA **分区细化**（自底向上结构签名）合并观测等价状态；
* 枚举期规范化备忘：V2 的规范键直接丢弃受限位，V1 保留 `(code,sev)` 次序特征。

大模板（n=4，二元域，69632 个合法补全）实测：实际展开仅 **680** 个状态、
备忘命中 94040 次；V2 输出 trie 93 态、12 个等价类、30 种不同输出；
V1 因次序键含受限位膨胀到 48 种输出，差值即可被推断的信息量。

## 6. 规则变更实测（`xml_audit/experiments.py`，`run_audit.py`）

所有数字来自 `VisitStats` 真实埋点：

* 次序键 V1→V2：**受限字段读取 278528 → 0**，trie 147→93，等价类 18→12；
* 约束 loose→tight：合法输入 69632→8192，根/event/字段访问同比例下降，
  输出 event 190400→22400；观测结构（trie/等价类数）不变。

## 运行

```powershell
python -m unittest discover -s tests -v   # 21 个测试
python run_audit.py                       # 完整中文报告 + artifacts/ 反例
```

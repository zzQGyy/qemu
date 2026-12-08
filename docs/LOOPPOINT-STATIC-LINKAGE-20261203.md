# 静态阶段中间文件如何相互对应

日期：2026-12-03。本文解释当前实际关联方式，并给出需要补齐的规范化接口。标为“建议字段”的字段尚未由现有全部脚本生成；本文不声称已经完成新接口实现。

## 1. 各种 ID 所属的空间

| 身份 | 范围 | 是否为机器地址 |
|---|---|---|
| 源码位置 | 特定源码内容/构建下的文件、行列、宏展开位置 | 否 |
| IR BB 编号 | 一次编译、一个函数、一个 pass 中的基本块 | 否 |
| IR loop ID | 分析器为这个编译阶段循环分配的身份 | 否；当前旧插件还没有统一 loop ID |
| SCFG block ID | 当前 ELF 中一个机器基本块；当前实现用起始 PC 的十六进制字符串 | 是，但还必须绑定 ELF 身份 |
| machine loop ID | 当前机器图恢复出的循环身份 | 不是指令编码或地址；通过记录指向 header/body |
| static map entry ID | 候选条目的身份；规范化设计需补齐 | 通过条目指向 PC/范围 |

`BB4` 只在所属编译/函数/pass 中有意义，不能在不同函数、不同翻译单元、不同构建之间直接 join。不可把 BB4、源码第 4 行或 PC 0x4 当成同一个东西。

## 2. 真实实例：FMM ComputeSubTreeCosts

源码（当前已构建版本）位于 `source/fmm/build/rv64/profiling/obj/cost_zones.c:82`：

```c
while (b->interaction_synch != b->num_children) {
}
```

真实 IR 文件：
`/nfs/home/zhengzhongqiang/WorkL3Prefetch/looppoint-experiments/20261128-compiler-ir-v1/evidence-v4/fmm/005-cost_zones/loops.jsonl`

其第 1 行（`record_index=0`）包含：

```json
{
  "function": "ComputeSubTreeCosts",
  "translation_unit": "cost_zones.c",
  "header_bb": 4,
  "latch_bb": 8,
  "blocks": [4, 8],
  "candidate": true,
  "loads": [{
    "result": "_2",
    "reference": "b_20(D)->interaction_synch",
    "volatile": true,
    "location": {"file": "cost_zones.c", "line": 82, "column": 15}
  }]
}
```

此例的 IR 谓词还记录 `_2 != _3`，其中 `_2` 是循环内读取，`_3` 来自循环外的 `b->num_children`。源码行列位于具体 load/条件记录中，而不是假设一个 BB 只有一个源码位置。当前插件未导出每个 BB 的完整语句表；无法仅靠 `blocks:[4,8]` 定位循环中的每条语句。

最终 ELF 反汇编：

```asm
0x14342: lw  t1,-956(t0)
0x14346: bne t1,a3,0x14342
```

`addr2line -f` 对两个 PC 都返回 `ComputeSubTreeCosts`、同一源码绝对路径第 82 行（discriminator 1）。最终 SCFG 对应：

```json
{
  "id": "0x14342",
  "begin": "0x14342",
  "end": "0x1434a",
  "function": "0x14280",
  "function_name": "ComputeSubTreeCosts",
  "instruction_pcs": ["0x14342", "0x14346"],
  "terminator_pc": "0x14346",
  "terminator_kind": "branch"
}
```

真实机器循环记录：

```json
{
  "loop_id": "loop-ca181c1c004a8449c955",
  "header": "0x14342",
  "latches": ["0x14342"],
  "body": ["0x14342"],
  "type": "UNKNOWN",
  "decision": "KEEP"
}
```

这里 `body/latches` 的元素是 SCFG **块 ID**；`0x14346` 是块尾的**分支指令 PC**。两者不要混淆。轮询候选文件也有一个名为 `latches` 的字段，内容是回边指令 PC，属于现有 schema 命名不一致，规范化时应区分 `latch_block_ids` 与 `backedge_instruction_pcs`。

这说明：IR 的两个块 BB4、BB8 最终对应一个机器基本块。不能按 ID 相同、数量相同或固定地址偏移来匹配。

## 3. 当前代码实际上如何匹配

`compiler_ir.py` 从原构建日志重放编译命令，使用观察插件，比较原/新对象的选定 alloc sections、重定位和符号；manifest 绑定源码、对象、插件、IR、最终 ELF 等证据。这个检查约束观察编译的对象内容，不提供通用的逐语句机器码变换历史。

`compiler_poll_candidates.py` 当前流程：

1. 验证 compiler manifest、IR artifact 和 ELF 等身份哈希。
2. 在最终 SCFG 中恢复机器循环，并筛选当前支持的纯轮询机器体。
3. 使用 `addr2line` 将这些 PC 对回源码位置。
4. 匹配同名函数，要求已映射的机器源码行位置属于一个 IR 候选的 load/predicate 位置集合，且候选唯一。
5. 检查 load 数、分支数、比较方向、比较寄存器和退出 PC 等是否符合支持的模式。
6. 在候选的 `compiler_evidence` 中保存 artifact 路径、哈希、零起始 record_index、header_bb、源码位置及谓词；同时保存机器 PC 和 runtime_predicate。

FMM `candidates-v4/fmm.json` 的 `0x14342` 候选已经保存这条链。旧 IR 文件中没有统一的 `ir_loop_id`，当前通过 `artifact_sha256 + record_index` 定位记录，再通过构建身份约束来源。

限制：函数+行号+结构检查是受限模式下的匹配证据，不是所有优化情形下的精确一一映射。当前匹配器只处理获准的 polling 候选，还会忽略没有成功得到源码位置的 PC；记录字段名 `exact_dwarf_locations` 不等于逐指令来源已证明。内联栈、discriminator、克隆、全部 IR 操作和机器指令的通用对应尚未实现。

## 4. 六个节点的关联键（建议统一接口）

以下 ID 是建议的规范化键，不是宣称旧文件已有这些字段。

| 文件 | 自身主键 | 如何引用上游 | 如何引用机器地址 |
|---|---|---|---|
| `source-analysis.json` | `build_id, source_file_id, operation_id` | 固定源码/生成代码/宏/构建配置 | 不直接产生 PC |
| `ir-loops.jsonl` | `ir_loop_id`；范围包含 build、TU、function、pass | `build_id, translation_unit_id`；具体操作引用源码位置 | 不直接产生 PC |
| `ir-loop-classification.jsonl` | `ir_loop_id` | 引用原 IR 记录及语句 ID、分类规则 | 不直接产生 PC |
| `elf-analysis.json` | `elf_sha256`；函数与 instruction 记录 | build manifest 绑定输入对象和链接结果 | `pc,size,encoding`；调试位置回指源码 |
| `scfg.json` | `elf_sha256, block_id` | 每块引用 ELF instruction IDs/PC | 块和指令的确切范围 |
| `machine-loops.json` | `machine_loop_id` | 引用同 ELF 的 block IDs、入口/回边/出口 | header 和循环体指令集合 |
| `ir-machine-loop-map.json` | 匹配记录 ID | 同时引用 `ir_loop_id,machine_loop_id`，保存依据与状态 | 从 machine loop 解引用得到 PC，不按 ID 换算 |
| `static-filter-map.json` | 候选 entry ID | 引用匹配记录/规则、IR 分类和同步 operation ID | 明确列出的 instruction PCs 或不跨 KEEP 缺口的 ranges |
| `static-mark-map.json` | 候选 entry ID | 引用机器循环或阶段操作及匹配证据 | header PC/事件位置与触发口径 |
| `static-map-manifest.json` | 构建/产物集合身份 | 绑定上述全部输入文件哈希和版本 | 确认地址只适用于对应 ELF |

设计中的链路是信息依赖，并不要求串行重跑同一个编译过程。ELF 解析可以与 IR 分析独立进行，到匹配节点再汇合。

建议的 IR ID 来源：`hash(build_id, translation_unit_id, function_identity, pass_identity, loop_local_identity)`。该 ID 只用于这一分析身份内的关联；重新编译和优化后不能假定它稳定。相同 header 的多个 latch 要先规范化/合并，不能每个 latch 重复赋予同一个语义对象而不记录关系。

## 5. 显式对应记录的结构

此处用示意 ID 表达上面的真实 FMM 对应，`ir_loop_id` 是新增接口示意：

```json
{
  "ir_loop_id": "fmm-cost-zones-loop-example",
  "ir_record": {
    "artifact": "evidence-v4/fmm/005-cost_zones/loops.jsonl",
    "record_index": 0,
    "function": "ComputeSubTreeCosts",
    "header_bb": 4,
    "latches": [8]
  },
  "machine_loop_ids": ["loop-ca181c1c004a8449c955"],
  "source_locations": [{"file": "cost_zones.c", "line": 82}],
  "machine_blocks": ["0x14342"],
  "instruction_pcs": ["0x14342", "0x14346"],
  "evidence_status": "SUPPORTED_PATTERN_MATCH",
  "matching_basis": ["bound_build_identity", "function_and_source_locations", "load_and_predicate_shape"],
  "requires_dynamic_validation": true
}
```

实际生产文件仍需完整 build/ELF/artifact 哈希等身份；上例为可读性节选。`SUPPORTED_PATTERN_MATCH` 是建议状态名，旧候选目前未输出该字段。

这条循环当前最终分类是 UNKNOWN/KEEP；对应成功只是证明找到待验证的位置，不自动授权 FILTER。若后续验证通过，才把两个 PC 转成 `[0x14342,0x1434a)` 的过滤候选/最终范围；当前没有新增这段过滤。

## 6. 必须显式记录无法对应

- 多个 IR 候选匹配同一个机器区域：AMBIGUOUS，保留候选集合，不任取一个。
- 一个 IR 循环对应多个机器循环：列出全部，记录克隆/展开假设和证据；没有证据不命名为已证明克隆。
- IR 循环没有机器匹配：UNMATCHED。不能仅凭没找到就宣称优化删除/完全展开；需变换记录等额外证据。
- 机器循环没有 IR：MACHINE_ONLY，常见于未观察编译的静态库；保留结构和已知实现规则，不虚构 IR。
- 缺调试信息、内联/宏位置歧义、源文件身份不明、间接控制流缺口：记录 COVERAGE_GAP，不能给“精确匹配”。
- 地址必须绑定 ELF。当前静态 PC 是 ELF 地址；若将来支持 PIE/DSO/ASLR，另需 module identity 和运行时 load bias，不能直接把旧绝对 PC 套到新加载地址。

## 7. 查询方式

“一个 filter 范围为什么在这里”：范围 → machine loop/operation → 对应记录 → IR loop classification → IR 语句 → 源码/规则。

“源码里一个 loop 最终在哪里”：源码位置/语句 → 相关 IR loops（可能多个）→ 对应记录 → machine loop(s) → blocks → instruction PCs。

没有这些显式引用，仅把多个 JSON 文件放在同一目录，不构成可审计的数据链路。

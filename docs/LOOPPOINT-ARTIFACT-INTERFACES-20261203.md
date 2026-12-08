# LoopPoint 中间文件与接口清单

核对日期：2026-12-03，北京时间。本文是对当前代码及留存产物的接口整理，不是“整条流水线已验证通过”的声明。各阶段真实输出根分散在多个实验目录；下文路径采用阶段相对路径，不表示存在一个单一运行根。

## 约定

- JSON：单个对象；JSONL：每行一个独立 JSON 对象；TSV：列以 tab 分隔。部分历史 `.tsv` 消费者兼容一般空白，不要因此改变列数。
- 地址通常为十六进制字符串；PC 范围通常是 `[begin,end)` 半开区间。
- `count` 在 marker 中是该口径下 PC/回边的命中次数，不是有效指令数。存在 before-instruction PC 与 taken-branch 等触发格式，不得混用。
- QEMU 的动态指令计数主要是指令执行回调数；EMU metrics v3 是架构提交计数。计数和 cycle 不可互换。
- 源码/ELF/固件/输入/编译配置/线程与 hart 配置/规则/采集器身份必须追溯。现有各类 manifest 字段不统一，不能假定每个文件都包含全部身份。
- `PASS`/`GENERATED` 要按具体阶段解释。结构通过不等于语义完整，map 已生成不等于重新验证通过，退出码 0 不等于数值正确或 ROI 已完成。
- 当前只有 FILTER/KEEP 两种有效工作统计动作；FILTER 不跳过真实执行、不从目标周期中减去开销。

## 0. 构建与身份

入口：`build_four_layer.py`（历史四层构建）、后续 compiler/image 生成脚本。

| 文件 | 格式/主要结构 | 用途与消费者 |
|---|---|---|
| `build-evidence/<w>/manifest.json` | JSON：`workload,binary,binary_sha256,compiler,command,cwd,CFLAGS,LDFLAGS,source_records,compiler_artifacts,operations,status` | 绑定最终 ELF、源码及同次构建证据；供 IR 采集和操作范围对应 |
| `build-evidence/<w>/build-provenance.json` | JSON：构建日志、同步宏、ELF 哈希和 lowering 策略 | 追踪构建来源；不能替代缺失的上游 Git 提交身份 |
| `build.log` | 文本：每条真实编译/链接命令、警告、错误 | `compiler_ir.py` 重放编译命令的输入 |
| `images/<w>/image.json` | JSON：`binary,binary_sha256,firmware,firmware_sha256,kernel_sha256,argv,stdin,harts,...` | 将实际启动镜像与程序和输入配置对应 |
| `images/<w>/firmware.bin` | 二进制整机镜像 | QEMU/EMU 从头启动输入；不是裸机应用 ELF 的别名 |

旧构建还产生 `compiler-loops.json`（早期 GCC CFG dump 中的循环摘要），不能当作新 GIMPLE API `loops.jsonl` 的同义文件。

## 1. ELF 原始解析及静态运行摘要

入口：`run_static_maps.py`，内部调用 RISC-V nm/objdump 及解析器。

| 文件 | 格式/列或字段 | 用途 |
|---|---|---|
| `static-inputs/symbols.nm` | 文本：`地址 大小 符号类型 符号名` | 获取最终函数范围/别名 |
| `static-inputs/disassembly.txt` | 反汇编文本：标签、PC、编码、助记符/操作数 | 指令长度、调用和跳转目标；不是 JSON |
| `static-inputs/source-disassembly.txt` | `objdump -dl` 文本：源码位置+反汇编 | DWARF 位置到 PC 的映射线索，不单独证明语义 |
| `map-summary.json` | JSON：`binary_sha256,app_begin,app_end,roi_begin,roi_end,roi_begin_policy,roi_end_policy,static_instruction_count,basic_block_count,harts` | 运行时范围、ROI hook 位置与静态计数；`harts` 是配置而非自动从 ELF 推断 |
| `static-blocks.tsv` | `begin end static_instruction_count` | 原 profiling 基本块描述 |
| `manifest.json` | JSON：上述输入哈希、规则哈希、候选与 unresolved 数量、静态来源 | 静态生成的追溯清单 |

FMM 实例：`static-blocks.tsv` 的 `0x10270 0x1027c 5` 第三列是 5 条静态指令。静态指令数不是动态执行数量。

## 2. GCC IR 循环观察

入口：`compiler_ir.py` → `compiler/poll_ir.cc`。使用原编译命令附加观察插件，不用历史 loophead map 生成循环。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `<translation-unit>/command.json` | JSON：`argv,cwd` | 观察编译的准确命令 |
| `<translation-unit>/loops.jsonl` | JSONL：见下例 | 自然回边结构、load、条件与纯轮询规则接受/拒绝证据 |
| `<translation-unit>/instrumented.o` | ELF 对象文件 | 插件观察编译产物；与原对象选定 alloc sections/重定位/符号比较，不直接替换被测 ELF |
| `<w>/manifest.json` | JSON：`producer,status,binary_sha256,plugin,plugin_sha256,original_build_manifest,artifacts` | 原源码/对象、新对象、IR 文件哈希和一致性结果 |
| `summary.json` | JSON 数组：每 workload 的翻译单元数和候选数 | 批次结果 |

`loops.jsonl` 单条结构节选：

```json
{"function":"worker","translation_unit":"worker.c","header_bb":4,"latch_bb":6,"blocks":[4,6],"candidate":false,"rejections":["loop_carried_phi"],"loads":[],"predicates":[]}
```

这是字段格式示意。`loads[]` 有 `result,reference,volatile,location`；`predicates[]` 有 `comparison,lhs,rhs,true_stays_in_loop,false_stays_in_loop,location`；操作数可能有 `defined_in_loop,definition,definition_kind`。

`candidate=true` 仅表示纯轮询候选；false 不代表已确认计算。当前按回边输出，不能将行数直接当唯一循环数；未完整输出统一 loop ID/循环树、多入口结构或全部语句依赖图。

## 3. 最终 ELF SCFG

入口：`scfg.py`。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `scfg/<w>/scfg.json` | JSON：`entries,nodes,edges,transfers,unresolved,binary_sha256,disassembly_sha256` | 最终机器结构；供循环恢复、IR 匹配和 DCFG 采集 |
| `scfg/<w>/blocks.tsv` | `begin end block_id` | 给 DCFG 采集器将指令归入 SCFG block；第三列不是指令数量 |

节点结构示意：

```json
{"id":"0x12000","begin":"0x12000","end":"0x12008","function":"0x11000","function_name":"worker","instruction_pcs":["0x12000","0x12004"],"terminator_pc":"0x12004","terminator_kind":"branch"}
```

边是 `{src,dst,kind}`。函数调用/返回等还单列 `transfers`；无法确定的间接目标放 `unresolved`。结构不是同步语义。

## 4. 静态 mark/filter 候选（与 IR/SCFG 路径配合）

入口：`run_static_maps.py` → `static_mark_map.py`、`static_filter_map.py`。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `static-mark-map.json` | JSON：`binary_sha256,status,stability,candidates,unresolved` | LOOP_HEAD、barrier、fork/join 的位置和期望触发语义；未证明稳定 |
| `static-filter-candidates.json` | JSON：`policy_version,candidates,proposed_filter_ranges,implementation_edges,unresolved,candidate_map_sha256` | 基础同步候选、静态规则依据和建议动作 |
| `static-filter-ranges.tsv` | `begin end` | 候选过滤范围的简化表示，不能当已验证最终 map |
| `sync-operations.tsv` | `begin end kind`；当前 kind=1 普通同步操作、2 barrier 操作 | 同步操作/上下文采集的辅助表；不是 FILTER/KEEP 决策文件 |
| `barrier-audit/barrier-audit.json` | JSON：ELF/源码哈希、`markers`、展开与映射数量、限制 | barrier 对应证据；不是全线程运行完成证明 |

mark 候选示意：

```json
{"type":"LOOP_HEAD","pc":"0x12000","trigger":"before_instruction","evidence":{"function":"worker","backedge_sources":["0x12004"],"dominates_latch":true}}
```

filter 候选示意：

```json
{"begin":"0x14000","end":"0x14004","label":"SYNC_CALL","semantic_status":"RULE_CONFIRMED_SYNC","proposed_action":"FILTER","evidence":{"caller":"worker","callee":"pthread_mutex_lock","rule_id":"call:pthread_mutex_lock"}}
```

静态建议不是动态证明。基本库/API 规则与自定义轮询候选当前分文件保存。

## 5. IR 与机器循环结合得到 polling 候选

入口：`compiler_poll_candidates.py` / `poll_wait_candidates.py` 默认编译器后端。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `custom-poll-candidates/<w>.json`（若干运行中也叫 `candidates-v4/<w>.json`） | JSON：`candidate_backend,binary_sha256,compiler_ir_manifest,candidates,rejected` | 准入的静态轮询候选及未能对应/不支持原因 |
| 动态轮目录的 `poll-candidates.json` | 同上并为各候选增加 `runtime_loop_id` | 将运行事件与该轮候选一一对应 |
| `poll-pcs.tsv` | `instruction_pc runtime_loop_id` | 采集器监视哪些指令；不是过滤表 |

每候选包含 `header_pc,instruction_pcs,loads,compiler_evidence,runtime_predicate,status,decision`。runtime_predicate 可能是单谓词，或 `combine/tests` 多谓词结构，记录 load/branch PC、寄存器、常数/不变量目标与退出 PC。此处默认 `decision=KEEP`。

## 6. QEMU 基础动态 map 审计

入口：`run_map_audit_profile.py`、`summarize_dynamic_profile.py`。与 DCFG 是互补采集路径，不应误认为同一个 JSON。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `profile/instruction-pcs.jsonl` | 每 PC 一条，含 `observed,roi_observed,privilege,roi_privilege,roi_pc_filtered,roi_pc_kept,sync_context,sync_context_observed`，以及完成记录 | 候选覆盖、特权态、过滤计数和上下文证据 |
| `profile/mark-events.jsonl` 等事件流 | JSONL：具体 trigger、PC、count、context、工作位置等；具体事件字段按采集器版本 | 重复运行对齐 mark |
| `dynamic-profile.json` | JSON：`run_id,binary_sha256,complete,pc_counts,observed_edges,mark_events` 及过滤/采集身份 | 规范化、对账后的单轮输入 |
| `dynamic-audit.json` | JSON：`filter_audit,new_sync_candidates,new_mark_candidates,mark_audit,capabilities,dynamic_runs` | 跨轮比较：过滤覆盖/冲突，mark STABLE/UNSTABLE/UNKNOWN，新候选 |

审计应未应用候选过滤而保留原始证据。后续 apply 运行使用另一个明确 `filter_mode`。完整 footer 和 `roi_end_seen` 必须校验；PC 次数不单独证明同步语义。

## 7. QEMU DCFG 和定向事件

入口：`run_scfg_dcfg.py`、`frontend/dcfg_collect.c`。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `profile/dcfg.json` | JSON：`binary_sha256,complete,edge_coverage,thread_identity,edges,visits` 及采集诊断；新版还有 `instruction_counts,instruction_count_semantics` | 实际控制流、逻辑线程与调用上下文统计；覆盖静态可解析图之外的已执行边 |
| `profile/poll-events.jsonl` | 事件名、seq、thread_id、loop_id、episode、PC，以及读写/比较字段 | 验证等待地址、其他线程发布、谓词变化和退出 |
| `identity.json` | ELF、固件、SCFG、候选、QEMU、插件哈希，argv/harts/filter_mode | 绑定同一实验身份 |
| `result.json` | returncode、ROI 完整性、缺失寄存器/调用栈诊断及状态 | 采集是否有效；PASS 不等于全语义覆盖 |
| `command.json`、`qemu.pid`、日志 | 参数数组、进程号、文本 | 执行追溯与活跃状态检查 |

DCFG 边示意：

```json
{"src":"0x12000","dst":"0x12000","kind":"branch","thread_id":"thread-A","context":"context-A","count":100}
```

轮询事件包括 `POLL_ENTER/POLL_READ/POLL_WRITE/POLL_TEST/POLL_EXIT/COMPLETE`。例如 POLL_READ 有 `address,value,size,writer_seq,writer_thread_id,writer_pc`。

历史 `20261128-compiler-ir-v1/dcfg-ir` 文件只有 visits，没有精确 `instruction_counts`。不得将 `visits × 静态块长度` 称为精确指令数；仅显式允许时作为 proxy。

## 8. 机器循环结构、语义分类与独立复查

入口：`dcfg_loops.py`、`classify_loop_paths.py`、`dynamic_loop_audit.py`、`dynamic_loop_probe.py`。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| 图分析 CLI 的 `--output` JSON（文件名由调用者指定） | `loops,irreducible_cycles,unreachable_static_nodes,special_edge_records` | 合并 SCFG 与已观察函数内边，恢复结构；不自行赋予 WAIT 语义 |
| `loop-classification.json` | `loops,candidate_validation,filter_instruction_pcs,classification_mode,completeness,inputs` | WAIT/COMPUTE/RETRY/MIXED/UNKNOWN 与 FILTER/KEEP 及逐轮证据 |
| `dynamic-loop-audit.json` | `counts,loops,irreducible_regions,ambiguous_ownership,semantic_coverage_complete,probe_request,limits` | 独立检查全部已登记/观测循环，不限静态已准入 polling |
| `probe-request.json` | `mode,binary_sha256,loops,deferred,map_generation_allowed`；每项有 probe_id、PC 集合、reason、KEEP | 请求额外只读采集；不能授权过滤 |
| `probe-pcs.tsv` | `instruction_pc probe_id` | 将额外采集范围传给 collector |
| `probe-validation.json` | 采集闭合/丢失事件检查、每 loop 地址/发布/谓词/存储统计、KEEP | 证明定向证据捕获状况，非 WAIT 证明 |

`loops[]` 包含 `loop_id,header,body,latches,entry_edges,exit_edges,parent,children,own_blocks,structure_status,type,decision`；WAIT 项增加 `instruction_pcs,runtime_evidence`。`filter_instruction_pcs` 是明确要新增过滤的指令集合。MIXED 当前表示“确认等待子部分+其他保留部分”，不等于已证明全部其余部分都是计算。

## 9. 生成 maps，再应用新 map 重新审计

入口：基础 `finalize_maps.py`；轮询精化 `make_loop_maps.py`；后续 `pipeline_resume.py` 等执行 apply/reprofile。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `filter-ranges.tsv` | `begin end` | 最终被当前规则接受的用户态 PC 过滤范围；生成后仍需 apply 验证 |
| `filter-evidence.json` | `binary_sha256,filter_map_sha256,decisions[]`；每项有静态依据、动态依据、decision | 解释基础范围为何 FILTER/KEEP；不是全部后续轮询新增证据全集 |
| `filter-unresolved.json` | `items[]`：范围、原因、KEEP | 保留未采用候选与风险 |
| 基础审计的 `mark-map.json` | `sites[]`：`pc,trigger,status,instances,context_statuses,runs` | mark 的动态站点/实例稳定性结果 |
| 轮询精化 `maps/mark-map.json` | `candidates[]`、`rejected_compute_loop_marks`、`stability` | 从静态候选排除已过滤 loophead、附加 loop_type；不是上一行的 sites schema |
| `maps/manifest.json` | 输入哈希、filter 哈希、`new_filter_instruction_pcs`、M/S/U 策略、重新验证要求；可能附动态循环审计 | 精化产物和审计的连接 |

基础审计和轮询精化的 mark 文件当前**同名不同 schema**，消费者必须检查 `sites` 还是 `candidates`；不能仅凭文件名使用。

filter-ranges 示例（格式示意，非真实结果）：

```text
0x12000	0x12008
0x14000	0x14004
```

动态稳定性修改依赖最终有效工作口径，因此新增过滤范围后必须重新 profile；不能保留旧稳定标签而不复核。

## 10. AI 只读检查与边界输入适配

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `ai_review_bundle.py --output <指定文件>` | `review_mode=READ_ONLY,map_generation_allowed=false,inputs,review_checks` | 给 AI 的证据索引和文件哈希；脚本本身不调用 AI |
| 当前续跑根 `reviews/<w>.json` | `input_sha256,blocking_findings,map_modified_by_review` 等审查结果 | 只读审查记录；不能作为 map 生成算法的输入标签 |
| `boundary-map.json` | `barrier_pcs,team_markers,skipped_team_marks,loop_contexts,selection_priority` | 将候选和动态稳定性转换成 selector 可消费的事件 |
| `stable-map.tsv` | `branch_pc->target_pc:tile_index priority` | 当前回边/工作 tile 上下文的优先级表；不是 filter 范围 |
| `barrier-markers.txt` | 每行 PC | 选择器 barrier 位置输入 |
| `audit-markers.tsv` | `pc type trigger status` | 被接受的 team 事件输入 |
| `skipped-team-marks.json` | JSON 数组：未采用 team 候选及原因 | 保留缺口而非静默丢弃 |

当前 schema 中存在 `UNVALIDATED_FALLBACK`。设计要求的 barrier/team 优先语义必须与消费者实现对照，不因文件列有该类就宣称全部已实现。留存 canonical FMM profile 的 `boundary_mode` 实际为 `gem5-backedge`。

## 11. region 形成及动态指令分布

入口：QEMU profiling/selector 和 `pipeline_resume.py` 等。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `profile/looppoint-regions.jsonl` | profile 头+region 行+complete 尾记录 | 聚类的主要输入，描述每段实际边界和动态工作 |
| `profile/boundary-selections.jsonl`（相应模式下） | 选择目标、窗口/候选、所选事件和偏差 | 边界选择审计；并非任意历史模式都存在 |
| `profile/instruction-pcs.jsonl` 等 apply 证据 | 同基础审计，但使用明确最终 map 身份 | 检查过滤落地和残留行为 |

region 行的实际字段包括：

```json
{"type":"region","index":0,"boundary_mode":"gem5-backedge","start":{"pc":"0x1c784","count":"1","kind":"pc","hart":0},"end":{"pc":"0x105ea","count":"1","kind":"pc","hart":1},"work":[7912971,1882483],"raw_work":[9778271,3893551],"excluded_work":[1865300,2011068],"bbv":{},"global_bbv":{},"instruction_distribution":{}}
```

上述为真实 FMM 行的节选，空对象代表省略展示的向量而非原文件为空。实际还有 `raw_bbv,raw_global_bbv,bb_inst,fingerprint`。`work[]` 按 hart 分列；`instruction_distribution` 是该采集版本口径下的动态分布，不能将 UNKNOWN/KEEP 全部叫作 compute。须核对 raw 的统计总体，不能默认它等于所有特权态全部指令。

## 12. 聚类与 W/S/E 元数据

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `simpoint_bbv.gz` | gzip 压缩 SimPoint 稀疏向量文本 | 聚类特征；不是普通 JSON |
| `feature-map.json` | JSON：特征编号与 block/hart 维度等对应 | 解释向量维度，具体字段按生成器 |
| `simpoints0` | `representative_profile_index cluster_id` | 每个 cluster 的代表 region |
| `weights0` | `cluster_weight cluster_id` | cluster 权重 |
| `labels0` | 当前生成器的 region/cluster assignment 文本；应按实际 writer/reader 检查列口径 | 将输入 region 归到 cluster；不能用 representative 列表代替全部成员 |
| `looppoint.json` | 顶层 representative ID → `simulation.start/end,multiplier,cluster_weight,cluster_work,representative_work,warmup_region_count,checkpoint_region` | 代表区间、权重和 checkpoint 的关联；供 WSE 准备、外推 |
| `looppoint.targets.tsv` | `checkpoint_region W_pc W_count W_kind`（plain PC 示例） | QEMU 在哪里保存；带 branch 的格式须按实际生成器定义 |
| `looppoint-profile-report.json`、`summary.json` | JSON | 聚类/权重/输入和数量审计 |

`multiplier = cluster reference work / representative reference work`，不是不加区分直接拿 cluster_weight 乘区域周期。

## 13. checkpoint 生成、恢复及回放

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `target.tsv` | 单个目标的 W 标记行 | 单目标生成任务输入 |
| `generated/.../*.zstd` | zstd 压缩整机状态 | 恢复内存和机器架构状态；不是应用 ELF |
| `*.zstd.markers.json` | JSON：`pc_counts` 映射 | 保存时 PC count 基线；校正恢复后的目标命中数 |
| `generation-result.json` | `W,checkpoint,checkpoint_sha256,firmware_sha256,qemu_sha256,restorer_sha256,harts,tcg,status` | 保存来源和指定位置 |
| `restore-result.json` | `returncode,normal_exit,numeric_correctness,numeric_oracle_present,...` | 恢复能否继续；没有 oracle 时不宣布数值正确 |
| `generate/restore.command.json`、`*.process.json`、日志 | 参数数组、PID/耗时/退出码、文本 | 运行追溯 |
| `region.cfg` 与 replay 结果 | W/S/E 配置及命中/工作量证据，依消费者版本 | 按固定代表区间验证；不能只检查 checkpoint 文件存在 |

## 14. EMU 目标周期、外推比较

入口：`roi_performance.py`、`run_roi_performance.py` 和对应 EMU observer。

| 文件 | 格式/主要结构 | 用途 |
|---|---|---|
| `plan.json` | `workload,harts,repetitions,metadata,artifacts,cases[]` | 冻结实验，各 case 有 arm、representative、S/E/W、镜像、config、expected_receipt |
| `backend-launch.json` | backend 身份/哈希、preflight、argv、checkpoint_args、environment | 准确启动目标后端 |
| `region.cfg` | 每行 `key value`，v3 含 app 范围、start/end PC/count/baseline/kind/target、output | EMU 单窗口观测器输入 |
| `region-end.json` | v3 JSON：`status,measurement_start_cycle,end_cycle,measured_cycles,measurement_harts,measured_retired_instructions_all,final_group_difftest_passed,instruction_interval` 等 | 真正 S→E 周期与两 hart 架构提交计数；不能用退出码替代 |
| `execution.json` | `case_id,returncode,host_wall_seconds,backend,command,environment,stdout,stderr,receipt` 或 measurement_error | 进程结果和证据索引；正常退出仍可能没有合法 receipt |
| `runs.jsonl` / `runs.json` | 逐任务追加记录 / 完成索引 | 导入比较器 |
| `comparison.json` | `full_roi_cycles,representatives,selection_error,weighted_restore_error,combined_error,...`，或 FAIL/BLOCKED 原因 | 真实测量齐全后的加权对比；缺收据不能给误差结论 |

当前 v3 区间：双 hart `(S 完整退休组, E 完整退休组]`；共享周期 = end-start；不同于 QEMU before-instruction 工作量区间。

原性能计划三个 arm 各三轮。用户已批准改为 full ROI 1 轮、一次 natural multi-window 运行、每 checkpoint 3 轮，但多窗口配置/收据尚未实现，不存在可作为现行接口使用的正式多窗口文件。不能把设计字段写成当前产物。

20261202 opt-in 控制协议兼容版只有小规模验证证据（`validation.json` 等），不是完整 ROI 基准或采样外推结果。

## 关键实际示例位置

- IR：`/nfs/home/zhengzhongqiang/WorkL3Prefetch/looppoint-experiments/20261128-compiler-ir-v1/evidence-v4/fmm/003-box/loops.jsonl`
- SCFG：`.../20261128-compiler-ir-v1/scfg/fmm/scfg.json`
- 静态候选：`.../20261128-compiler-ir-v1/static-v3/fmm/`
- 基础审计 map：`.../20261128-compiler-ir-v1/final/fmm/`
- loop 分类/精化 map：`.../20261128-compiler-ir-v1/compiler-final-reviewed/fmm/`
- region/聚类/checkpoint：`.../20261128-pipeline-resume-v2/{canonical,clusters,checkpoints}/fmm/`
- 既有 EMU 收据：`.../20261128-roi-performance-v1/fmm/checkpoint/0/rep-000/`

路径中 `...` 表示共同父目录 `/nfs/home/zhengzhongqiang/WorkL3Prefetch/looppoint-experiments`，不是可以原样传给命令的路径。

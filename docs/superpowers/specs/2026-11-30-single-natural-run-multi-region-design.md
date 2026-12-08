# ROI 性能外推：单次自然运行、多区域采集设计

**日期：** 2026-11-30
**状态：** 等待用户审阅；本文件是设计，不代表代码已实现或新 EMU 已运行。

## 1. 目标

降低完整 ROI 与原程序自然运行测量的重复开销，同时仍能将 checkpoint 采样外推结果与完整 ROI 的目标周期数作比较。每个 workload 的新实验配置固定为：

1. `full_roi`：从原始固件启动，完整测量 ROI **1 次**。
2. `in_place_multi`：从原始固件启动，连续运行一次，在同一执行中依次采集所有代表区域的 S→E **1 次/区域**；这些区域共享同一次程序执行，不为每个区域重复启动和重跑前缀。
3. `checkpoint`：每个代表区域独立恢复 checkpoint 并测量 S→E **3 次**，用来估计 checkpoint 重复性/恢复测量波动。

这里的“三次”只应用于每个代表区域的 checkpoint 任务，不用于 `full_roi` 或自然运行组。若 workload 有 R 个代表区域，则任务数为 `1 + 1 + 3R`，其中自然运行的一个进程输出 R 个区间收据。

## 2. 非目标与证据边界

- 本设计不改 region 边界、代表区域、聚类权重、S/E 标记、filter map 或 mark map。
- 不把 host wall time 或有效指令数冒充目标周期数。
- 单次 full ROI 和单次自然运行没有重复样本，不能报告其 CV/方差，也不能声称它们自身“重复稳定”。
- 三次 checkpoint 重复只能衡量相同 checkpoint/配置下的重复差异；不能单独证明数值正确、代表性或外推精度。
- 性能正确性与程序数值正确性分开报告；缺少独立 checksum/oracle 时，数值正确性仍是未验证。

## 3. 现有实现约束

当前 `roi_performance.py` 计划器为三个 arm 各构造重复任务，并要求各 arm 重复数相同；`run_roi_performance.py` 对 plan 中每个 case 启动独立 EMU 进程。当前 v3 observer 配置每次执行只定义一对 S/E，故现有 `in_place` 是“每代表区域、每重复从固件启动一次”的单窗口任务。

因此不能只把 `repetitions=1` 后就声称完成了多区域自然测量：必须新增支持多 S/E 窗口的 observer/config、收据模式、计划生成、导入验证、比较算法和回归测试。新模式必须有明确 schema/version，旧 v3 单窗口收据只能留在旧实验根，不能混入新结果。

## 4. 新自然运行 observer 设计

### 4.1 输入

为每个 workload 生成不可变 multi-window manifest，至少绑定：

- workload、ELF/固件/input/argv/hart 数及哈希；
- EMU/NEMU/backend/target config/preflight 身份与哈希；
- 所有代表区域的稳定 ID、S/E PC/count、原始 region metadata 和 multiplier；
- 明确的窗口顺序和预期计数语义；
- 新 observer、解析器和 manifest schema 版本。

必须验证所有窗口属于同一 workload/ELF/固件，且 S/E 顺序可在一次自然执行中到达。若窗口重叠、顺序不唯一、标记歧义或同 PC/count 的事件无法消歧，则准备阶段阻断该 workload，不静默重排或改边界。

### 4.2 单次连续运行

从原始固件启动一次，执行到 ROI 结束。observer 维护跨 hart 的全局目标周期与按 hart 的累计提交计数。遇到各窗口 S 时，保存该 S 完整退休组之后的共享周期、各 hart 计数和 marker provenance；遇到对应 E 时，保存完整 E 退休组之后的同类快照，并计算：

- `shared_cycles = end_cycle - start_cycle`；
- 每 hart 的 S→E 动态提交指令差；
- 双 hart 合计及明确的 population/边界闭区间语义。

继续执行到后续代表区域，而不是在第一个 E 退出。任何窗口未到达、重复命中、顺序错误、ROI 未正常结束、marker 身份不匹配、hart 快照缺失或 counter 回退，都必须使该次自然运行收据状态为 FAIL/INCOMPLETE；不可把未命中窗口写成 0，也不可用不同 execution 拼接成“一次运行”。

统一定义 S/E 计数究竟是全程序累计 PC hit 还是 ROI 内累计 hit。实现前通过 ELF 与实际 trace 检查所有目标标记；如果当前的 `count` 只在各自独立进程内有效，须转换成在同一 run 可判定的事件 ID/第 N 次命中规则，并保留与现有 marker 的可追溯映射。

### 4.3 多窗口收据

建议输出一个 execution-level JSON，包含一次启动/退出和 backend identity，以及 `windows[]`。每个窗口收据记录其 S/E markers、命中数、共享周期区间、per-hart start/end/delta snapshots、全局指令差、边界语义、窗口顺序和成功状态。文件必须原子写入或写临时文件后 rename；解析器校验窗口数量与 manifest 完全匹配。

## 5. 完整 ROI 与 checkpoint 收据

- full ROI 每个 workload 一个独立 boot-original-image case，保留 ROI-entry/ROI-exit 收据与周期及 per-hart 计数；数量缺失时整体比较为 BLOCKED。
- 每个 checkpoint representative 生成 `rep-000..002` 三个独立 case，保留恢复、W→S warmup、S→E 测量和恢复来源证据。三个重复必须共享匹配 backend、checkpoint、输入、marker 和 config 身份。
- 同一 representative 的三个 checkpoint 数据分别报告原始值、均值、范围与 CV；不以均值掩盖单轮失败或明显离群。

## 6. 外推与比较

设 representative r 的既有 cluster multiplier 为 m_r；单次自然运行窗口周期为 I_r；三次 checkpoint 周期为 P_{r,1..3}；单次完整 ROI 周期为 F。输出：

- `natural_weighted_estimate = Σ(m_r × I_r)`，与 F 的 selection signed/absolute error；
- 每代表区域 checkpoint `mean(P_r)` 与 I_r 的 restore error；
- `checkpoint_weighted_estimate = Σ(m_r × mean(P_r))`，与 F 的 combined error；
- 每轮 checkpoint 原始周期、均值、min/max、CV、每 hart 指令差和执行状态；
- 单次 full ROI 与单次 natural run 标明 `n=1; repeatability_not_estimable`，不虚构统计误差。

比较前校验 full ROI、自然运行、checkpoint 运行的 ELF/firmware/input/argv/harts/EMU/NEMU/目标配置/marker 定义/周期语义一致。cluster multiplier 必须来自冻结且哈希绑定的 canonical metadata；缺失或口径不符时 BLOCKED。性能准确性只有在所有必需收据有效且用户/项目显式阈值被满足时才可 PASS；数值正确性另需独立 oracle。

## 7. 并发与产物隔离

- 当前 20261129 EMU 批次及其控制器、plan、日志、收据均视为冻结的旧设计证据；不删除、不覆盖、不把旧重复数据计入新设计结果。
- 新 plan、observer、执行目录、汇总和 comparison 必须使用新版本与全新输出根，记录代码/配置/backend 哈希。
- 用户尚未单独授权停止现有运行；在实施前和新批次准备期间不得 kill/suspend 当前进程。若之后为节省资源需要停止旧批次，先展示精确 PID/arm/案例范围、预期丢失/保留证据和回滚方案，再取得明确授权。
- 新方案可先对一个 workload 做 observer 多窗口 smoke test，再对所有可用 workload 并发执行独立的 full ROI、natural multi-window 和 checkpoint cases；不因某 workload 阻塞其他 workload。

## 8. 验收标准

1. 单元测试覆盖多窗口按序匹配、同 PC 不同 hit count、跨 hart 完整退休组边界、未命中/重命中/乱序/不完整 ROI、计数回退、旧 v3 拒绝混入、窗口与 manifest 一一对应。
2. 编译 observer 的严格 C/C++ 测试通过；用真实双 hart EMU 对单 workload 做一轮自然多窗口 smoke，验证窗口数、S/E 顺序、周期正值与 per-hart delta 自洽。
3. 同一 smoke workload 的每个代表区域还完成三轮 checkpoint；各轮均须返回成功且提供合法收据。
4. 独立比较器从冻结 metadata 重算权重和误差；拒绝重复/缺失窗口、混合 backend、异常/零周期、伪造成功状态与数值输出缺失。
5. 全部结果以独立 `full_roi` 单轮作基准；报告其单样本限制，不声称置信区间或统计稳定性。
6. 只有 smoke 验收通过后才启动其余 workload；任务状态分别报告总量、运行中、排队、完成、失败及各 arm 实际完成数。

## 9. 待实现模块

- plan builder：三个 arm 的不对称采样数量与 manifest 哈希；
- multi-window config/parser 与 C/C++ observer；
- runner：支持一次自然运行产出多个窗口收据，支持 arm-specific counts；
- importer/validator：分别校验 execution-level 收据和窗口级收据；
- evaluator：单样本 baseline/natural + 三次 checkpoint 的加权比较；
- tests、文档与新版本的运行 handoff。

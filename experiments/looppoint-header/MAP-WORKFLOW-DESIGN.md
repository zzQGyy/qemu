# 静态候选、动态核验与最终map方案

日期：2026-11-27（北京时间）。状态：方案整理，未实现新分析器、未修订生产map、未启动新模拟。

适用范围：当前14个双hart SPLASH-2程序。输入固定最终ELF、源码及生成C、编译配置、输入规模、线程数、QEMU版本。每个ELF单独绑定hash；共享运行时分析可复用语义模型，不复用地址。

## 1. 约定及文件接口

运行时只有FILTER/KEEP两个动作。标签与证据只用于解释、审查和region指令分布，不增加第三个执行动作。

|判定条件（依次检查）|动作|统计类别|
|---|---|---|
|已知执行前特权态为M或S|FILTER|M/S|
|U态、约定应用范围内、PC命中最终filter范围|FILTER|U_SYNC|
|U态应用范围内其余指令|KEEP|U_COMPUTE/U_RUNTIME/U_UNRESOLVED|
|其他U态地址|按明确的ROI/app范围政策单列，不默认归为COMPUTE|U_OUTSIDE_SCOPE|
|特权态未知|记录异常，相关工作量无效；不猜U态或M/S|PRIVILEGE_UNKNOWN|

有效进度为U态应用范围内KEEP数量。UNRESOLVED默认KEEP，单列占比。COMPUTE标签不等于KEEP全集。

最终filter-ranges.tsv只有两列begin/end，半开区间，命中FILTER、不命中KEEP；M/S过滤由执行前privilege处理，不伪装成PC范围。来源、标签、覆盖单独放filter-evidence.json。

静态阶段文件由脚本按版本化规则目录确定性生成；AI不参与候选识别、语义分类或文件写入：

- static-mark-map.json：所有确认结构及待核查边界的候选，含PC、类型、触发口径、结构证据。
- static-filter-ranges.tsv：脚本按规则目录生成、建议FILTER的指令集合，供动态验证，不能直接当最终map。
- static-filter-audit.json：每个候选的建议动作FILTER/KEEP、标签、源码/机器码、推导依据、待检查条件及未解决项。
- rules.yaml：人工维护并版本化的同步API、宏、对象/参与者规则及分析策略；它是分析输入，不由AI运行时生成。

动态及最终文件：

- dynamic-mark-events、dynamic-filter-evidence：实际执行证据与覆盖。
- discovered-candidates.json：静态集合外的新增候选及原始见证，未审查前不自动升级。
- filter-ranges.tsv、filter-evidence.json、filter-unresolved.json：最终二值过滤规则及局限。
- mark-map.json：站点汇总，以及具体触发规则下的STABLE/UNKNOWN/UNSTABLE实例和证据。
- manifest.json：ELF/输入/配置/过滤版本/触发口径hash。

## 2. 静态公共基础

S0：使用readelf/nm/objdump或等价工具解析最终ELF的函数、别名、指令、重定位及DWARF。对已有ELF可先用现有RISC-V反汇编与CFG分析；不能假定从其他编译器重新产生的LLVM IR就是原机器码。若使用编译器IR，须与同次构建的最终ELF关联。源码行号是映射线索，不是语义证明。

S1：按分支目标和控制转移建立基本块CFG；构建调用图；用可用的寄存器def-use、内存依赖及别名信息建立候选依赖。不确定的间接控制流/别名显式保留。实现可采用现有源码解析和机器码分析工具，复杂跨过程内存依赖不是objdump自带功能，需额外分析器。

S2：从共享m4同步宏、生成C的实际API调用、自定义同步源码建立独立操作清单。包括BARRIER、LOCK/UNLOCK、WAITPAUSE、SETPAUSE、CLEARPAUSE、CREATE、WAIT_FOR_END等；记录对象表达式、操作类型、参与线程规则、源范围和机器码对应。

## 3. 静态mark算法

M1：对每个可解析函数计算支配关系。边u→h满足h支配u时生成natural-loop候选；沿前驱恢复循环体，合并同header的latch，构造嵌套关系。记录header、latch、出口、函数/调用上下文。多入口强连通结构或无法解析的间接边不得伪装成已确认natural loop，保留候选/结构未知。

M2：结合操作清单定位阶段事件：

- BARRIER_COMPLETE：对象及generation本次全部预期参与线程完成该代协议的观测事件。可用“最后一个预期参与者返回”作为明确口径；不代表先返回线程被冻结或所有hart同时处于barrier。
- TEAM_FORK_BEGIN：本代创建循环开始前；线程创建完成或TEAM_READY须另有协议证据，不能由一个pthread_create返回推出。
- TEAM_JOIN_COMPLETE：本代全部预期worker成功join且主线程工作完成后的事件；不使用单次join返回代替整体完成。

M3：脚本按操作规则和源码/机器码映射校验结构及事件位置；不确定的PC写入候选/未知字段。AI只在所有map文件生成后核对映射、证据和报告，不修正PC。循环体混有同步不代表整个循环都不可作为mark；过滤动作与mark动作独立，同一个PC可以既FILTER又触发marker。

M4：输出static-mark-map。第一版loophead触发定义为header指令前的全局U态PC次数，计数不受filter影响。若沿用旧分支PC/taken规则，则单独版本化，不与header规则混用。所有消费者必须同口径。

## 4. 静态filter算法

F1：已知同步实现的调用图工作队列。

```text
seeds = 经审计API/宏/运行时实现入口
queue = seeds
while queue非空:
    分析当前函数/代码范围的语义与全部调用出口
    纯同步helper：加入建议FILTER集合，并递归审查
    公共函数：检查是否存在计算调用用途，不因一次同步调用全局过滤
    应用回调：保留为KEEP，继续审查回调边界
    未解析出口：记入未解决清单，禁止据此声称闭合
```

函数名只找种子。condvar/futex/lll等helper的作用需核对实现。调用图可达性不能代替同步语义；malloc/memcpy/worker回调不得全部加入FILTER。

F2：内联同步候选依赖切片。从已确认同步的调用参数、等待条件、同步状态更新、循环继续/退出分支反向追数据定义，并核查相关控制依赖。输出“可能服务于该同步操作”的指令集合。

对每条候选指令，检查寄存器/内存结果是否还有计算用途，检查store是否写计算结果，检查控制转移是否同时组织计算。依赖切片不是过滤集合；保守地把歧义视为KEEP。锁保护的计算不能整段删除。CREATE中的主线程worker调用必须KEEP。

F3：自定义等待候选。遍历全部循环，寻找共享对象load影响继续/退出、atomic重试、已知等待调用等模式，并列出所有写副作用与调用。共享读、atomic、回边都只是候选特征，不是充分判据。统计循环、数值收敛循环保留计算；自定义协议不明则KEEP。

F4：脚本依据版本化规则目录确定每项的建议动作，并生成确切指令集合、语义依据、待检查条件和动态检查任务。工具验证地址对齐、可执行范围、源/ELF对应。无法由规则确定的项记为UNKNOWN/MIXED并建议KEEP；不得调用AI结果改变该决定。

F5：只把无歧义的建议FILTER指令合并成static-filter-ranges.tsv。合并仅跨连续FILTER指令，不能用最小/最大PC包住中间KEEP指令。上下文相关PC第一版一律KEEP；用户最终只要PC范围map，不静默引入上下文过滤。审查未解决项单列。

## 5. 动态filter核验：独立发现、验证、修正

D0：采集器读取静态预测；同时保留map外发现通道。不能只给map内指令安装回调。轻量层记录实际控制流/调用目标与基本块量；详细层只对已知操作及疑似等待窗口做寄存器/访存/分支跟踪。采集完整性须记录丢失、异常、未解析返回。

D1：上下文按软件线程而非hart维护。跟踪已确认API/操作入口、对象实参、调用/返回、返回值、helper和回调。软件线程身份无法可靠恢复时，上下文证据记未知。一次API栈内执行不自动等同同步。

D2：检查map内误删：

- FILTER范围进入计算回调或有与静态模型冲突的调用路径；
- 候选指令的结果实际进入计算输出；
- 同一PC实际有同步和计算用途；
- 静态范围合并跨入KEEP指令。

动态矛盾输出原始轨迹和依赖见证，交给确定性复核规则重新分类；规则不能判定时输出人工待处理项。既然发生真实用途冲突，简单PC map不能安全表达，第一版把该PC改为KEEP；不为过滤更多而删除计算用途。

D3：检查map外漏项：

- 记录从已知同步操作到未登记helper的新调用边；
- 在实际CFG中新见的回边/间接跳转，回送CFG重建和结构核查；
- 对候选等待循环在相同检查点比较相关寄存器与内存副作用，寻找状态重复、读取结果控制退出、已知同步对象关系；
- 检查宏/源操作清单的机器码是否有未进入FILTER的部分。

这些输出NEW_CANDIDATE，不直接FILTER。状态重复式spin detection不能覆盖所有同步；有计数器变化、原子写、快路径的锁也可能是同步。反过来纯计算也可出现重复状态，仍须语义审查。观察到另一线程写后退出不构成独立的因果证明。

D4：新候选进入机器可读候选队列，由版本化规则匹配；规则未覆盖时保持KEEP并报告待人工补充规则。更新规则后重新运行静态和动态脚本。迭代到约定批次没有新增未审查项目，或停止并报告未解决项；不能用“本轮无新候选”证明全部路径完整。一个动态反例可否决一个PC无条件FILTER的假设；一次无冲突执行不能证明其所有用途正确。

D5：导出第一版最终PC map：

```text
final_FILTER = 版本化规则将候选判为PURE_SYNC
               AND 至少有相关动态覆盖
               AND 无未解决的实际矛盾
               AND 无已知上下文/计算混合用途
```

未执行、未知、混合、上下文相关及新增未审候选默认KEEP。静态已知但未执行的同步范围仍留在候选/覆盖清单中，不伪装为动态通过。重复执行变更调用用途时重新审计，map有效范围绑定ELF和输入配置。

## 5.1 AI只读验证

所有静态候选、动态检查、map生成都由脚本和版本化规则完成。AI验证器仅在最终产物生成后读取以下数据，并写独立的ai-review.json；生成脚本不得读取该文件。

- manifest.json及其输入hash：确认ELF、源码、输入、规则、profile和map身份一致。
- static-mark-map.json、static-filter-audit.json及规则目录：检查候选记录、动作和证据字段是否齐全，规则引用是否存在。
- dynamic-events.jsonl、dynamic-audit.json、discovered-candidates.json：检查命中/未覆盖/冲突数量是否与原始事件一致，集合外候选是否被遗漏处置。
- mark-map.json、filter-ranges.tsv、filter-evidence.json、filter-unresolved.json：检查最终范围是否有上游证据、PC是否在可执行ELF范围、是否跨越KEEP指令、未解决项是否被误标为通过。
- region-instruction-counts.json：检查M/S、U_SYNC、U_COMPUTE、U_RUNTIME、U_UNKNOWN/MIXED互斥分类能否与总量对账，最终FILTER/KEEP计数是否一致。

AI只能输出PASS/WARNING/FAIL及证据文件和记录ID。AI不能生成或编辑任何map，也不能将UNKNOWN改成SYNC。AI发现问题时，由人修改规则/脚本后重新运行确定性流水线。

## 6. 动态mark核验与最终mark map

B0：filter冻结为v1后做一轮参考执行及两轮独立检查作为初始实验配置；不是稳定性定理。若D阶段已有足够完整数据可按v1精确重算才允许复用，不能用粗汇总代替重采集。

B1：参考轮对所有站点累计命中及阶段分布；在目标±3%窗口按PC保留邻近的少量具体实例。阶段事件均保存。完整频繁循环轨迹不默认落盘。

B2：检查轮一次性装入全部固定(PC,count,trigger)目标。PC命中用每PC排序目标队列；只在命中目标时保存累计工作、阶段、上下文等快照。所有marker共享每轮执行，不为每个loophead运行新程序。map外的实际循环/阶段事件也进入新增候选通道，需结构审查。

B3：有可对应anchor时，p_r(M)=从该轮对应anchor到固定M的v1有效工作；漂移d=max_r|p_r-p_ref|/L，L为目标region长度。初始稳定容差建议1%，与选点±3%分开。没有可信上下文则保留UNKNOWN；全局ROI位置重复不冒充任务身份等价。

- STABLE：检查轮目标均命中、上下文可对应、无已知语义错位，漂移≤容差。
- UNSTABLE：完整运行中预期目标缺失、阶段/已知任务错位，或相同已对齐上下文中漂移超限。
- UNKNOWN：运行不完整、未观察、上下文无法对应、计数定义不一致或证据不足。

独立运行自主选不同E不构成固定M失败。某次count失败不删除整个PC；site只汇总实例，不强制全PC单一标签。barrier/fork/join也必须通过结构和事件资格检查。

B4：生成mark-map时只把消费者能够实际识别的触发格式放入可执行部分；对象/generation事件需要profile、checkpoint和EMU都支持。否则标记不可消费，不能因元数据有该项就实际采用。

## 7. 使用阶段

当前起点S累计工作A，目标T=A+L，窗口[A+0.97L,A+1.03L]。一次正式连续profile收集完整窗口，再按以下优先级选取E：合格barrier完成、合格fork/join、STABLE loophead、UNKNOWN loophead、UNSTABLE loophead。同级距T最近，平局固定排序。没有候选记缺口；尾段单独处理。

不能先在T关段再向前寻找mark。需要保留窗口内足够细的分类/BBV增量，以便E早于当前观察位置时精确拆分；只有粗BBV汇总不足。选择的E成为下一段S；同一参考时间轴生成连续region。

UNKNOWN和UNSTABLE兜底按用户要求保留，region分别标记对应fallback，不计为稳定通过。选好固定S/E再检查顺序、工作差及阶段范围；端点通过不自动代表区间工作等价。

同一全局[S,E)窗口报告M/S、U_SYNC、U_COMPUTE、U_RUNTIME、U_UNRESOLVED等互斥动态指令数。若要报M/S指令数，必须在全系统地址范围观察相应模式的完成指令/规定事件；现有app-only回调与nonuser_TB入口次数不足，需扩展采集。QEMU指令前派发与EMU提交是不同口径，完成确认、异常及退休组边界必须由后端适配并记录，不直接称为完全相同的退休计数。

## 8. 验收及限制

工具验收检查：

1. 每项过滤范围可追溯到独立语义依据；未知不进入FILTER。
2. 14程序均有静态操作清单、动态覆盖、漏项/误项/未解决统计，不只展示Radix。
3. filter范围对齐最终ELF指令，不跨KEEP间隙；共享PC冲突默认KEEP。
4. 已知动态冲突修正后补验；新增未审候选仍可存在但必须KEEP并公开局限。
5. mark固定计数复验且绑定filter hash，独立选择结果不替代复验。
6. region统计满足总量对账，M/S没有用TB次数替代。
7. map存在不等于完整、性能准确或全系统语义状态相同。

理论参考：LLVM Loop Terminology；LLVM Alias Analysis Infrastructure；QEMU TCG Plugins documentation；Li/Lebeck/Sorin, Spin Detection Hardware for Improved Management of Multithreaded Systems。CFG/DCFG用于控制流结构；同步候选需语义和依赖审查；spin行为仅用于补充发现。

本方案依据的本地历史审计：../20261127-boundary-history-analysis/ALL14-SYNC-AUDIT.md、ANALYSIS.md、FILTER-COVERAGE.md。

# gem5-Style Dynamic Backedge Regions

## Goal

Add an opt-in QEMU LoopPoint profiling mode that discovers region boundaries from dynamically taken backward direct-control transfers, following the current gem5 `LooppointAnalysis` mechanism, without requiring a statically selected loop-marker file.

## Verified Reference Behavior

The checked-in gem5 `LooppointAnalysis` listens to Atomic CPU commits. It counts valid user instructions, ends a basic block at control instructions, and records direct control instructions whose next PC is lower than the current PC. Once the global instruction threshold is reached, the next observed backward transfer ends the region. This implementation does not construct a DCFG or run a dominator algorithm.

## Design

- Keep the current profile path as the default. Add an explicit `boundary-mode=gem5-backward` plugin mode so existing profiles and experiments remain unchanged.
- In this mode, rely on QEMU's per-hart dynamic branch tracker to qualify an edge only after observing that the next PC equals the decoded backward target. Candidate instructions must be in the configured marker/application address range, user mode, and outside configured synchronization exclusions.
- Count filtered application instructions globally toward the region length. Start profiling at the first included application instruction; after the threshold is reached, close the region at the next eligible taken backward edge.
- Export the cluster-facing boundary as the backward branch instruction's PC and its global instruction PC count (`kind=pc`). Preserve hart, branch target/header, taken status, and per-branch taken count as audit-only fields. Do not require `nextPC` matching when QEMU checkpoint replay or XiangShan WSE consumes the cluster-facing pair.
- Preserve per-hart BBVs and current offline SimPoint clustering/weight calculation. The new mode changes region boundaries only; it does not introduce BarrierPoint regions or change synchronization filtering.
- Gate rollout on an Ocean-CP pilot: compare the generated edge trace, region accounting, clustered metadata, checkpoint target baseline, restore result, and one WSE S/E receipt. A PC/count hit alone is not evidence that a marker represents useful computation; report per-hart work and marker context.

## Non-Goals

- Do not claim to implement DCFG construction, dominator analysis, or gem5's complete LoopPoint toolchain.
- Do not alter existing running batches, their outputs, or existing profile/checkpoint libraries.
- Do not change benchmark source, insert barriers, or change the clustering algorithm.
- Do not claim cross-microarchitecture accuracy until sampled-vs-full detailed runs are compared.

## Risks

- A backward edge may belong to a short loop, retry loop, or compiler-generated control path. Existing application bounds and synchronization exclusions reduce but do not eliminate this risk.
- PC execution counts are global across harts. Hart identity and taken target are retained for audit, but the gem5-style trigger is deliberately the global PC/count pair.
- Checkpoint replay may reach the same PC/count through a different hart or branch outcome. This is why taken-target enforcement is excluded from the cluster-facing replay target and why the pilot must audit the event.

## Acceptance Criteria

1. Unit tests prove that actual taken backward edges, not merely backward-looking opcodes, close regions only after the work threshold; forward branches and excluded/supervisor instructions do not close regions.
2. Legacy marker-selected mode remains unchanged and passes its existing tests.
3. Ocean-CP profiling in the new mode completes with reconciled work/BBV totals and emits region endpoints as PC/count plus audit metadata.
4. A fresh Ocean-CP cluster/checkpoint pilot preserves endpoint PC/count through checkpoint generation and restore.
5. A WSE pilot reports a valid S/E receipt or a concrete, retained failure; it does not silently reinterpret PC/count as a taken-branch requirement.

# LoopPoint Map Workflow Implementation Plan

> **For agentic workers:** Execute this plan task-by-task in the current feature worktree. Preserve all pre-existing user changes. Use test-first changes for every new behavior.

**Goal:** Implement deterministic static mark/filter maps, QEMU dynamic evidence and audits, deterministic final map generation, region instruction breakdowns, and a read-only AI review bundle for the 14 SPLASH-2 workloads.

**Architecture:** Python scripts analyze frozen ELF/source artifacts and a versioned JSON rules catalog. The QEMU plugin emits per-PC privilege/filter execution counts and dynamic edge/marker evidence. Python audit/finalize scripts compare evidence and produce binary FILTER/KEEP maps plus unresolved reports. AI is an optional downstream reader of immutable artifacts and cannot feed map-generation decisions.

**Tech Stack:** Python 3 standard library, existing RISC-V nm/objdump/DWARF tools, QEMU TCG plugin C API, GLib, existing QEMU and SPLASH-2 test harness.

---

## File Responsibilities

- Create `experiments/looppoint-header/map_rules.json`: explicit API/helper/source-macro rule catalog and policy version.
- Create `experiments/looppoint-header/static_mark_map.py`: combine natural-loop evidence, barrier return-site evidence, and fork/join call-site evidence into a hash-bound candidate map.
- Create `experiments/looppoint-header/static_filter_map.py`: create exact instruction-range candidates from existing audited sync ranges, configured sync symbols/helpers, and configured source-operation evidence; ambiguous ranges remain KEEP.
- Modify `experiments/looppoint-header/frontend/looppoint.c`: preserve exact privilege and per-PC execution/filter counts, emit machine-readable region category totals, and retain existing edge/tile/barrier events.
- Modify `experiments/looppoint-header/frontend/checkpoint/looppoint-core.h` only if a tested aggregation callback/state field is needed; do not alter marker count semantics.
- Create `experiments/looppoint-header/audit_dynamic_maps.py`: compare static candidates to dynamic per-PC evidence, detect uncovered/missing/static-only/conflicting entries, and report dynamic mark replay statuses.
- Create `experiments/looppoint-header/finalize_maps.py`: deterministically derive binary FILTER/KEEP PC ranges from versioned policy and audit evidence; never read AI output.
- Create `experiments/looppoint-header/ai_review_bundle.py`: assemble read-only, hash-bound evidence for a downstream AI reviewer; it does not call AI and cannot write maps.
- Add focused tests in `experiments/looppoint-header/tests/test_map_workflow.py` and `test_static_map_generation.py`.
- Extend the experiment README with exact commands, contracts, limitations, and a one-workload execution example.

## Task 1: Static Mark Map

**Files:** `static_mark_map.py`, existing `header_maps.py`, `audit_barrier_markers.py`, `tests/test_static_map_generation.py`.

- [x] Write tests for combining loop headers, barrier return PCs, direct pthread create sites, and complete join-loop exits while retaining source and ELF hashes.
- [x] Run the new tests and confirm they fail because the combined generator is absent.
- [x] Implement the generator by consuming existing audited header/barrier outputs and final-ELF disassembly; emit explicit `LOOP_HEAD`, `BARRIER_COMPLETE`, `TEAM_FORK_BEGIN`, and `TEAM_JOIN_COMPLETE` candidate records.
- [x] Mark single-join returns and unproven team-completion sites unresolved rather than valid completion marks.
- [x] Test stale ELF hash rejection, duplicate sites, and malformed addresses.
- [x] Run the focused static-map tests: 5 passed.

## Task 2: Static Filter Candidate Map

**Files:** `map_rules.json`, `static_filter_map.py`, `tests/test_static_map_generation.py`.

- [x] Write and run RED/GREEN tests for exact sync symbol rules, aliases, instruction boundaries, range normalization, source/DWARF line mapping, protocol-context restrictions, and helper-name false positives.
- [x] Implement deterministic symbol/rule and direct call-site scanning. Names alone do not match; only versioned exact/anchored rules can label a helper `PURE_SYNC`.
- [x] Import old exclusions as `LEGACY_UNVERIFIED` KEEP candidates.
- [x] Add source/DWARF mapping for selected SPLASH-2 barrier-cycle and pause-state patterns, restricted by enclosing barrier context; unmapped lines remain unresolved.
- [x] Emit candidate actions, exact ranges, provenance, and unresolved records; merge overlapping/adjacent pure-sync ranges deterministically.
- [x] Test that unknown, legacy and unaligned candidates cannot become proposed FILTER ranges.
- [x] Run focused static-map tests (16 tests pass).

## Task 3: Dynamic Per-PC and Region Category Evidence

**Files:** `frontend/looppoint.c`, optionally `frontend/checkpoint/looppoint-core.h`, `tests/test-core.c`, QEMU plugin integration fixtures.

- [x] Preserve the exact pre-instruction privilege class (U/S/M/UNKNOWN) for the dynamic PC audit.
- [x] Add deterministic per-PC privilege, ROI, and active FILTER/KEEP observation records.
- [x] Emit per-region M/S, U_SYNC, U_KEEP_UNCLASSIFIED, U_OUTSIDE_APP, privilege-unknown, guest callback total, app raw and app effective counts; do not label all KEEP as compute.
- [x] Keep instruction execution, region work, BBV, and marker semantics unchanged; filtering changes accounting only.
- [x] Test raw/category, app-effective/KEEP, guest-callback and per-PC U FILTER/KEEP identities in the profile summarizer and independent verifier.
- [x] Build the plugin with `-Wall -Wextra -Werror` and run all 18 existing C core tests.

## Task 4: Dynamic Map Audit and Mark Replay Classification

**Files:** `audit_dynamic_maps.py`, `summarize_dynamic_profile.py`, `run_map_audit_profile.py`, `tests/test_map_workflow.py`, existing dynamic profile/census JSONL readers.

- [x] Write/run RED-GREEN tests for covered/uncovered static ranges, unfiltered-candidate coverage, compute conflict, hash mismatch, and fixed-mark stable/unstable/unknown states.
- [x] Implement per-PC static-vs-dynamic coverage and map-external observed-edge reports; dynamic candidates do not auto-filter.
- [x] Compare fixed marker `(PC,count,trigger)` instances, exact fork/join sites, barrier generations and compressed loop samples; distinguish full exact-site misses from compressed-sample absence.
- [x] Require two complete runs for a stable mark status; incomplete or insufficient-context evidence remains UNKNOWN.
- [x] Test one-run/incomplete traces fail closed to UNKNOWN.
- [x] Run the full Python suite (63 tests pass).

## Task 5: Deterministic Final Maps and AI Review Bundle

**Files:** `finalize_maps.py`, `ai_review_bundle.py`, `verify_map_outputs.py`, `tests/test_map_workflow.py`.

- [x] Test finalizer policy, compute-conflict handling, deterministic output, and that AI reports are not a finalizer input.
- [x] Generate final binary FILTER/KEEP PC ranges from rule-confirmed candidates observed in unfiltered audit, leaving unexecuted/unknown/mixed candidates as KEEP.
- [x] Emit mark map, evidence, unresolved report, and content hashes; normalize only overlapping/adjacent FILTER intervals.
- [x] Package JSON and JSONL evidence hashes for downstream read-only AI review; bundle creation does not invoke AI or write maps.
- [x] Independently verify final maps, per-PC accounting, region distributions and one actual apply-profile against the final map hash.
- [x] Run full Python tests.

## Task 6: 14-Workload Static Batch and One-Workload Runtime Validation

**Files:** experiment README and fresh output-root artifacts only.

- [x] Generate static maps for 14 frozen ELFs into `/tmp/looppoint-map-static-20261127-verified`, without overwriting historical libraries.
- [x] Independently verify all 14 output hashes, PC alignment and exact instruction-range coverage: `verify_static_batch.py` PASS.
- [x] Build the modified plugin in `/tmp/looppoint-map-build-20261127` with warnings as errors.
- [x] Run 63 Python tests and 18 C core tests before guest integration.
- [x] Run two Radix unfiltered-audit profiles and one final-map apply profile with fresh output roots; record identities, commands, logs, per-PC and region category data.
- [x] Generate final map and read-only review bundle; `verify_map_outputs.py --apply-profile ...` passes.
- [ ] Execute dynamic auditing on the remaining 13 workloads after reviewing Radix unresolved/coverage outcomes and resource capacity.

## Executed Validation Snapshot

- Static batch: 14/14 workloads, `STATIC_MAPS_GENERATED`; independent `verify_static_batch.py` output PASS.
- Radix unfiltered audit: 2/2 TCG-single QEMU profiles, normal ROI completion, matching ELF/rules/candidate-map hashes.
- Radix map application: 1/1 QEMU profile using the emitted final `filter-ranges.tsv`, normal ROI completion; per-PC U FILTER+KEEP and per-region guest/app counts reconcile.
- Final Radix map: 104 FILTER ranges; 1,212 candidate decisions remain KEEP/unresolved, not silently promoted.
- Mark audit: 10 site summaries are STABLE, 2 UNSTABLE, 23 UNKNOWN; instance evidence retains 5,735 STABLE, 5 UNSTABLE and 6,693 UNKNOWN samples in the final unfiltered two-run audit. Static fork and complete-join sites are STABLE in both runs.
- Read-only bundle/report: 16 hash-bound inputs; AI output is not a map-generation input.
- No EMU, numerical correctness equivalence, or performance-accuracy validation was run. TCG callbacks are instruction-dispatch observations, not architectural retirement.

## Task 3: Dynamic Per-PC and Region Category Evidence

**Files:** `frontend/looppoint.c`, optionally `frontend/checkpoint/looppoint-core.h`, `tests/test-core.c`, QEMU plugin integration fixtures.

- [ ] Write a focused C/core test for privilege categories U/S/M/unknown and exact FILTER/KEEP accounting before changing implementation.
- [ ] Run the C test and confirm it fails for missing category counters.
- [ ] Refactor privilege observation to retain the exact pre-instruction privilege value rather than only a user-mode boolean; preserve unknown/read-failure as a separate error state.
- [ ] Add per-PC raw/user/supervisor/machine/unknown, ROI, and filtered-instruction counters with overflow checks and deterministic output ordering.
- [ ] Emit per-region mutually exclusive counts for M/S, U_SYNC, U_COMPUTE, U_RUNTIME, U_UNKNOWN/MIXED, and out-of-scope instructions. Do not call all KEEP instructions compute.
- [ ] Preserve instruction execution, region work, BBV, and PC/count marker semantics; FILTER changes accounting only.
- [ ] Test the accounting identity and ensure unknown privilege cannot silently count as user or machine.
- [ ] Run C core tests and build the plugin with warnings as errors.

## Task 4: Dynamic Map Audit and Mark Replay Classification

**Files:** `audit_dynamic_maps.py`, `tests/test_map_workflow.py`, existing dynamic profile/census JSONL readers.

- [ ] Write tests for a static FILTER range observed dynamically, an unexecuted static range, an executed map-external candidate, a compute conflict, inconsistent ELF hashes, and stable/unstable/unknown fixed markers.
- [ ] Run the tests to verify expected red failures.
- [ ] Implement per-PC static-vs-dynamic comparison. Emit `DYNAMIC_VALIDATED`, `STATIC_ONLY_NOT_COVERED`, `MISSING_CANDIDATE`, `COMPUTE_CONFLICT`, or `UNKNOWN` evidence states without editing the static map.
- [ ] Compare fixed mark identities `(PC,count,trigger)` across runs; only use phase-relative work when the same anchor can be matched. Separate endpoint choice variation from fixed-marker instability.
- [ ] Emit dynamic candidates from actual observed backedges/calls, but never auto-label them synchronization or auto-filter them.
- [ ] Test incomplete traces and missing privilege evidence; these must fail closed or remain UNKNOWN.
- [ ] Run focused Python tests.

## Task 5: Deterministic Final Maps and AI Review Bundle

**Files:** `finalize_maps.py`, `ai_review_bundle.py`, `tests/test_map_workflow.py`.

- [ ] Write tests proving finalizer includes only configured pure-sync candidates with required dynamic evidence and no compute conflict; unexecuted/unknown/mixed defaults to KEEP under the initial strict policy.
- [ ] Write tests proving AI review files are not read by the finalizer and cannot alter map bytes.
- [ ] Implement deterministic exact-range normalization without merging across KEEP gaps. Emit `filter-ranges.tsv`, `mark-map.json`, `filter-evidence.json`, `filter-unresolved.json`, and hashes.
- [ ] Implement read-only AI bundle generation from manifests, static evidence, raw dynamic evidence, final maps, category accounting, and unresolved records.
- [ ] Test reproducibility: identical inputs produce byte-identical map/report outputs.
- [ ] Run all Python tests.

## Task 6: 14-Workload Static Batch and One-Workload Runtime Validation

**Files:** experiment README and fresh output-root artifacts only.

- [ ] Run static map generation for all 14 existing frozen ELFs into a new timestamped output directory; do not overwrite historical libraries.
- [ ] Audit all 14 outputs for hash matches, map alignment, unresolved call sites, and candidate counts. No AI-generated decision enters the scripts.
- [ ] Build the modified plugin in a fresh build directory using the existing QEMU plugin headers and GLib.
- [ ] Run focused C and Python suites before any guest run.
- [ ] Run one explicitly selected SPLASH-2 workload using the frozen binary/input/hart/mode and a fresh output directory; record command, hashes, exit status, ROI completion, per-PC counts, region category reconciliation, and map audit.
- [ ] Only expand runtime execution to all 14 if the one-workload integration audit passes and resource/process inspection confirms safe capacity.
- [ ] Report static coverage, runtime coverage, unresolved items, test outputs, build result, and any blocked stages separately. Do not claim zero omissions or performance accuracy.

# ELF-Derived Loophead Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove the required dependency on historical loop-header maps by discovering natural-loop headers directly from the current workload ELF disassembly.

**Architecture:** Decode the existing GNU objdump instruction stream into per-function control-flow graphs, find backedges whose targets dominate their sources, and emit those targets as static LOOP_HEAD candidates. Keep historical headers optional as cross-check evidence only; when no old map exists, derive nm/objdump inputs from each workload binary and run the same mark/filter generation pipeline. Report unresolved indirect control flow explicitly.

**Tech Stack:** Python 3 standard library, GNU RISC-V `objdump`/`nm`, unittest.

---

### Task 1: Test ELF-derived loop discovery

**Files:**
- Modify: `experiments/looppoint-header/tests/test_static_map_generation.py`
- Modify: `experiments/looppoint-header/static_mark_map.py`

- [ ] Add fixtures for a natural loop with no historical headers and an unresolved indirect jump.
- [ ] Verify tests fail before implementation.
- [ ] Implement instruction-level CFG and dominator-based natural-loop header discovery.
- [ ] Verify the focused tests pass.

### Task 2: Remove old-map requirement from static batch generation

**Files:**
- Modify: `experiments/looppoint-header/run_static_maps.py`
- Modify: `experiments/looppoint-header/tests/test_static_map_generation.py`

- [ ] Make `--maps-root` optional and allow workload selection from source tree.
- [ ] Derive ELF, `objdump -d`, `objdump -dl`, and `nm -S` inputs from the workload source/build tree when no old maps root is supplied.
- [ ] Use old headers/ranges only as optional comparison inputs; never as required seeds.
- [ ] Add tests for generation without historical map files.

### Task 3: Verify, document, and run workload batch

**Files:**
- Modify: `experiments/looppoint-header/verify_static_batch.py`
- Modify: `experiments/looppoint-header/README.md`

- [ ] Verify the manifest records the loop-discovery source and unresolved CFG functions.
- [ ] Run all static-map unit tests and existing static-map verifier tests.
- [ ] Generate fresh static maps for available workload ELFs without `maps-outer-compute` as input; report missing binaries/tooling rather than silently falling back.

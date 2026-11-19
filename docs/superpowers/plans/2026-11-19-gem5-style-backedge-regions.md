# gem5-Style Backedge Region Implementation Plan

> **For agentic workers:** Execute this plan inline with TDD checkpoints. Preserve existing dirty user changes and all active run outputs.

**Goal:** Add an opt-in QEMU profiling mode that uses gem5-style dynamic backward-edge region boundaries and validate it on Ocean-CP.

**Architecture:** Extend the existing shared LoopPoint core with an explicit dynamic-backedge mode, leaving the current static-marker mode as default. The plugin exports a cluster-facing branch-PC/global-count pair plus audit-only hart/target/taken metadata. Existing SimPoint clustering consumes the same BBV schema and unchanged weight flow.

**Tech Stack:** C, GLib, QEMU plugin API, Python experiment scripts, existing SimPoint/LoopPoint middle stage, XiangShan WSE EMU.

---

### Task 1: Characterize the dynamic-backedge contract

**Files:**
- Modify: `include/checkpoint/looppoint-core.h`
- Test: `tests/looppoint/test-core-original.c` or a focused new test compiled with the existing GLib test harness

- [ ] Add failing tests for: an opcode-decoded backward branch that is not taken does not close a region; an actually taken backward branch before the work threshold does not close it; the first actually taken backward branch after threshold closes it and exports branch PC/global count; a forward branch and an excluded hart privilege do not close it.
- [ ] Run only the focused C test and verify failures identify missing dynamic mode behavior.
- [ ] Add a mode flag and a boundary-conversion helper so the legacy mode retains header-PC/taken metadata while gem5-style mode exports branch PC/count as the region boundary and preserves target/hart metadata separately.
- [ ] Run the focused C test and existing core tests.

### Task 2: Expose opt-in mode in the QEMU plugin

**Files:**
- Modify: `contrib/plugins/looppoint.c`
- Modify: `include/checkpoint/looppoint-core.h`
- Test: `tests/looppoint/`

- [ ] Add a failing plugin-argument test showing `boundary-mode=gem5-backward` is accepted without a loop-marker file, while legacy mode still requires/uses its configured marker map.
- [ ] Run the argument/config test and verify the new mode fails before implementation.
- [ ] Parse the explicit mode, enable dynamic candidate discovery, preserve application/marker ranges and synchronization filters, and emit the mode and endpoint semantics in the profile header/region JSON.
- [ ] Run argument, privilege-filter, and profile-core tests; ensure legacy mode output is unchanged.

### Task 3: Integrate an isolated Ocean-CP experiment

**Files:**
- Create: `tests/looppoint/run-ocean-cp-gem5-backedge.py`
- Create: `tests/looppoint/test-gem5-backedge-profile.py`
- Modify: `tests/looppoint/README.md`

- [ ] Add a test fixture for a short two-hart workload with forward branches, nested loops, an excluded synchronization loop, and one eligible taken backward edge; assert boundary PC/count and audit fields.
- [ ] Run fixture test and verify the expected failure before wiring the experiment runner.
- [ ] Add a runner that profiles only Ocean-CP into a fresh output root, invokes existing audit and cluster tools, and never writes to `profiles-selected`, `clusters-selected`, or existing checkpoint roots.
- [ ] Validate QEMU profile completion, ROI/hart coverage, BBV/work reconciliation, and PC/count endpoint schema; run SimPoint on the new profiles.
- [ ] Run QEMU generation plus restore for one representative and verify the checkpoint sidecar baseline matches the exported PC/count target.
- [ ] Run one WSE representative with the same PC/count semantics; require S/E receipt, both-hart activity, final difftest, and positive measured cycles. Preserve artifacts even on failure.

### Task 4: Review compatibility and evidence

**Files:**
- Review: all files in this plan
- Evidence: isolated Ocean-CP output root and QEMU source worktree status

- [ ] Run all focused unit tests plus existing LoopPoint tests.
- [ ] Build the QEMU plugin with the existing QEMU build environment and run the isolated Ocean-CP pilot.
- [ ] Compare legacy and new mode outputs structurally; confirm legacy mode is unchanged and new mode records the exact dynamic branch event and count.
- [ ] Report the algorithm distinction accurately: gem5-style dynamic backward-edge sampling, not DCFG/dominator construction.
- [ ] Leave all pre-existing processes and experiment artifacts untouched.

# ROI Performance Validation Implementation Plan

> Execute locally using the approved design; preserve existing jobs and user changes.

**Goal:** Prepare real full-ROI/in-place/checkpoint measurement cases and audit
v3 cycle receipts to quantify selection, restore and combined errors.

**Architecture:** A standalone Python module prepares immutable case manifests
and consumes launch-evidence records. It uses the existing C++ metrics v3 receipt,
not QEMU effective instruction counts, as its cycle source. No new guest hooks.

**Tech Stack:** Python standard library/unittest; existing C++ W/S/E v3 observer.

- [x] Write failing tests for weighted errors, group-aligned receipts, missing or
  duplicate data, target mismatch, evidence tampering and real case preparation.
- [x] Implement `experiments/looppoint-header/roi_performance.py` with `prepare`
  and `evaluate` commands. Keep configurations and each representative explicit.
- [x] Verify focused tests, existing work comparator, and actual C++ v3 receipt
  compatibility. Synthetic receipts are unit fixtures, never benchmark evidence.
- [x] Prepare a new measurement suite for all currently QEMU-ready workloads,
  evaluate its empty run index and retain explicit missing-measurement blockers.
- [x] Document launch evidence format and interpretation. Record exact commands,
  outcomes and unavailable backend in the handoff. Do not claim performance PASS.

No automatic commit: the branch contains unrelated in-progress changes.

Additional completed work: `run_roi_performance.py` launches the prepared cases
with an explicit shared backend command, admission checks, per-case evidence and
incremental receipts; all ready cases run concurrently. Its subprocess tests use
explicitly synthetic metrics, not benchmark runs. See `ROI-PERFORMANCE.md`.

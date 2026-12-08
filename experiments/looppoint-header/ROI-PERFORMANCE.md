# ROI-boundary performance validation

This reuses the ROIperf measurement idea with the existing RISC-V/EMU W/S/E
observer. It does not port the Intel native instrumentation tool or treat QEMU
host wall time/effective instructions as target cycles.

## Measurements and interpretation

Prepare three arms, at least three repetitions each:

| Arm | Start execution | Measure | Purpose |
|---|---|---|---|
| `full_roi` | Original firmware | ROI begin to ROI end | Independent baseline |
| `in_place` | Original firmware | Representative S to E | Sample-selection check |
| `checkpoint` | Saved W | Warm to S, measure to E | Restore/warmup check |

`in_place` currently launches one complete prefix per representative. It is not
one execution with all representative windows. No application image is changed.
An S/E observer exit validates the measured interval, not a final numeric result.
Benchmark output-oracle validation is still required separately.

Use **shared** elapsed target cycles `end_cycle - measurement_start_cycle`, not a
sum of hart cycles. Both arms use the same v3 interval: `(complete S retirement
group, complete E retirement group]` across both harts. QEMU's before-instruction
work interval is different and supplies weights/markers, never measured cycles.
No synchronization/kernel cycle is subtracted. Record warmup separately. Target
seconds are null until the actual fixed target frequency is declared in the plan;
host wall seconds include restore and simulation overhead and are never extrapolated
as target time. Hardware performance reset acknowledgments are not assumed exact.

Fix the original metadata multiplier `m = cluster reference work / representative
reference work`. With mean repeat cycles F (full), I_r (in-place), P_r (checkpoint):

- selection estimate = sum(m_r * I_r); selection error = 100 * (estimate/F - 1).
- per-region restore error = 100 * (P_r/I_r - 1).
- weighted restore delta = 100 * (sum(m_r*P_r)/sum(m_r*I_r) - 1).
- combined estimate = sum(m_r*P_r); total error = 100 * (estimate/F - 1).

Every error includes its signed and absolute value. Every population includes
repeat count, values, min/max, mean and coefficient of variation. Per-region
restore thresholds prevent opposite-sign errors cancelling in the total.
Without explicit thresholds, completed measurements have status `MEASURED`.
`PASS` requires explicit selection/restore/combined percentage limits; it is an
engineering threshold result, not statistical equivalence or numeric correctness.

## Prepare from existing results

Run from this checkout. The output directory must be new:

```sh
python3 experiments/looppoint-header/roi_performance.py prepare \
  --root /absolute/current-pipeline-root \
  --workloads lu_cb ocean_cp \
  --out /absolute/fresh-measurement-root --repetitions 3
```

Only add `--frequency-hz` when bound to the actual target configuration. The script
freezes source metadata/profile/ELF/firmware/filter/context/checkpoint/sidecar hashes,
verifies the cluster population and multipliers, and emits `plan.json`, an empty
`runs.json`, per-case v3 `region.cfg`, and a `BLOCKED` comparison listing missing
measurements. It never generates fake cycle values. Whole-machine images may be
shared at W, but every representative has a separate S/E case and receipt.

## Backend and launch descriptor

`run_roi_performance.py` requires an actual backend descriptor, not inferred paths.
Its `backend` object contains:

- `kind: "emu"`, `harts: 2`, the exact `interval` string from the prepared plan,
  and `frequency_hz` equal to the plan (null if undeclared).
- `emu`, `nemu`, `restorer`, `target_config`: each is an absolute `path` and
  SHA-256 of a real file. Target config records CPU/cache/memory settings and
  build identity. The same command arguments are used across the three arms.
- `preflight`: path/hash of the common core-contract preflight report with PASS,
  matching EMU/NEMU hashes, known two-core capability and coverage of all restored
  checkpoint images. A passing importer consistency check does not replace
  running the common XiangShan workflow preflight before real target admission.

The descriptor also contains `argv` (common argument array), `checkpoint_args`
(additional restore-only arguments), and optional `environment` (string map).
Supported argument substitutions are `{emu}`, `{nemu}`, `{restorer}`,
`{target_config}`, `{image}`, `{config}` and `{case_dir}`. The image, EMU, NEMU
and checkpoint restorer must appear as explicit arguments. No shell is invoked.
The runner sets `LP_REGION_CONFIG` to the planned case config. Backend-specific
boot/restore arguments must be verified on the real target first; generated Linux
firmware is not assumed compatible with an arbitrary bare-metal EMU.

```sh
python3 experiments/looppoint-header/run_roi_performance.py \
  --plan /absolute/measurement-root/lu_cb/plan.json \
  --backend /absolute/verified-backend-launch.json \
  --out /absolute/fresh-launch-directory
```

All cases are concurrent by default; `--workers N` explicitly caps concurrency.
Use all workloads concurrently as resources allow. Every case owns its directory;
old logs/receipts are rejected. Launch records are flushed incrementally to
`runs.jsonl`, and the completed index is `runs.json`. Process failures and missing
receipts cannot become a performance PASS. No default cycle/instruction timeout is
introduced; provide target limits explicitly in the shared argv if needed.

## Audit and compare

The importer requires each case's return code, backend contract and path/hash
pairs for command JSON, explicit environment JSON, stdout, stderr and the original
v3 receipt. It checks the planned LP_REGION_CONFIG, image/backend arguments,
positive elapsed cycles, unchanged S/E, hart snapshot subtraction and global
instruction sums. All planned representatives/repetitions must be present, and
receipt paths must be unique. It rejects artifact changes and mixed target configs.
This is provenance/measurement consistency; a supplied JSON field alone does not
prove benchmark correctness, target compatibility or representative equivalence.

```sh
python3 experiments/looppoint-header/roi_performance.py evaluate \
  --plan /absolute/measurement-root/lu_cb/plan.json \
  --runs /absolute/launch-directory/runs.json \
  --out /absolute/fresh-comparison.json
```

Optionally supply all three explicit `--selection-limit-percent`,
`--restore-limit-percent`, `--combined-limit-percent` values. No default acceptance
limit was approved. `FAIL`/`BLOCKED` exit 2; invalid evidence raises an error.
The output does not overwrite an old comparison.

## Tests

```sh
python3 -m unittest discover -s experiments/looppoint-header/tests \
  -p 'test*roi_performance.py' -v
python3 -m unittest discover -s experiments/looppoint-header/tests \
  -p test_qemu_roi_compare.py -v
```

Synthetic subprocess/receipt fixtures validate code only. Real observer/Python
interoperability was separately checked by compiling the existing C++
`tests/looppoint-roi/receipt_test.cpp` against `looppoint.cpp`; its two-cycle
stimulus is not a benchmark result. Current target execution remains blocked
until an admitted metrics-enabled dual-core backend is available.

## Pipeline continuation

New `pipeline_resume.py` launches prepare this three-arm suite automatically after
a workload's QEMU replay and effective-work comparison finish. Supplying
`--performance-backend /absolute/verified-backend-launch.json` continues directly
to concurrent target runs and comparison. Omitting it still prepares all cases
and records `BLOCKED_TARGET_BACKEND`, rather than stopping with no measurement
specification. This source update does not change an already running Python
controller; the current eleven ready workloads were prepared separately under
`20261128-roi-performance-v1`.

# ROI performance validation using boundary measurements

The user approved reusing ROIperf's measurement idea without reproducing its
implementation. Extend the existing RISC-V W/S/E workflow. Scripts generate the
cases and calculate errors; AI reviews evidence only.

Three experiment arms use the same target, image, input, hart count and v3
retirement-group semantics:

1. `full_roi`: boot the original image and measure ROI start to ROI end.
2. `in_place`: boot the original image, run naturally to a representative S, and
   measure S to E. Until a multi-window observer exists, each interval is an
   independent full-prefix execution, not a claim of one shared execution.
3. `checkpoint`: restore the representative W, warm to the unchanged S, measure
   to the unchanged E. Each representative retains its own case even with shared W.

For each arm use at least three independent repetitions. Shared elapsed cycles
are end_cycle minus measurement_start_cycle, never the sum of per-hart cycles.
Do not filter kernel or synchronization time. Warmup is excluded from measured
cycles and reported separately. Convert cycles to seconds only with a declared,
identical target frequency; host wall time is not target runtime.

Existing cluster multipliers remain fixed. Report selection error
sum(m * mean(in_place cycles))/mean(full ROI cycles)-1; restore error for each
representative mean(checkpoint cycles)/mean(in_place cycles)-1; weighted restore
delta sum(m*mean(checkpoint cycles))/sum(m*mean(in_place cycles))-1; and total
error sum(m*mean(checkpoint cycles))/mean(full ROI cycles)-1. Report signed and
absolute percentages and min/max/CV across repetitions, to reveal cancellation.
Use no default acceptance percentage: report MEASURED unless explicit selection,
restore and total thresholds are supplied. Numeric benchmark correctness remains
separate. Statistical equivalence is not proved by a small mean error.

Freeze hashes of source metadata, canonical profile/identity, image, ELF, maps,
checkpoint, marker sidecar and emitted configs. An imported target run must bind
its real command, environment (LP_REGION_CONFIG), config, image, backend files,
preflight report, logs, exit status and original v3 receipt. Verify these files and
the receipt's interval/markers/positive shared cycles and hart snapshot sums.
Reject missing representatives/repetitions, duplicate case records, reused
receipt paths, changed artifacts and mixed target contracts. Missing runs produce
BLOCKED with missing case IDs, never zero-valued cycles or PASS. A backend contract
must name CPU/cache/memory configuration via a hashed target config and bind
EMU/NEMU executables. Contract checking is evidence consistency, not a substitute
for the common XiangShan admission/preflight or a benchmark output oracle.

Prepare a fresh result root from the current eleven QEMU-ready workloads. Produce
v3 configs and an empty run index; preserve the running QEMU batch. No compatible
metrics-enabled executable has been established, so do not launch an inferred
backend or invent cycle results. The result is a runnable measurement specification
and a tested importer/comparator, with actual target execution still blocked.

The implementation also provides `run_roi_performance.py`: explicit shared argv,
restore-only extra args, common admission verification before dispatch, all-ready
concurrency, unique case directories and an incrementally flushed run journal.
The pipeline calls it automatically after QEMU checks when an explicit admitted
backend descriptor is supplied; otherwise it prepares an honest blocked suite.

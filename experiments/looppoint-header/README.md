# Loop header pilot

Standalone weighted frontend snapshot with `boundary-mode=loop-header` and a
required `loop-headers=...` file. Existing selected/gem5-backedge binaries and
running experiments remain unchanged. Historical derivation: frontend/provenance.json; current source identity is the Git commit.
The shared core lives in `include/checkpoint/looppoint-core.h`; the frontend-local
header only forwards to it. The legacy plugin remains in `contrib/plugins/looppoint.c`.

1. The historical pilot used `header_maps.py --source <previous-map-directory>`
   and therefore required earlier maps. The newer deterministic map workflow below
   no longer has that dependency: it reads the profiling ELF and discovers
   natural-loop headers directly. Calls are modeled intraprocedurally; unresolved
   indirect control flow is explicitly reported, not guessed.
2. Compile frontend/looppoint.c with GLib, zlib, QEMU plugin headers.
3. `run_pilot.py --root <fresh-experiment-root> --plugin <new-so>` profiles Ocean-CP
   with the same binary, input, two harts, ROI, privilege check and sync ranges.
4. Audit every internal boundary against the header map and emitted header events;
   retain plain header PC/global occurrence count through clustering and targets.
   The header instruction is excluded from the preceding interval and included in
   the next interval. Start/end ROI fences are not claimed to be loops.
5. Regenerate checkpoints; do not rewrite old branch-marker metadata in place.

Header-based work markers still need multi-thread replay and microarchitecture
validation. Successful header hits do not prove equivalent thread progress or
performance accuracy. Static exclusion symbols are not complete spin detection.

## QEMU replay screening before new EMU launches (2026-11-23)

Normal-exit recovery, endpoint order, work screening, numerical correctness and
performance accuracy are distinct results. `checkpoint_pilot.py` still checks
normal exit only. New runs use this sequence:

```text
checkpoint_pilot -> prepare_wse -> validate_representatives --replay
                 -> validate_representatives (read-only admission) -> run_emu
```

`run_emu.py` rejects missing, stale or failing validation before starting any EMU.
It recomputes order and work observations from hashed raw replay artifacts rather than
trusting the report's own PASS. Work-count/BBV deviations are warning-only; endpoint
order, normal exit, input identity and difftest checks remain mandatory. Checkpoint/sidecar, W/S/E semantics, cluster
metadata, maps, ELF, firmware/input arguments, QEMU, restorer and validation
plugin are bound by identity. Output paths do not change the marker semantics.
Old direct EMU commands and separately archived dispatch scripts bypass this
Python entry; they must not be used to claim newly screened admission. Existing
running jobs and archived receipts are not retroactively changed.

Build `frontend/validate_region.c` as a shared QEMU plugin, using the same
`include/plugins/qemu-plugin.h` and GLib as the profiling frontend:

```bash
gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared -fvisibility=hidden \
  -I<qemu-source>/include/plugins frontend/validate_region.c \
  -o <build-directory>/libvalidate-region.so \
  $(pkg-config --cflags --libs glib-2.0)
```

Read-only default, no simulator process is launched:

```bash
python3 validate_representatives.py --root <library> --workload <name>
```

Only an explicit `--replay` starts restored QEMU. Each representative, including
those sharing a W checkpoint, receives at least two independent replays:

```bash
python3 validate_representatives.py --root <library> --workload <name> \
  --replay --qemu <same-qemu-as-profile> --plugin <libvalidate-region.so> \
  --restorer <matching-restorer> --workers 2 --repetitions 2
```

No host wall timeout. Each restored replay continues to workload normal exit;
S/E observation never forces guest synchronization or changes program state.
The passive plugin counts only user-mode application instructions and applies
the original static exclusion map. It collects `[S,E)` before-instruction
weighted joint BBVs, matching QEMU profiling. This is separate from the EMU
schema-v3 full retirement-group interval. E-before-S remains a hard failure;
missing endpoints or privilege support also fail admission. Missing BB mapping
makes the work diagnostics incomplete and produces a warning.

Default screening limits are an explicit heuristic: relative effective-work
change <=1% and normalized joint BBV L1 distance <=0.05, observed both against
the original representative and between replays, with warning-only outcomes. These limits do NOT establish
semantic task equivalence or a performance-error bound. Per-hart effective and
raw work and full sparse vectors are retained. Thread migration can change the
hart-indexed vectors; a warning does not necessarily mean numerical failure.
Numerical output equivalence and performance accuracy remain NOT_VALIDATED.
Do not loosen thresholds merely to make an unstable workload pass.

`run_all.py` and `continue_batch.py` now require `--validation-plugin`; they
prepare configs and run replay/admission before progressing to the EMU stage.
An existing endpoint-failed or stale validation requires a fresh output root and review,
not overwriting evidence or silently changing S/E.

## Finding candidate boundaries without simulating

```bash
python3 boundary_candidates.py --root <library> --workload radiosity \
  --representative 515 --max-span 4 --output <fresh-candidates.json>
```

The tool searches contiguous existing regions around the requested point and
exports merged intervals whose S/E share one approved natural-loop header with
increasing global counts. Every candidate includes merged BBVs, work and source
region indices. Optional `--allowed-header-file` restricts approved header PCs.
No forced barrier is added and no old multiplier or checkpoint identity is
rewritten. A failed replay also exports such candidates automatically.

Same-PC increasing counts remove independent-PC order inversion if both targets
are reachable; they do not guarantee equivalent dynamic tasks, bounded runtime,
or cross-hardware validity. Candidates stay UNVALIDATED_CANDIDATE and require
new profiling/region definitions, clustering and checkpoint identities before
use. Existing global barrier/task anchors require separate semantic evidence;
the tool never discovers or invents global synchronization.

Offline checks (no QEMU or EMU launch):

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
gcc -std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-variable \
  tests/test_validator_core.c -o <tmp>/test-validator-core \
  $(pkg-config --cflags --libs glib-2.0)
<tmp>/test-validator-core
```

## Effective instruction counts are diagnostic only (2026-11-23)

The QEMU observer now prints `EFFECTIVE_WORK_WARMUP` at S and
`EFFECTIVE_WORK_MEASUREMENT` at E and writes `effective_work_diagnostics` in its
observation JSON. Each phase includes per-hart and total effective instructions,
raw user application counts, excluded counts and phase completeness. Effective
means user privilege + application PC range - explicit sync exclusion map.
QEMU warmup is [W,S), measurement is [S,E), before-instruction callbacks.

Work/BBV mismatches (or missing work diagnostics) produce `work_action=WARN_ONLY`
and never veto endpoint admission. They are not a success claim for task or
performance equivalence. E-before-S, missing endpoints, normal-exit failure,
stale identities and difftest errors still block or fail. A work warning can
still produce candidate suggestions; it never silently replaces S/E.

For a newly prepared library, `prepare_wse.py --effective-diagnostics` adds
optional schema-v3 EMU diagnostic fields, the exact sync-map path, and profile
expected effective totals where W/S/E can be located. Expected warmup is computed
from the actual W origin, including W overrides, rather than nominal
warmup_regions. Unknown expected counts are omitted, not set to zero.
This option requires the rebuilt v3 EMU; use `run_emu.py --emu <new-emu>
--build-manifest <matching-manifest>` after QEMU validation.

EMU diagnostic population uses reference privilege immediately BEFORE stepping
each expanded architectural app instruction; it never assumes that an app
address implies user mode. Measurements follow the existing complete retirement
groups: warmup through S group, measurement (S group,E group]. These differ by
boundary groups from QEMU's [W,S)/[S,E) counts and are labeled in JSON.
Filter map unavailable => UNAVAILABLE/null; privilege unavailable => PARTIAL.
Count differences, missing diagnostic maps and unknown privilege never abort an
otherwise valid measurement. Logging/observer checks do not stop real execution
of synchronization or kernel code. Optional reference-state reads add host-side
overhead; this is separate from simulated CPU cycles.

Published older EMUs and archived receipts have not been modified or backfilled.

## Local source and data dependencies

These experiment drivers target the existing shared-NFS SPLASH-2 setup. They
import `splash2_pipeline.py`, `run_profiles.py`, `cluster_profiles.py`, and
`generate_checkpoints_all.py` from
`/nfs/home/zhengzhongqiang/WorkL3Prefetch/looppoint-experiments/20261118-splash2-riscv-test`.
That directory also supplies source binaries, images, maps and tools. It must
remain available; this directory is not yet a portable standalone distribution.
Existing build directories are ignored but retained because archived profile
identities refer to their plugin binaries. Temporary planning notes are archived
outside this repository under `looppoint-experiments/20261123-source-cleanup`.

## Deterministic static/dynamic mark and filter maps

The map workflow is scripted. `map_rules.json` is the versioned human-reviewed seed catalog; no AI output is read by map generation. See `MAP-WORKFLOW-DESIGN.md` for the algorithm, data schema, and conservative decisions.

Static maps can be generated without any historical map directory. The script locates each profiling ELF under `<source-root>/<workload>/build/rv64/profiling/bin/<workload>`, runs RISC-V `objdump`/`nm`, and discovers natural-loop headers directly from the ELF control-flow graph. `--maps-root` is optional and only supplies historical evidence for comparison; it does not seed generated loopheads. The CFG uses instruction encodings to build intraprocedural edges and dominators; functions with unresolved indirect control flow are recorded as unresolved rather than guessed. Static candidates include all proven natural-loop headers, not only dynamically stable or compute-loop-proven marks.

Static maps for the 14 workload ELFs are generated into a fresh output root (do not reuse a populated root):

```bash
python3 experiments/looppoint-header/run_static_maps.py \
  --source-root /path/to/splash2-riscv-test/source \
  --rules experiments/looppoint-header/map_rules.json \
  --output-root /path/to/fresh/static-map-output
python3 experiments/looppoint-header/verify_static_batch.py \
  --root /path/to/fresh/static-map-output \
  --output /path/to/fresh/static-map-output/batch-verification.json
```

This writes per-workload `static-mark-map.json`, `static-filter-candidates.json`,
`static-filter-ranges.tsv`, unresolved evidence, discovered-loophead provenance,
and ELF/rules/source hashes. The binary, matching source tree, and maintained
synchronization semantic rules are the inputs; prior loophead maps are not required.
Static filter candidates come from exact configured runtime symbol rules,
DWARF-mapped source operation patterns restricted by an enclosing protocol
context, and legacy ranges retained as KEEP/unverified evidence. The static
range file is a candidate input, not a final semantic proof.

Run the plugin build corresponding to the current worktree, then two or more
independent profiles in **unfiltered audit mode** to measure candidate coverage
without letting candidate ranges change the observed work. For example:

```bash
python3 experiments/looppoint-header/run_map_audit_profile.py \
  --workload radix --static-root /path/to/static-map-output \
  --maps-root /path/to/frozen/full/maps \
  --qemu /path/to/qemu-system-riscv64 --plugin /path/to/liblooppoint-map-audit.so \
  --firmware /path/to/radix/firmware.bin \
  --output /path/to/fresh/dynamic/radix/rep-000 \
  --tcg single --filter-mode audit_unfiltered
```

Use a distinct output directory for `rep-001`, etc. Normalize the plugin's
pre-execution instruction-callback sidecars, audit static candidates and fixed
mark events, and finalize the binary map:

```bash
python3 experiments/looppoint-header/summarize_dynamic_profile.py \
  --run-id rep-000 --binary /path/to/radix --pc-audit /path/to/rep-000/profile/instruction-pcs.jsonl \
  --regions /path/to/rep-000/profile/looppoint-regions.jsonl \
  --loops /path/to/rep-000/profile/looppoint-loops.jsonl \
  --barriers /path/to/rep-000/profile/looppoint-barriers.jsonl \
  --static-mark-events /path/to/rep-000/profile/mark-events.jsonl \
  --active-filter-map /path/to/rep-000/runtime-map/sync-ranges.tsv \
  --filter-mode audit_unfiltered --tile-work 1000000 --output /path/to/rep-000/dynamic-profile.json
python3 experiments/looppoint-header/audit_dynamic_maps.py \
  --static-filter /path/to/static/radix/static-filter-candidates.json \
  --static-marks /path/to/static/radix/static-mark-map.json \
  --profiles /path/to/rep-000/dynamic-profile.json /path/to/rep-001/dynamic-profile.json \
  --region-length 10000000 --output /path/to/dynamic/radix/dynamic-audit.json
python3 experiments/looppoint-header/finalize_maps.py \
  --static-filter /path/to/static/radix/static-filter-candidates.json \
  --dynamic-audit /path/to/dynamic/radix/dynamic-audit.json \
  --static-marks /path/to/static/radix/static-mark-map.json \
  --manifest /path/to/dynamic/radix/final-manifest.json \
  --output-dir /path/to/dynamic/radix/final-map
```

`audit_unfiltered` makes dynamic execution test candidate presence without applying
candidate exclusions. It is the correct mode for checking map coverage; it does
not prove the semantic purity of a candidate. The runtime emits per-region
M/S, U_SYNC, U_KEEP_UNCLASSIFIED, U_OUTSIDE_APP, privilege-unknown, guest callback,
app raw, and app effective totals. QEMU callbacks are not retirement events.

After finalization, `run_map_audit_profile.py --filter-mode apply --filter-map
/path/to/final-map/filter-ranges.tsv` exercises actual FILTER/KEEP behavior. Then
run `verify_map_outputs.py` with static, audit, final-map and optional apply
profile roots. `ai_review_bundle.py` packages hash-bound evidence for read-only
AI review; it does not invoke AI, and its output is not accepted by any
finalizer. Unknown, uncovered and ambiguous entries remain KEEP.

First dynamic validation is intentionally one selected workload before expanding
to 14 runtime workloads. Current implementation status: static analysis was
executed on all 14 frozen map sets; the runtime integration example is Radix.
No claim of zero omissions, complete semantic synchronization recognition,
retired-instruction equivalence, checkpoint correctness, or performance
accuracy follows from these map checks.

## Map workflow implementation snapshot (2026-11-27)

Implemented scripts:

- `static_mark_map.py`: combine hash-matched natural-loop, barrier-return, direct fork, and whole-join-loop-exit evidence. A lone join call is never promoted to team completion.
- `static_filter_map.py`: exact rule-catalog symbol/helper candidates, direct callsite candidates, protocol-context-limited generated-C/DWARF instruction candidates, and legacy exclusions retained as KEEP. The final proposed range file is the normalized union of rule-confirmed ranges only.
- `run_static_maps.py` / `verify_static_batch.py`: fresh-root 14-workload static batch and independent ELF/instruction-boundary verification.
- `run_map_audit_profile.py`: fresh QEMU profile in `audit_unfiltered` mode (candidate ranges are not applied) or `apply` mode (provided final filter map is used).
- `summarize_dynamic_profile.py` / `audit_dynamic_maps.py`: dynamic PC/privilege and category records, mark events, static-candidate coverage, map-external executed backedges, and fixed mark classification.
- `finalize_maps.py` / `verify_map_outputs.py`: deterministic binary FILTER/KEEP map, unresolved evidence, final apply-profile/accounting verification.
- `ai_review_bundle.py`: hash-bound JSON/JSONL review package. It does not invoke an AI service; the external/read-only AI review is separate and its output is not consumed by the finalizer.

Observed implementation run:

- Static map batch: all 14 frozen workloads generated and independently checked (PASS).
- Radix: two unfiltered QEMU TCG-single audit runs and one final-map apply run completed with ROI end. The final map contains 104 PC ranges; 1,212 candidate decisions remain KEEP/unresolved.
- Final apply profile: 5 regions. Example per-region record separates M/S guest callback instructions, U_SYNC, U_KEEP_UNCLASSIFIED, U_OUTSIDE_APP and privilege unknown, while separately reconciling APP_RAW and APP_EFFECTIVE.
- Two-run mark summary for Radix: 10 stable sites, 2 unstable sites, 23 unknown sites; 5,735 stable, 5 unstable, 6,693 unknown sampled instances. Fork and whole-team join marks were observed stable. These are QEMU-TCG empirical results, not hardware/EMU or task-equivalence claims.
- AI read-only report: `PASS_WITH_WARNINGS`; warnings include only 1/14 workloads dynamically executed, unresolved filter candidates, compressed loop-event coverage, and instruction-callback-not-retirement semantics.

The implementation is deliberately conservative: an unexecuted static candidate remains KEEP, and a dynamic observation of an unfiltered candidate is coverage evidence, not proof that its semantic label is correct. Do not publish the generated candidate/final maps as complete synchronization truth without reviewing the unresolved set and extending dynamic validation to the remaining workloads.


## SCFG + QEMU DCFG refinement

`SCFG` is the static control-flow graph from the final ELF. `DCFG` adds real
QEMU per-guest-thread control transitions. The graph backend is a QEMU-compatible
implementation; it is not claimed to be Intel's internal DCFG algorithm.

- `scfg.py` exports normalized blocks, calls/returns and unresolved transfers.
- `frontend/dcfg_collect.c` records thread-aware block edges plus targeted empty
  polling entry/read/publication/exit evidence. Uninstrumented vDSO calls are
  distinguished from calls into another admitted ELF function.
- `dcfg_loops.py` overlays observed flow edges without deleting static paths;
  it emits natural-loop bodies/latches/entries/exits/nesting and separate
  multi-entry cycle diagnostics. Graph structure alone leaves loops UNKNOWN.
- `classify_loop_paths.py` applies explicit rules. Two-run peer-publication,
  predicate-change and exit proofs can admit supported empty fixed-address
  waits; ready-on-entry checks are recorded separately. Mixed parent loops
  remain KEEP. Unsupported loops stay UNKNOWN/KEEP. LR/SC failure loops are
  RETRY/KEEP; small live-result computation proofs require compiler contracts.
- `make_loop_maps.py` adds only proven WAIT instruction ranges, preserves base
  context rules, removes filtered loopheads from compute mark candidates, and
  invalidates old mark stability. M/S filtering remains a runtime privilege
  rule. AI output is not accepted as a map/classification input.
- `refine_scfg_maps.py` joins exact binary/build/trace identities and runs the
  deterministic stages. New maps need apply checks and mark reprofiling before
  downstream region/checkpoint reuse.

Example, after two `run_scfg_dcfg.py` unfiltered runs:

```bash
python3 experiments/looppoint-header/refine_scfg_maps.py \
  --root "$RUN_ROOT" --prior-root "$BUILD_ROOT" \
  --workloads cholesky volrend --workers 2
```

This currently supports a conservative polling subset. It does not certify
arbitrary mixed-loop semantics, custom backoff, exceptions or signal unwinding.
Actual waiting instructions still execute; FILTER affects effective-work
counting, not target execution time.

### Batch concurrency for SCFG/DCFG

`run_scfg_dcfg.py` defaults to starting all submitted runs concurrently, including repetitions (14 workloads × 2 runs = 28 workers). `refine_scfg_maps.py` defaults to all submitted workloads. Omit `--workers` for this policy; a positive `--workers N` explicitly caps concurrency. Each launch records total tasks, workers and policy in a scheduling JSON beside its summary. Dependencies and distinct per-task output paths still apply. Existing running batches keep their original worker limit.

### Compiler IR polling analysis

New waiting-loop candidates come from the GCC GIMPLE API via `compiler/poll_ir.cc` and `compiler_ir.py`, with SSA definitions, loop operations and comparisons serialized as JSONL. The active backend does not parse C source. `poll_wait_candidates.py` now requires compiler evidence by default; its earlier source parser is available only with explicit `--legacy-source-parser` for historical comparisons. `compiler_poll_candidates.py` matches exact compiler locations, repeated-load shape and predicates against final ELF SCFG. Ambiguous/unsupported cases remain KEEP.

`compiler_ir.py --prior-root BUILD --output RUN/compiler-ir --workloads ... --plugin-include INCLUDE` observationally recompiles the frozen translation units. Executable/data sections, relevant relocations and link symbols must match the existing objects before IR is admitted for that ELF. Debug-only differences are permitted and full old/new object hashes are recorded. Compiler headers must match the cross-GCC version.

The default runtime stage/plugin are `dcfg-ir` and `libdcfg-ir.so`. This collector adds change-compressed POLL_TEST branch operands and actual next PC. Classification checks actual target invariance within each wait episode, constant-target agreement, peer publication and the correct exit. It rederives candidates from hash-bound compiler/ELF inputs. The runtime counting policy still executes all instructions. Changed filters require fresh mark and region validation.

If the filtered ROI has only one region, `single_region_cluster.py` preserves that region as the sole full-weight representative. This handles the one-vector SimPoint case without moving boundaries or claiming sampling speedup.

### Independent dynamic loop audit

`dynamic_loop_audit.py` independently inventories all observed SCFG/DCFG loops, including statically rejected polling candidates. It retains compiler conclusions, counts entries/backedges and exclusive block work, and attributes repeated-run residual differences without double-counting nested children. Static eligibility never controls which loops are audited. New collectors export exact per-thread block instruction callback counts. Historical visit-weighted estimates require `--allow-visit-proxy` and remain visibly proxies. Complete post-apply global BBVs provide exact filtered whole-ROI comparisons.

The audit distinguishes capture completion, semantic coverage and material unexplained variation. A variable UNKNOWN loop becomes `REQUIRES_DYNAMIC_REVIEW/KEEP`; constant-count UNKNOWN is still unvalidated; variation never directly grants FILTER. Map refinement now writes `dynamic-loop-audit.json`, links its status/hash in the map manifest and emits `probe-request.json`. High-review findings prevent claims of semantic completeness even if QEMU exits normally.

`run_scfg_dcfg.py --probe-request REQUEST --workloads NAME --qemu PATH` performs independent targeted diagnostics for the requested loops even when absent from static polling maps. Capture includes loop enter/exit, changing memory address/value observations, external publications, local stores and all supported RISC-V conditional branch operands/next PCs. `dynamic_loop_probe.py` validates bounded capture and leaves decisions KEEP. The diagnostic module is separate from the wait-filter admission rules. The current boundary-selection algorithm is unchanged.

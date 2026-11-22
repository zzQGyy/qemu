# Loop header pilot

Standalone weighted frontend snapshot with `boundary-mode=loop-header` and a
required `loop-headers=...` file. Existing selected/gem5-backedge binaries and
running experiments remain unchanged. Historical derivation: frontend/provenance.json; current source identity is the Git commit.
The shared core lives in `include/checkpoint/looppoint-core.h`; the frontend-local
header only forwards to it. The legacy plugin remains in `contrib/plugins/looppoint.c`.

1. `header_maps.py --source <previous-map-directory> --output <fresh-map-directory>`
   builds an application intraprocedural static CFG, rejects unknown indirect
   jumps, finds dominance-defined natural loops, and emits header PC evidence.
   Calls are assumed to return; indirect call effects are not analyzed. This
   neither replicates Pin DCFG nor discovers all possible application spin code.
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

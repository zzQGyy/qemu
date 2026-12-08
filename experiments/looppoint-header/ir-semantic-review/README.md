# IR semantic evidence review

This package contains the read-only GCC GIMPLE exporter and conservative
semantic evidence rules used for the 2026-12-05 review of 1,740 previously
unclassified IR backedge records across 14 SPLASH-2 workloads.

The review reported: 1,241 compute/data-work evidence, 18 synchronization-wait
candidates, 93 mixed, 25 synchronization management, 113 program/IO, 108 data
traversal/search, 1 local non-progress, and 141 unresolved. These are static
review categories, **not** dynamic WAIT proofs or FILTER authorization. The
review did not modify production maps. The 14-workload evidence corpus and
compiler outputs are deliberately not checked into this QEMU repository; they
were generated in the local `looppoint-experiments` workspace and contain
build- and machine-specific paths.

## Contents

- `full_ir.cc`: observational GCC plugin exporting function CFG, GIMPLE,
  SSA uses/defs, calls, memory effects, source locations, and branch edges.
- `semantics.py`: conservative SSA result-flow, call-contract, polling-candidate,
  and traversal evidence helpers.
- `collect.py`, `analyze.py`: local-workspace collection/classification runners.
  They refer to the original experiment evidence layout and should be treated
  as workspace-bound drivers, not as a generic CLI for arbitrary projects.
- `test_semantics.py`, `test_exporter.py`, `fixture.c`: unit and real-GCC
  object-equivalence integration checks.

## Run the portable unit/integration tests

Set `LOOPPOINT_GCC_PLUGIN_INCLUDE` to plugin headers matching the installed
RISC-V GCC 13 compiler:

```bash
LOOPPOINT_GCC_PLUGIN_INCLUDE=/path/to/gcc/plugin/include \
  python3 -m unittest discover -s experiments/looppoint-header/ir-semantic-review \
  -p 'test_*.py' -v
```

The exporter integration test also uses `compiler_ir.allocated_sections` from
the parent `experiments/looppoint-header` directory. It compares the original
and observed object sections and verifies that the fixture's observable
behavior is unchanged. It builds the plugin into a temporary directory, so
the checked-in tree does not need a prebuilt `.so` artifact.

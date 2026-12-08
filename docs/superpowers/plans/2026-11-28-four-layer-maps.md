# Four-layer LoopPoint maps implementation plan

**Goal:** Rebuild script-generated filter/mark maps from source, compiler, final ELF and real QEMU evidence; regenerate and restore all checkpoints for 14 workloads.

**Architecture:** Source contracts and compiler artifacts join to final ELF/CFG; runtime operation evidence is independent of filter decisions. Unknown paths remain KEEP, and capability gates state their actual scope.

**Tech stack:** Python unittest, GCC 13 GIMPLE/RTL, RISC-V ELF/objdump, QEMU plugin C, SimPoint.

- [x] Preserve diagnosis, stop obsolete tasks and delete scoped old profile/cluster/checkpoint outputs.
- [ ] Regression tests for tail closure, compute protection, missing evidence and mark/loop lineage.
- [ ] Source/compile manifests and operation/loop records without historical seeds.
- [ ] Static helper analysis and dynamic operation events.
- [ ] Separate semantics, execution coverage, missing evidence and apply-accounting gates.
- [ ] Correct semantic mark predicates and configured ±3% selection.
- [ ] Run two unfiltered profiles and apply checks for all14 in parallel; review evidence.
- [ ] Regenerate region vectors, clusters, checkpoints and QEMU restores under durable NFS.
- [ ] Verify all identities/receipts and distinguish unavailable numeric oracles.

# QEMU dual-hart GCPT functional restore test

This test runs one shared-memory S-mode program on two harts. Hart 0 owns a
lock while hart 1 spins on it. Two explicit marker checkpoints are generated
in one run, at owner-loop occurrence 100 and 1000. Each image is inspected and
restored using the official dual-core LibCheckpoint restorer. The guest must
finish the owner loop, release the lock, let hart 1 acquire it, preserve distinct
register canaries, and produce the same shared result as the complete execution.
A negative control corrupts hart 1's saved `s2`; the restored guest must fail.
This test does not evaluate representative selection, W/S/E tracking, cache
warmup, timing accuracy, Linux/futex/device coverage, or XiangShan EMU restore.

## Restorer for this QEMU machine

Use an isolated LibCheckpoint checkout. The tested source revision is
`1d8905cc2803c242ef257569128c2e68bf4272aa`, with its pinned nanopb submodule.
The QEMU NEMU machine uses UART `0x310b0000`; the restorer's default UART differs.
Only build configuration is changed, not the restorer source or EMU.

```bash
git submodule update --init
./configure --mode=dual_core
cat >> CONFIG.mk <<'CONFIG'
CFLAGS += -DCONFIG_SERIAL_PORT=0x310b0000
LDFLAGS += -static -no-pie -Wl,--build-id=none
CONFIG
# Use a Python environment with protobuf and protoc available.
PATH=/usr/bin:/bin make src/checkpoint.pb.c CROSS_COMPILE=riscv64-linux-gnu-
PATH=/usr/bin:/bin make -j8 CROSS_COMPILE=riscv64-linux-gnu-
python3 - <<'PY'
from pathlib import Path
image = Path('build/gcpt.bin').read_bytes()
size = int.from_bytes(image[4:8], 'little')
assert 0 < size <= 1024 * 1024
Path('build/restorer-prefix.bin').write_bytes(image[:size])
PY
```

The prefix length is read from the official restorer header; the default payload
section is not needed when restoring. Generation and restore use the same CPU
configuration (`rv64,v=false,h=false,smstateen=true`). Smstateen is required by
this restorer's CSR restore list. The fixture has fixed hart placement and no
Linux kernel. It grants `mcounteren` before entering S-mode and exercises
`rdtime`, provided by the NEMU machine's ACLINT MTIMER. LoopPoint checkpoint
coordination currently requires MTTCG;
`-accel tcg,thread=single` is rejected to avoid a waiting-barrier deadlock.

## Run

From the QEMU source checkout, select fresh output directories:

```bash
python3 tests/looppoint/run-lock-smoke.py \
  --qemu ../qemu-build-looppoint/qemu-system-riscv64 \
  --restorer ../libcheckpoint-looppoint-validation/build/restorer-prefix.bin \
  --output ../looppoint-experiments/qemu-lock-restore
```

The runner compiles the guest with `riscv64-linux-gnu-gcc`, runs the baseline,
verifies rejection of single-thread TCG, generates two checkpoints, validates
RAM contents and hart registers, restores both, and executes the negative
control. It requires the `zstd` CLI. Each invocation records commands and logs;
`result.json` is written only after all functional assertions pass. This is an
integration-test result, not evidence that a full application has accurate
LoopPoint sampling or that EMU restore passed.

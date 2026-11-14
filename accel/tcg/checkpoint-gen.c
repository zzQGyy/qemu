#include "qemu/osdep.h"
#include "cpu.h"
#include "target/riscv/cpu.h"
#include "tcg/tcg.h"
#include "tcg/tcg-temp-internal.h"
#include "tcg/tcg-op.h"
#include "exec/translator.h"
#include "checkpoint/checkpoint.h"
#include "exec/helper-proto-common.h"
#include <stdio.h>

#define HELPER_H "accel/tcg/checkpoint-helper.h"
#include "exec/helper-info.c.inc"
#undef HELPER_H

extern NEMUState *local_nemu_state;

static void checkpoint_gen_empty_check_cb(void)
{
    TCGv_i32 cpu_index = tcg_temp_ebb_new_i32();
    TCGv_i64 udata = tcg_temp_ebb_new_i64();
    TCGv_i64 pc = tcg_temp_ebb_new_i64();

    tcg_gen_ld_i64(udata, tcg_env, offsetof(CPURISCVState, profiling_insns));
    tcg_gen_ld_i64(pc, tcg_env, offsetof(CPURISCVState, pc));
    tcg_gen_ld_i32(cpu_index, tcg_env,
                   -offsetof(ArchCPU, env) + offsetof(CPUState, cpu_index));

    gen_helper_checkpoint_sync_check(tcg_env, cpu_index, udata, pc);

    tcg_temp_free_i32(cpu_index);
    tcg_temp_free_i64(udata);
    tcg_temp_free_i64(pc);
}

void checkpoint_gen_empty_callback(void)
{
    if (!local_nemu_state ||
        local_nemu_state->nemu_args.checkpoint_mode != LoopPointCheckpointing) {
        checkpoint_gen_empty_check_cb();
    }
}

void checkpoint_gen_looppoint_callback(void)
{
    checkpoint_gen_empty_check_cb();
}

void helper_checkpoint_sync_check(CPURISCVState *env, uint32_t cpu_index,
                                  uint64_t udata, uint64_t pc) {
    if (local_nemu_state &&
        local_nemu_state->nemu_args.checkpoint_mode == LoopPointCheckpointing) {
        looppoint_checkpoint_observe(local_nemu_state, pc, cpu_index, udata);
    } else if (local_nemu_state) {
        try_take_cpt(local_nemu_state, udata, cpu_index, false);
    }
}

/* SPDX-License-Identifier: GPL-2.0-or-later */
/* LoopPoint-compatible QEMU plugin collector for serialized TCG execution. */
#include <glib.h>
#include <qemu-plugin.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include "checkpoint/looppoint-core.h"

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;
typedef struct { uint64_t pc; uint32_t op; unsigned size; } LPInsn;
static qemu_plugin_id_t plugin_id;
static LPState *state;
static GMutex lock;
static GPtrArray *instructions;
static FILE *regions_file;
static char *target_dir, *workload;
static uint64_t interval, app_begin, app_end, marker_begin, marker_end;
static unsigned expected_harts;

static bool parse_u64(const char *s, uint64_t *out)
{
    char *end = NULL;
    unsigned long long v;
    if (!s || !*s || *s == '-') return false;
    v = strtoull(s, &end, 0);
    if (!end || *end) return false;
    *out = (uint64_t)v;
    return true;
}
static void on_marker(LPState *s, const LPMarker *m, void *opaque)
{
    (void)opaque;
    (void)s;
    (void)m;
}
static gint compare_string_ptr(gconstpointer a, gconstpointer b)
{
    return g_strcmp0(*(char * const *)a, *(char * const *)b);
}

static void on_region(LPState *s, const LPMarker *begin,
                      const LPMarker *end, void *opaque)
{
    GHashTableIter iter;
    gpointer key, value;
    uint64_t work[LP_MAX_HARTS];
    memcpy(work, s->region_work, sizeof(work));
    GPtrArray *features = g_ptr_array_new();
    g_hash_table_iter_init(&iter, s->bbv);
    while (g_hash_table_iter_next(&iter, &key, &value)) {
        g_ptr_array_add(features, key);
    }
    g_ptr_array_sort(features, compare_string_ptr);
    fprintf(regions_file,
            "{\"type\":\"region\",\"index\":%" PRIu64 ",\"start\":{\"hart\":%u,\"pc\":\"0x%" PRIx64 "\",\"count\":\"%" PRIu64 "\",\"kind\":\"%s\"},"
            "\"end\":{\"hart\":%u,\"pc\":\"0x%" PRIx64 "\",\"count\":\"%" PRIu64 "\",\"kind\":\"%s\"},"
            "\"work\":[%" PRIu64 ",%" PRIu64 "],\"fingerprint\":\"%" PRIx64 "\",\"bbv\":{",
            s->region_index, begin->hart, begin->pc, begin->count,
            begin->taken_branch ? "taken" : "pc",
            end->hart, end->pc, end->count,
            end->taken_branch ? "taken" : "pc",
            work[0], work[1], s->region_fingerprint);
    for (guint i = 0; i < features->len; i++) {
        const char *feature = g_ptr_array_index(features, i);
        uint64_t *count = g_hash_table_lookup(s->bbv, feature);
        fprintf(regions_file, "%s\"%s\":%" PRIu64,
                i ? "," : "", feature, *count);
    }
    fprintf(regions_file, "},\"global_bbv\":{");
    g_hash_table_iter_init(&iter, s->global_bbv);
    bool global_first = true;
    while (g_hash_table_iter_next(&iter, &key, &value)) {
        const char *feature = key;
        uint64_t *count = value;
        fprintf(regions_file, "%s\"%s\":%" PRIu64,
                global_first ? "" : ",", feature, *count);
        global_first = false;
    }
    fprintf(regions_file, "},\"bb_inst\":{");
    g_hash_table_iter_init(&iter, s->bb_inst);
    bool first_length = true;
    while (g_hash_table_iter_next(&iter, &key, &value)) {
        uint64_t pc = *(uint64_t *)key;
        uint64_t *length = value;
        fprintf(regions_file, "%s\"0x%" PRIx64 "\":%" PRIu64,
                first_length ? "" : ",", pc, *length);
        first_length = false;
    }
    fprintf(regions_file, "}}\n");
    s->region_index++;
    fflush(regions_file); g_ptr_array_free(features, true);
}
static void instruction_exec(unsigned int vcpu, void *udata)
{
    LPInsn *insn = udata;
    if (vcpu >= expected_harts || insn->pc < app_begin || insn->pc >= app_end) return;
    g_mutex_lock(&lock);
    lp_observe(state, vcpu, insn->pc, insn->op, true);
    g_mutex_unlock(&lock);
}
static void tb_translate(struct qemu_plugin_tb *tb, void *userdata)
{
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct qemu_plugin_insn *qi = qemu_plugin_tb_get_insn(tb, i);
        LPInsn *x = g_new0(LPInsn, 1);
        x->pc = qemu_plugin_insn_vaddr(qi);
        x->size = qemu_plugin_insn_size(qi);
        uint8_t bytes[4] = {0};
        if (x->size > sizeof(bytes) ||
            qemu_plugin_insn_data(qi, bytes, x->size) != x->size) {
            g_free(x); continue;
        }
        for (unsigned j = 0; j < x->size; j++) {
            x->op |= (uint32_t)bytes[j] << (j * 8);
        }
        /* MTTCG may translate blocks on both vCPU threads concurrently. */
        g_mutex_lock(&lock);
        g_ptr_array_add(instructions, x);
        qemu_plugin_register_vcpu_insn_exec_cb(qi, instruction_exec,
                                                QEMU_PLUGIN_CB_NO_REGS, x);
        g_mutex_unlock(&lock);
    }
}
static void at_exit(void *userdata)
{
    (void)userdata;
    g_mutex_lock(&lock);
    if (state) {
        lp_finish(state);
        uint64_t total = 0;
        for (unsigned h = 0; h < state->harts; h++) total += state->total_work[h];
        fprintf(stderr, "From plugin, all exec instrs %" PRIu64 "\n", total);
        if (regions_file) {
            fprintf(regions_file,
                    "{\"type\":\"complete\",\"regions\":%" PRIu64
                    ",\"work\":%" PRIu64 "}\n",
                    state->region_index, total);
        }
    }
    if (regions_file) { fclose(regions_file); regions_file = NULL; }
    g_mutex_unlock(&lock);
    if (state) { lp_free(state); state = NULL; }
    if (instructions) { g_ptr_array_free(instructions, true); instructions = NULL; }
    g_mutex_clear(&lock);
}
QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                            const qemu_info_t *info,
                                            int argc, char **argv)
{
    uint64_t harts = info->system.max_vcpus;
    const uint64_t qemu_harts = info->system.max_vcpus;
    target_dir = NULL; workload = NULL;
    GPtrArray *exclude_ranges = g_ptr_array_new_with_free_func(g_free);
    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) kv = g_strsplit(argv[i], "=", 2);
        uint64_t n;
        if (!kv[0] || !kv[1]) { g_ptr_array_free(exclude_ranges, TRUE); return -1; }
        if (!strcmp(kv[0], "target")) target_dir = g_strdup(kv[1]);
        else if (!strcmp(kv[0], "workload")) workload = g_strdup(kv[1]);
        else if (!strcmp(kv[0], "interval") && parse_u64(kv[1], &interval)) {}
        else if (!strcmp(kv[0], "app-begin") && parse_u64(kv[1], &app_begin)) {}
        else if (!strcmp(kv[0], "app-end") && parse_u64(kv[1], &app_end)) {}
        else if (!strcmp(kv[0], "marker-begin") && parse_u64(kv[1], &marker_begin)) {}
        else if (!strcmp(kv[0], "marker-end") && parse_u64(kv[1], &marker_end)) {}
        else if (!strcmp(kv[0], "harts") && parse_u64(kv[1], &harts)) {}
        else if (!strcmp(kv[0], "exclude")) g_ptr_array_add(exclude_ranges, g_strdup(kv[1]));
        else { fprintf(stderr, "looppoint: invalid plugin argument %s\n", kv[0]); g_ptr_array_free(exclude_ranges, TRUE); return -1; }
        (void)n;
    }
    expected_harts = harts;
    if (!target_dir || !workload || !interval || !app_begin || app_end <= app_begin ||
        !marker_begin || marker_end <= marker_begin || harts != 2 ||
        qemu_harts != harts || !info->system_emulation ||
        !g_str_has_prefix(info->target_name, "riscv")) {
        fprintf(stderr, "looppoint: require system RISC-V, two harts, target/workload, interval and valid app/marker ranges\n"); return -1;
    }
    if (g_mkdir_with_parents(target_dir, 0775)) return -1;
    char *p = g_build_filename(target_dir, "looppoint-regions.jsonl", NULL);
    regions_file = fopen(p, "w"); g_free(p);
    if (!regions_file) return -1;
    expected_harts = harts;
    state = lp_new(harts, interval, app_begin, app_end, marker_begin, marker_end,
                   on_marker, on_region, NULL);
    for (guint i = 0; i < exclude_ranges->len; i++) {
        char *range = g_ptr_array_index(exclude_ranges, i);
        char *sep = strchr(range, ':'); uint64_t begin, end;
        if (!sep) { fprintf(stderr, "looppoint: exclude must be BEGIN:END\n"); return -1; }
        *sep++ = 0;
        if (!parse_u64(range, &begin) || !parse_u64(sep, &end) || end <= begin ||
            begin < app_begin || end > app_end) {
            fprintf(stderr, "looppoint: invalid excluded address range\n"); return -1;
        }
        lp_exclude(state, begin, end);
    }
    g_ptr_array_free(exclude_ranges, TRUE);
    instructions = g_ptr_array_new_with_free_func(g_free);
    g_mutex_init(&lock);
    plugin_id = id;
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_translate, NULL);
    qemu_plugin_register_atexit_cb(id, at_exit, NULL);
    fprintf(regions_file,
            "{\"type\":\"profile\",\"workload\":\"%s\",\"harts\":%u,\"interval\":%" PRIu64 ",\"app_begin\":\"0x%" PRIx64 "\",\"app_end\":\"0x%" PRIx64 "\",\"marker_begin\":\"0x%" PRIx64 "\",\"marker_end\":\"0x%" PRIx64 "\"}\n",
            workload, expected_harts, interval, app_begin, app_end, marker_begin, marker_end);
    fprintf(stderr, "looppoint: enabled workload=%s harts=%u interval=%" PRIu64 " app=[0x%" PRIx64 ",0x%" PRIx64 ") markers=[0x%" PRIx64 ",0x%" PRIx64 ")\n",
            workload, expected_harts, interval, app_begin, app_end, marker_begin, marker_end);
    return 0;
}

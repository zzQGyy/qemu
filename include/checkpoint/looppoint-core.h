/* SPDX-License-Identifier: GPL-2.0-or-later
 * Serialized, pre-instruction RV64 region accounting. No QEMU dependencies.
 * Intervals are [start marker, end marker). Counts name the next occurrence.
 */
#ifndef LOOPPOINT_CORE_H
#define LOOPPOINT_CORE_H
#include <glib.h>
#include <errno.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <string.h>
#define LP_MAX_HARTS 8

typedef struct { unsigned hart; uint64_t pc, count; bool taken_branch; } LPMarker;
typedef struct {
    LPMarker marker;
    uint64_t target;
    bool valid, marker_eligible;
} LPBranchTracker;
typedef struct {
    unsigned region_id;
    uint64_t pc, count;
    bool require_taken_branch;
} LPTarget;
typedef enum { LP_TARGET_WAIT, LP_TARGET_HIT, LP_TARGET_MISSED } LPTargetMatch;
typedef struct LPState LPState;
typedef void (*LPMarkerFn)(LPState *, const LPMarker *, void *);
typedef void (*LPRegionFn)(LPState *, const LPMarker *, const LPMarker *, void *);
struct LPState {
    unsigned harts;
    uint64_t interval, begin, end, marker_begin, marker_end;
    uint64_t total_work[LP_MAX_HARTS], region_work[LP_MAX_HARTS];
    uint64_t bb_start[LP_MAX_HARTS], bb_size[LP_MAX_HARTS];
    uint64_t fingerprint, start_fingerprint, region_fingerprint;
    LPMarker last_marker;
    LPBranchTracker branches[LP_MAX_HARTS];
    uint64_t start_work[LP_MAX_HARTS];
    GHashTable *counts, *bbv, *global_bbv, *bb_inst, *bbids;
    uint64_t next_bbid, region_index;
    GArray *excluded;
    LPMarker start;
    bool have_start;
    LPMarkerFn on_marker;
    LPRegionFn on_region;
    void *opaque;
};
typedef struct { uint64_t begin, end; } LPRange;

static inline LPTargetMatch lp_target_match(const LPTarget *target,
                                            uint64_t pc, uint64_t count)
{
    if (!target || pc != target->pc || count < target->count) {
        return LP_TARGET_WAIT;
    }
    return count == target->count ? LP_TARGET_HIT : LP_TARGET_MISSED;
}

static inline bool lp_parse_target_line(const char *line, LPTarget *target)
{
    g_auto(GStrv) raw = NULL;
    const char *fields[4];
    unsigned n = 0;
    char *end = NULL;
    unsigned long long value;

    if (!line || !target) {
        return false;
    }
    raw = g_strsplit_set(line, "\t ,", -1);
    for (unsigned i = 0; raw[i]; i++) {
        if (!raw[i][0]) {
            continue;
        }
        if (n == G_N_ELEMENTS(fields)) {
            return false;
        }
        fields[n++] = raw[i];
    }
    if (n != 3 && n != 4) {
        return false;
    }

    for (unsigned i = 0; i < 3; i++) {
        if (!fields[i][0] || fields[i][0] == '-') {
            return false;
        }
        errno = 0;
        value = g_ascii_strtoull(fields[i], &end, i == 1 ? 0 : 10);
        if (errno == ERANGE || !end || *end) {
            return false;
        }
        switch (i) {
        case 0:
            if (value > G_MAXUINT) return false;
            target->region_id = value;
            break;
        case 1:
            target->pc = value;
            break;
        case 2:
            if (!value) return false;
            target->count = value;
            break;
        }
    }
    target->require_taken_branch = false;
    if (n == 4) {
        if (!strcmp(fields[3], "taken")) {
            target->require_taken_branch = true;
        } else if (strcmp(fields[3], "pc")) {
            return false;
        }
    }
    return true;
}

static inline bool lp_control(uint32_t op)
{
    if ((op & 3) == 3) {
        unsigned opcode = op & 0x7f;
        return opcode == 0x63 || opcode == 0x6f || opcode == 0x67 || opcode == 0x73;
    }
    unsigned f = op >> 13, q = op & 3;
    return (q == 1 && (f == 5 || f == 6 || f == 7)) ||
           (q == 2 && f == 4 && ((op >> 7) & 31) && !(op & 0x7c));
}
static inline bool lp_backward(uint32_t op)
{
    if ((op & 3) == 3) {
        return ((op & 0x7f) == 0x63 || (op & 0x7f) == 0x6f) && (op >> 31);
    }
    unsigned f = (op >> 13) & 7;
    return (op & 3) == 1 && (f == 5 || f == 6 || f == 7) && (op & 0x1000);
}
static inline uint64_t lp_count(LPState *s, uint64_t pc)
{
    uint64_t *v = g_hash_table_lookup(s->counts, &pc);
    return v ? *v : 0;
}
static inline void lp_add(GHashTable *t, const char *key, uint64_t n)
{
    uint64_t *v = g_hash_table_lookup(t, key);
    if (v) { *v += n; } else {
        v = g_new(uint64_t, 1); *v = n;
        g_hash_table_insert(t, g_strdup(key), v);
    }
}
static inline void lp_flush(LPState *s, unsigned hart, uint64_t end_pc)
{
    if (s->bb_size[hart]) {
        char local_key[64], global_key[32];
        uint64_t *length = g_new(uint64_t, 1);
        g_snprintf(local_key, sizeof(local_key), "hart%u:0x%" PRIx64,
                   hart, end_pc);
        g_snprintf(global_key, sizeof(global_key), "0x%" PRIx64, end_pc);
        lp_add(s->bbv, local_key, 1);
        lp_add(s->global_bbv, global_key, 1);
        *length = s->bb_size[hart];
        if (!g_hash_table_contains(s->bb_inst, &end_pc)) {
            uint64_t *key = g_new(uint64_t, 1);
            *key = end_pc;
            g_hash_table_insert(s->bb_inst, key, length);
        } else {
            g_free(length);
        }
        s->bb_size[hart] = 0;
    }
}
static inline void lp_exclude(LPState *s, uint64_t begin, uint64_t end)
{
    LPRange r = {begin, end};
    g_array_append_val(s->excluded, r);
}
static inline LPState *lp_new(unsigned harts, uint64_t interval,
                              uint64_t begin, uint64_t end,
                              uint64_t marker_begin, uint64_t marker_end,
                              LPMarkerFn mf, LPRegionFn rf, void *opaque)
{
    g_assert(harts > 0 && harts <= LP_MAX_HARTS && interval > 0);
    LPState *s = g_new0(LPState, 1);
    s->harts = harts; s->interval = interval;
    s->begin = begin; s->end = end;
    s->marker_begin = marker_begin; s->marker_end = marker_end;
    s->on_marker = mf; s->on_region = rf; s->opaque = opaque;
    s->counts = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, g_free);
    s->bbv = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    s->global_bbv = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    s->bb_inst = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, g_free);
    s->excluded = g_array_new(false, false, sizeof(LPRange));
    s->fingerprint = UINT64_C(14695981039346656037);
    return s;
}
static inline void lp_close(LPState *s, LPMarker end)
{
    uint64_t n = 0;
    for (unsigned h = 0; h < s->harts; h++) n += s->region_work[h];
    if (n && s->on_region) { s->on_region(s, &s->start, &end, s->opaque); }
    memset(s->region_work, 0, sizeof(s->region_work));
    g_hash_table_remove_all(s->bbv);
    g_hash_table_remove_all(s->global_bbv);
    s->start = end;
    s->start_fingerprint = s->fingerprint;
    s->region_fingerprint = UINT64_C(14695981039346656037);
    memcpy(s->start_work, s->total_work, sizeof(s->start_work));
}
static inline int64_t lp_sign_extend(uint64_t value, unsigned bits)
{
    uint64_t sign = UINT64_C(1) << (bits - 1);
    return (int64_t)((value ^ sign) - sign);
}
static inline bool lp_loop_target(uint64_t pc, uint32_t op, uint64_t *target)
{
    int64_t imm;
    if ((op & 3) == 3 && (op & 0x7f) == 0x63) {
        uint64_t v = (((uint64_t)op >> 31) << 12) |
                     (((uint64_t)op >> 7 & 1) << 11) |
                     (((uint64_t)op >> 25 & 0x3f) << 5) |
                     (((uint64_t)op >> 8 & 0xf) << 1);
        imm = lp_sign_extend(v, 13);
    } else if ((op & 3) == 3 && (op & 0x7f) == 0x6f) {
        uint64_t v = (((uint64_t)op >> 31) << 20) |
                     (((uint64_t)op >> 12 & 0xff) << 12) |
                     (((uint64_t)op >> 20 & 1) << 11) |
                     (((uint64_t)op >> 21 & 0x3ff) << 1);
        imm = lp_sign_extend(v, 21);
    } else if ((op & 3) == 1 && ((op >> 13) & 7) == 5) {
        uint64_t v = (((uint64_t)op >> 12 & 1) << 11) |
                     (((uint64_t)op >> 11 & 1) << 4) |
                     (((uint64_t)op >> 9 & 3) << 8) |
                     (((uint64_t)op >> 8 & 1) << 10) |
                     (((uint64_t)op >> 7 & 1) << 6) |
                     (((uint64_t)op >> 6 & 1) << 7) |
                     (((uint64_t)op >> 3 & 7) << 1) |
                     (((uint64_t)op >> 2 & 1) << 5);
        imm = lp_sign_extend(v, 12);
    } else if ((op & 3) == 1 &&
               (((op >> 13) & 7) == 6 || ((op >> 13) & 7) == 7)) {
        uint64_t v = (((uint64_t)op >> 12 & 1) << 8) |
                     (((uint64_t)op >> 10 & 3) << 3) |
                     (((uint64_t)op >> 5 & 3) << 6) |
                     (((uint64_t)op >> 3 & 3) << 1) |
                     (((uint64_t)op >> 2 & 1) << 5);
        imm = lp_sign_extend(v, 9);
    } else {
        return false;
    }
    if (imm >= 0 || (uint64_t)(-imm) > pc) return false;
    *target = (uint64_t)((int64_t)pc + imm);
    return true;
}
static inline bool lp_branch_resolve(LPBranchTracker *tracker,
                                     uint64_t next_pc, LPMarker *marker)
{
    bool taken;
    if (!tracker->valid) {
        return false;
    }
    taken = next_pc == tracker->target;
    if (taken && marker) {
        *marker = tracker->marker;
        marker->taken_branch = true;
    }
    tracker->valid = false;
    return taken;
}
static inline bool lp_branch_arm(LPBranchTracker *tracker, unsigned hart,
                                 uint64_t pc, uint64_t count, uint32_t op,
                                 bool marker_eligible)
{
    uint64_t target;
    tracker->valid = lp_loop_target(pc, op, &target);
    tracker->marker_eligible = marker_eligible;
    if (!tracker->valid) {
        return false;
    }
    tracker->marker = (LPMarker){
        .hart = hart, .pc = pc, .count = count, .taken_branch = false,
    };
    tracker->target = target;
    return true;
}
static inline void lp_resolve_branch(LPState *s, unsigned hart,
                                     uint64_t next_pc)
{
    LPMarker marker;
    uint64_t global_work = 0;
    LPBranchTracker *tracker = &s->branches[hart];
    if (!lp_branch_resolve(tracker, next_pc, &marker) ||
        !tracker->marker_eligible) {
        return;
    }
    for (unsigned i = 0; i < s->harts; i++) {
        global_work += s->region_work[i];
    }
    if (s->have_start && global_work >= s->interval) {
        lp_close(s, marker);
    }
    if (s->on_marker) {
        s->on_marker(s, &marker, s->opaque);
    }
}
static inline void lp_observe(LPState *s, unsigned hart, uint64_t pc,
                              uint32_t op, bool user)
{
    g_assert(hart < s->harts);
    lp_resolve_branch(s, hart, pc);
    bool valid = user && pc >= s->begin && pc < s->end;
    for (unsigned i = 0; valid && i < s->excluded->len; i++) {
        LPRange *r = &g_array_index(s->excluded, LPRange, i);
        valid = !(pc >= r->begin && pc < r->end);
    }
    if (!valid) {
        s->bb_size[hart] = 0;
        return;
    }
    LPMarker m = {
        .hart = hart, .pc = pc, .count = lp_count(s, pc) + 1,
        .taken_branch = false,
    };
    s->last_marker = m;
    bool marker_range = pc >= s->marker_begin && pc < s->marker_end;
    if (!s->have_start) {
        s->start = m; s->start_fingerprint = s->fingerprint;
        s->region_fingerprint = UINT64_C(14695981039346656037);
        memcpy(s->start_work, s->total_work, sizeof(s->start_work));
        s->have_start = true;
    }
    if (!s->bb_size[hart]) { s->bb_start[hart] = pc; }
    s->bb_size[hart]++;
    s->region_work[hart]++; s->total_work[hart]++;
    s->fingerprint ^= pc; s->fingerprint *= UINT64_C(1099511628211);
    s->fingerprint ^= op; s->fingerprint *= UINT64_C(1099511628211);
    s->fingerprint ^= hart; s->fingerprint *= UINT64_C(1099511628211);
    s->region_fingerprint ^= pc; s->region_fingerprint *= UINT64_C(1099511628211);
    s->region_fingerprint ^= op; s->region_fingerprint *= UINT64_C(1099511628211);
    s->region_fingerprint ^= hart; s->region_fingerprint *= UINT64_C(1099511628211);
    if (lp_control(op)) {
        lp_flush(s, hart, pc);
    }
    uint64_t *key = g_new(uint64_t, 1), *val = g_new(uint64_t, 1);
    *key = pc; *val = m.count;
    g_hash_table_replace(s->counts, key, val);

    uint64_t global_work = 0;
    for (unsigned h = 0; h < s->harts; h++) {
        global_work += s->region_work[h];
    }
    lp_branch_arm(&s->branches[hart], hart, pc, m.count, op, marker_range);
}
static inline void lp_finish(LPState *s)
{
    uint64_t n = 0;
    for (unsigned h = 0; h < s->harts; h++) n += s->region_work[h];
    if (n && s->have_start) lp_close(s, s->last_marker);
}
static inline void lp_free(LPState *s)
{
    g_hash_table_destroy(s->counts);
    g_hash_table_destroy(s->bbv);
    g_hash_table_destroy(s->global_bbv);
    g_hash_table_destroy(s->bb_inst);
    g_array_free(s->excluded, true); g_free(s);
}
#endif

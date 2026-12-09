/* Exercise the actual collector callbacks, not a rewritten model. */
#include <assert.h>
#include "../frontend/dcfg_collect.c"

static uint64_t test_value;
bool qemu_plugin_mem_is_store(qemu_plugin_meminfo_t info) { return info != 0; }
qemu_plugin_mem_value qemu_plugin_mem_get_value(qemu_plugin_meminfo_t info) {
    (void)info;
    qemu_plugin_mem_value value = {.type = QEMU_PLUGIN_MEM_VALUE_U64};
    value.data.u64 = test_value;
    return value;
}
bool qemu_plugin_read_register(struct qemu_plugin_register *handle, GByteArray *buf) {
    uint64_t value = (uintptr_t)handle==1?0x11:0;g_byte_array_append(buf,(const guint8 *)&value,8);return true;
}
static char *log_text(void) {
    fflush(memory_log);long size=ftell(memory_log);rewind(memory_log);
    char *text=g_malloc0(size+1);assert(fread(text,1,size,memory_log)==(size_t)size);return text;
}
static void setup(void) {
    active=true;memory_log=tmpfile();assert(memory_log);g_mutex_init(&mutex);
    watched=g_hash_table_new_full(g_int64_hash,g_int64_equal,g_free,g_free);
    last_loads=g_hash_table_new_full(load_hash,load_equal,g_free,g_free);
    probe_reads=g_hash_table_new_full(load_hash,load_equal,g_free,g_free);
    probe_stores=g_hash_table_new_full(load_hash,load_equal,g_free,g_free);
    probe_tests=g_hash_table_new_full(load_hash,load_equal,g_free,g_free);
#ifdef LP_BOUNDED_PROBES
    probe_watched=g_hash_table_new_full(g_int64_hash,g_int64_equal,g_free,g_free);
    probe_load_pcs=g_hash_table_new_full(g_int64_hash,g_int64_equal,g_free,NULL);
    probe_test_pcs=g_hash_table_new_full(g_int64_hash,g_int64_equal,g_free,NULL);
    probe_summaries=g_array_new(false,true,sizeof(ProbeSummary));g_array_set_size(probe_summaries,2);
#endif
}
int main(int argc,char **argv) {
    assert(argc==2);setup();Thread thread={.id=0x11,.pc=0x100,.probe=1,.probe_episode=1};current[0]=&thread;
    Insn read={.pc=0x100,.size=4,.probe=1},write={.pc=0x200,.size=4};
    if(!strcmp(argv[1],"isolation")) {
        memory(0,0,0x900,&read);
        thread.pc=write.pc;test_value=1;memory(0,1,0x900,&write);
        thread.id=0x22;test_value=2;memory(0,1,0x900,&write);
        char *text=log_text();assert(strstr(text,"PROBE_READ"));
        assert(!strstr(text,"POLL_WRITE"));assert(strstr(text,"PROBE_WRITE"));
        assert(g_hash_table_size(watched)==0);g_free(text);
    } else if(!strcmp(argv[1],"poll")) {
        read.probe=0;read.poll=1;thread.poll=1;thread.episode=1;
        memory(0,0,0x900,&read);thread.pc=write.pc;test_value=1;memory(0,1,0x900,&write);
        char *text=log_text();assert(strstr(text,"POLL_READ"));assert(strstr(text,"POLL_WRITE"));g_free(text);
    } else if(!strcmp(argv[1],"budget")) {
        probe_limit=2;
        for(unsigned i=0;i<5;i++){test_value=i;memory(0,0,0x900+i*8,&read);}
        unsigned reads=g_hash_table_size(probe_reads),watches=g_hash_table_size(watched);
        for(unsigned i=5;i<105;i++){test_value=i;memory(0,0,0x900+i*8,&read);}
        assert(g_hash_table_size(probe_reads)==reads);assert(g_hash_table_size(watched)==watches);
        assert(probe_events<=probe_limit);assert(probe_dropped>0);
#ifdef LP_BOUNDED_PROBES
    } else if(!strcmp(argv[1],"state")) {
        probe_state_limit=1;memory(0,0,0x900,&read);
        assert(probe_truncated);assert(!strcmp(probe_limit_reason,"state_limit"));
        assert(probe_state_entries==1);assert(g_hash_table_size(probe_reads)==0);
        for(unsigned i=0;i<100;i++)memory(0,0,0x1000+i*8,&read);
        assert(probe_state_entries==1);assert(g_hash_table_size(probe_watched)==1);
    } else if(!strcmp(argv[1],"selection")) {
        probe_load_filter=true;memory(0,0,0x900,&read);
        assert(g_hash_table_size(probe_watched)==0);assert(g_hash_table_size(probe_reads)==0);
        assert(probe_summary(1)->reads==1);
        thread.pc=write.pc;write.probe=1;memory(0,1,0x900,&write);
        assert(probe_summary(1)->stores==1);assert(g_hash_table_size(probe_stores)==0);
        char *text=log_text();assert(!*text);g_free(text);
    } else if(!strcmp(argv[1],"both")) {
        read.poll=1;thread.poll=1;thread.episode=1;memory(0,0,0x900,&read);
        thread.pc=write.pc;thread.id=0x22;test_value=2;memory(0,1,0x900,&write);
        char *text=log_text();assert(strstr(text,"POLL_READ"));assert(strstr(text,"PROBE_READ"));
        assert(strstr(text,"POLL_WRITE"));assert(strstr(text,"PROBE_WRITE"));g_free(text);
    } else if(!strcmp(argv[1],"no-graph")) {
        probe_only=true;instruction_mode=true;
        threads=g_hash_table_new_full(g_int64_hash,g_int64_equal,g_free,g_free);
        edges=g_hash_table_new_full(edge_hash,edge_equal,g_free,g_free);
        instruction_counts=g_hash_table_new_full(visit_hash,visit_equal,g_free,g_free);
        observed_pcs=g_hash_table_new_full(g_int64_hash,g_int64_equal,g_free,NULL);
        probe_pcs=g_hash_table_new_full(g_int64_hash,g_int64_equal,g_free,NULL);
        tp[0]=(struct qemu_plugin_register *)1;priv[0]=(struct qemu_plugin_register *)2;
        regbuf[0]=g_byte_array_new();roi_begin=0x100;
        exec(0,&read);exec(0,&read);exec(0,&write);
        assert(g_hash_table_size(edges)==0);assert(g_hash_table_size(instruction_counts)==0);
        assert(g_hash_table_size(observed_pcs)==0);assert(probe_summary(1)->instructions==2);
        assert(probe_state_entries==1);
#endif
#ifdef LP_PER_LOOP_ADDRESS_CAP
    } else if(!strcmp(argv[1],"address-cap")) {
        probe_address_limit=2;
        for(unsigned i=0;i<102;i++)memory(0,0,0x900+i*8,&read);
        ProbeSummary *s=probe_summary(1);
        assert(s->tracked_addresses==2);assert(s->skipped_address_accesses==100);
        assert(!probe_truncated);assert(g_hash_table_size(probe_watched)==2);
        unsigned states=probe_state_entries;memory(0,0,0x900,&read);
        assert(s->tracked_addresses==2);assert(probe_state_entries==states);
        thread.pc=write.pc;test_value=3;memory(0,1,0x900,&write);
        char *text=log_text();assert(strstr(text,"PROBE_WRITE"));g_free(text);
    } else if(!strcmp(argv[1],"independent-cap")) {
        g_array_set_size(probe_summaries,3);probe_address_limit=1;
        memory(0,0,0x900,&read);memory(0,0,0x908,&read);
        read.probe=2;thread.probe=2;memory(0,0,0x908,&read);memory(0,0,0x910,&read);
        assert(probe_summary(1)->tracked_addresses==1);assert(probe_summary(2)->tracked_addresses==1);
        assert(probe_summary(1)->skipped_address_accesses==1);assert(probe_summary(2)->skipped_address_accesses==1);
        assert(g_hash_table_size(probe_watched)==2);assert(!probe_truncated);
    } else if(!strcmp(argv[1],"shared-address")) {
        g_array_set_size(probe_summaries,3);probe_address_limit=1;
        memory(0,0,0x900,&read);read.probe=2;thread.probe=2;memory(0,0,0x900,&read);
        assert(probe_summary(1)->tracked_addresses==1);assert(probe_summary(2)->tracked_addresses==1);
        assert(g_hash_table_size(probe_watched)==1);assert(g_hash_table_size(probe_reads)==2);
    } else if(!strcmp(argv[1],"thread-shared-cap")) {
        probe_address_limit=1;memory(0,0,0x900,&read);
        thread.id=0x22;memory(0,0,0x900,&read);memory(0,0,0x908,&read);
        assert(probe_summary(1)->tracked_addresses==1);
        assert(probe_summary(1)->skipped_address_accesses==1);
        assert(g_hash_table_size(probe_watched)==1);assert(!probe_truncated);
    } else if(!strcmp(argv[1],"episodes")) {
        probe_address_limit=1;probe_state_limit=100;
        probe_pcs=g_hash_table_new_full(g_int64_hash,g_int64_equal,g_free,NULL);
        regbuf[0]=g_byte_array_new();gpr[0][6]=(struct qemu_plugin_register *)2;
        Insn branch={.pc=0x104,.probe=1,.size=4,.op=0x00031063};
        for(unsigned ep=1;ep<=200;ep++){
            thread.probe_episode=ep;thread.pc=read.pc;memory(0,0,0x900,&read);
            probe_exec(0,&thread,&branch);
        }
        assert(g_hash_table_size(probe_reads)==1);assert(g_hash_table_size(probe_tests)==1);
        assert(probe_summary(1)->tracked_addresses==1);assert(!probe_truncated);
        char *text=log_text();assert(strstr(text,"\"episode\":200"));g_free(text);
#endif
    } else { return 2; }
    return 0;
}

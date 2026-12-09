/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Passive diagnostic state is separate from evidence for polling candidates. */
#define LP_BOUNDED_PROBES 1
static uint64_t probe_events,probe_limit=1000000,probe_dropped;
static uint64_t probe_state_entries,probe_state_limit=16384;
static bool probe_truncated,probe_only,probe_load_filter,probe_test_filter;
static const char *probe_limit_reason="none";
static GHashTable *probe_watched,*probe_load_pcs,*probe_test_pcs;
typedef struct {uint64_t instructions,reads,stores,tests;} ProbeSummary;
static GArray *probe_summaries;

static bool probe_room(void) {
    if(probe_truncated){probe_dropped++;return false;}
    if(probe_events>=probe_limit){
        probe_truncated=true;probe_limit_reason="event_limit";probe_dropped++;return false;
    }
    return true;
}
static bool probe_state_room(void) {
    if(!probe_room())return false;
    if(probe_state_entries>=probe_state_limit){
        probe_truncated=true;probe_limit_reason="state_limit";probe_dropped++;return false;
    }
    probe_state_entries++;return true;
}
static bool probe_budget(void) {
    if(!probe_room())return false;
    probe_events++;return true;
}
static ProbeSummary *probe_summary(unsigned id) {
    return probe_summaries&&id&&id<probe_summaries->len?&g_array_index(probe_summaries,ProbeSummary,id):NULL;
}
static bool probe_selected(GHashTable *table,bool enabled,const Insn *x) {
    return x->probe&&(!enabled||GPOINTER_TO_UINT(g_hash_table_lookup(table,&x->pc))==x->probe);
}
static void probe_event(const char *event,Thread *t,const Insn *x) {
    if(!probe_budget())return;
    fprintf(memory_log,"{\"event\":\"%s\",\"seq\":%"PRIu64",\"thread_id\":\"0x%"PRIx64"\",\"probe_id\":%u,\"episode\":%"PRIu64",\"pc\":\"0x%"PRIx64"\"}\n",event,++sequence,t->id,t->probe,t->probe_episode,x->pc);
}
static void probe_exec(unsigned hart,Thread *t,const Insn *x) {
    ProbeSummary *summary=probe_summary(x->probe);
    if(summary){
        summary->instructions++;
        unsigned left,right,relation;int64_t offset;
        if(probe_selected(probe_test_pcs,probe_test_filter,x)&&
           lp_probe_operands(x->op,x->size,&left,&right,&relation,&offset))summary->tests++;
    }
    if(probe_truncated)return;
    if(t->probe&&t->probe!=x->probe){probe_event("PROBE_EXIT",t,x);t->probe=0;}
    if(x->probe&&t->probe!=x->probe){t->probe=x->probe;t->probe_episode++;probe_event("PROBE_ENTER",t,x);}
    if(!probe_selected(probe_test_pcs,probe_test_filter,x))return;
    unsigned left,right,relation;int64_t offset;
    if(!lp_probe_operands(x->op,x->size,&left,&right,&relation,&offset))return;
    if(!probe_room())return;
    uint64_t lv=0,rv=0;
    if((left&&!read_reg(hart,gpr[hart][left],&lv))||(right&&!read_reg(hart,gpr[hart][right],&rv))){missing_regs++;return;}
    LoadKey key={t->id,x->pc,0,t->probe_episode};LastTest *last=g_hash_table_lookup(probe_tests,&key);
    if(last&&last->left==lv&&last->right==rv)return;
    if(!last){
        if(!probe_state_room())return;
        LoadKey *saved=g_memdup2(&key,sizeof(key));last=g_new0(LastTest,1);g_hash_table_insert(probe_tests,saved,last);
    }
    last->left=lv;last->right=rv;
    if(!probe_budget())return;
    uint64_t next=lp_probe_taken(relation,lv,rv)?x->pc+offset:x->pc+x->size;
    fprintf(memory_log,"{\"event\":\"PROBE_TEST\",\"seq\":%"PRIu64",\"thread_id\":\"0x%"PRIx64"\",\"probe_id\":%u,\"episode\":%"PRIu64",\"pc\":\"0x%"PRIx64"\",\"left_register\":%u,\"right_register\":%u,\"relation\":%u,\"left_value\":\"0x%"PRIx64"\",\"right_value\":\"0x%"PRIx64"\",\"next_pc\":\"0x%"PRIx64"\",\"continues\":%s}\n",++sequence,t->id,x->probe,t->probe_episode,x->pc,left,right,relation,lv,rv,next,GPOINTER_TO_UINT(g_hash_table_lookup(probe_pcs,&next))==x->probe?"true":"false");
}
static void probe_memory(Thread *t,const Insn *x,uint64_t address,uint64_t value,unsigned width,bool store,Publication *unused) {
    (void)unused;
    ProbeSummary *summary=probe_summary(x->probe);
    if(summary){if(store)summary->stores++;else summary->reads++;}
    if(probe_truncated)return;
    Publication *publication=g_hash_table_lookup(probe_watched,&address);
    if(!store&&!probe_selected(probe_load_pcs,probe_load_filter,x))return;
    /* Nonselected stores are summaries only, unless they publish a watched value. */
    if(store&&(!x->probe||(probe_load_filter&&!publication)))return;
    if(!probe_room())return;
    if(!publication&&!store){
        if(!probe_state_room())return;
        uint64_t *saved=g_new(uint64_t,1);*saved=address;
        publication=g_new0(Publication,1);publication->address=address;
        publication->probe_watch=true;g_hash_table_insert(probe_watched,saved,publication);
    }
    GHashTable *table=store?probe_stores:probe_reads;
    LoadKey key={t->id,x->pc,address,t->probe_episode};LastLoad *last=g_hash_table_lookup(table,&key);
    if(last&&last->value==value)return;
    if(!last){
        if(!probe_state_room())return;
        LoadKey *saved=g_memdup2(&key,sizeof(key));last=g_new0(LastLoad,1);g_hash_table_insert(table,saved,last);
    }
    last->value=value;
    if(!probe_budget())return;
    bool matched=publication&&publication->probe_seq&&publication->value==value&&publication->size==width;
    fprintf(memory_log,"{\"event\":\"%s\",\"seq\":%"PRIu64",\"thread_id\":\"0x%"PRIx64"\",\"probe_id\":%u,\"episode\":%"PRIu64",\"pc\":\"0x%"PRIx64"\",\"address\":\"0x%"PRIx64"\",\"value\":\"0x%"PRIx64"\",\"size\":%u,\"writer_seq\":%"PRIu64",\"writer_thread_id\":\"0x%"PRIx64"\",\"writer_pc\":\"0x%"PRIx64"\"}\n",store?"PROBE_STORE":"PROBE_READ",++sequence,t->id,x->probe,t->probe_episode,x->pc,address,value,width,matched?publication->probe_seq:0,matched?publication->thread:0,matched?publication->pc:0);
}
static void probe_publication(Thread *t,const Insn *x,Publication *p) {
    if(!p||!p->probe_watch||!probe_budget())return;
    p->probe_seq=++sequence;
    fprintf(memory_log,"{\"event\":\"PROBE_WRITE\",\"seq\":%"PRIu64",\"thread_id\":\"0x%"PRIx64"\",\"pc\":\"0x%"PRIx64"\",\"address\":\"0x%"PRIx64"\",\"value\":\"0x%"PRIx64"\",\"size\":%u}\n",sequence,t->id,x->pc,p->address,p->value,p->size);
}

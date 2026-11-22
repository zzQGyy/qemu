#define VALIDATION_TEST
#include "../frontend/validate_region.c"
#include <assert.h>
static void reset(void) {
    spc=0x100;epc=0x200;scount=ecount=0;starget=etarget=1;
    app_begin=0x100;app_end=0x400;roi_end=0x300;
    seen_s=seen_e=order_error=measuring=roi_finished=false;n_events=0;unmapped=0;
    memset(warmup_work,0,sizeof(warmup_work));memset(warmup_raw,0,sizeof(warmup_raw));
    memset(work,0,sizeof(work));memset(raw_work,0,sizeof(raw_work));init_vectors();
}
int main(void) {
    Instruction s={0x100,0x100,false},x={0x110,0x100,true},e={0x200,0x200,false},r={0x300,0x300,false};
    reset();observe(0,&e,true);observe(1,&s,true);
    assert(order_error&&seen_s&&seen_e&&!measuring&&work[0]+work[1]==0);
    reset();observe(0,&s,true);observe(1,&x,true);observe(1,&x,false);observe(1,&e,true);
    assert(!order_error&&events[0].kind=='S'&&events[1].kind=='E');
    assert(work[0]==1&&work[1]==0&&raw_work[1]==1);assert(g_hash_table_size(bbv)==1);
    reset();epc=spc;starget=2;etarget=4;
    observe(0,&s,true);observe(1,&s,true);observe(0,&s,true);observe(1,&s,true);
    assert(seen_s&&seen_e&&!order_error&&work[0]+work[1]==2);
    reset();epc=roi_end;observe(0,&s,true);observe(1,&r,true);assert(seen_e&&!order_error);
    reset();observe(0,&s,true);observe(1,&r,true);observe(1,&e,true);assert(!seen_e);
    reset();starget=2;observe(0,&s,true);observe(1,&x,true);observe(1,&x,false);observe(1,&s,true);observe(0,&x,true);observe(0,&e,true);
    assert(warmup_work[0]==1&&warmup_work[1]==0&&warmup_raw[1]==1);
    assert(work[1]==1&&raw_work[0]==1&&work[0]==0);
    puts("PASS: E-before-S rejection, [S,E) counting, exclusion, privilege, same-PC global ordering and ROI fence");
    return 0;
}

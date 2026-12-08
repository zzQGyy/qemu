#include <assert.h>
#include "../frontend/dcfg_transition.h"
int main(void) {
    assert(lp_dcfg_edge_kind(1,0x100,2,0x102,true,false)==6);
    assert(lp_dcfg_edge_kind(1,0x100,4,0x200,false,true)==1);
    assert(lp_dcfg_edge_kind(2,0x200,2,0x104,false,true)==2);
    /* Kernel scheduling does not break the same guest thread's user flow. */
    assert(lp_dcfg_edge_kind(0,0x100,4,0x104,true,false)==0);
    assert(lp_dcfg_edge_kind(0,0x100,4,0x200,true,true)==4);
    assert(lp_dcfg_edge_kind(0,0x100,4,0x200,false,true)==3);
    return 0;
}

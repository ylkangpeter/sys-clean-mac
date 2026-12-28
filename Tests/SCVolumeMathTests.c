#include "../Sources/Analysis/SCVolumeUsageMath.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    SCVolumeByteCounts c;
    assert(SCComputeVolumeByteCounts(4096,10000,3500,3000,&c));
    assert(c.total==40960000&&c.used==26624000&&c.available==12288000&&c.unavailableFree==2048000);
    assert(c.total==c.used+c.available+c.unavailableFree);
    assert(!SCComputeVolumeByteCounts(2,UINT64_MAX,0,0,&c));
    assert(!SCComputeVolumeByteCounts(0,1,0,0,&c));
    assert(!SCComputeVolumeByteCounts(1,0,0,0,&c));
    assert(!SCComputeVolumeByteCounts(1,20,21,20,&c));
    assert(!SCComputeVolumeByteCounts(1,20,20,21,&c));
    assert(!SCComputeVolumeByteCounts(1,20,20,20,NULL));
    assert(SCComputeVolumeByteCounts(1,UINT64_MAX,UINT64_MAX,0,&c));
    assert(c.total==UINT64_MAX&&c.unavailableFree==UINT64_MAX&&c.used==0&&c.available==0);
    for(uint64_t blocks=1;blocks<100;blocks++)
      for(uint64_t free=0;free<=blocks;free++)
        for(uint64_t available=0;available<=free;available++){
          assert(SCComputeVolumeByteCounts(4096,blocks,free,available,&c));
          assert(c.total==c.used+c.available+c.unavailableFree);
          assert(c.used==(blocks-free)*4096);
          assert(c.unavailableFree==(free-available)*4096);
          assert(c.available==available*4096);
        }
    puts("Volume capacity arithmetic: all tests passed");
    return 0;
}

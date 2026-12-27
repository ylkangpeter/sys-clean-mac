#ifndef SC_VOLUME_USAGE_MATH_H
#define SC_VOLUME_USAGE_MATH_H
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint64_t total;
    uint64_t used;
    uint64_t available;
    uint64_t unavailableFree;
} SCVolumeByteCounts;

// Do not conflate filesystem free blocks with blocks available to the caller.
// Reject malformed or overflowing counters rather than guessing capacities.
static inline bool SCComputeVolumeByteCounts(uint64_t blockSize, uint64_t blocks,
    uint64_t freeBlocks, uint64_t availableBlocks, SCVolumeByteCounts *out) {
    if (!out || !blockSize || !blocks || blocks > UINT64_MAX / blockSize ||
        freeBlocks > blocks || availableBlocks > freeBlocks) return false;
    *out=(SCVolumeByteCounts){
        .total=blocks*blockSize,
        .used=(blocks-freeBlocks)*blockSize,
        .available=availableBlocks*blockSize,
        .unavailableFree=(freeBlocks-availableBlocks)*blockSize
    };
    return true;
}
#endif

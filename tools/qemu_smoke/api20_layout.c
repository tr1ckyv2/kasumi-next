/* Compile-time contract only. No device open, ioctl, or module load. */
#include "kasumi_uapi.h"

#ifdef __cplusplus
#define ABI_ASSERT static_assert
#define ABI_ALIGNOF alignof
#else
#define ABI_ASSERT _Static_assert
#define ABI_ALIGNOF _Alignof
#endif

#define ABI_FIELD(member, byte_offset) \
    ABI_ASSERT(offsetof(struct kasumi_transaction, member) == (byte_offset), \
               "API 20 transaction field moved: " #member)

ABI_ASSERT(KSM_PROTOCOL_VERSION == 20, "review ABI contract before changing the protocol");
ABI_ASSERT(sizeof(struct kasumi_transaction) == 64, "API 20 transaction size changed");
ABI_ASSERT(ABI_ALIGNOF(struct kasumi_transaction) == 8, "API 20 transaction alignment changed");
ABI_FIELD(size, 0);
ABI_FIELD(flags, 4);
ABI_FIELD(id, 8);
ABI_FIELD(expected_generation, 16);
ABI_FIELD(generation, 24);
ABI_FIELD(state, 32);
ABI_FIELD(operation_count, 36);
ABI_FIELD(failed_operation, 40);
ABI_FIELD(error, 44);
ABI_FIELD(reserved, 48);
ABI_ASSERT(sizeof(((struct kasumi_transaction *)0)->reserved) == 16,
           "API 20 transaction reserved space changed");
ABI_ASSERT(KSM_TX_STATE_STAGING == 1 && KSM_TX_STATE_COMMITTED == 2 &&
           KSM_TX_STATE_ABORTED == 3 && KSM_TX_STATE_FAILED == 4,
           "API 20 transaction result values changed");

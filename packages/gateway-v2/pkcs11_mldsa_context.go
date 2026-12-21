//go:build pkcs11

package gatewayv2

/*
#cgo windows CFLAGS: -DPACKED_STRUCTURES
#include <stdlib.h>

#ifdef PACKED_STRUCTURES
#pragma pack(push, 1)
#endif
typedef struct {
	unsigned long hedgeVariant;
	unsigned char *pContext;
	unsigned long ulContextLen;
} ckSignAdditionalContext;
#ifdef PACKED_STRUCTURES
#pragma pack(pop)
#endif

static void fillSignAdditionalContext(ckSignAdditionalContext *params, void *context, unsigned long contextLen) {
	params->hedgeVariant = 0;
	params->pContext = context;
	params->ulContextLen = contextLen;
}
*/
import "C"

import "unsafe"

func mlDsaContextParams(context []byte) ([]byte, func()) {
	cContext := C.CBytes(context)
	var params C.ckSignAdditionalContext
	C.fillSignAdditionalContext(&params, cContext, C.ulong(len(context)))
	return C.GoBytes(unsafe.Pointer(&params), C.sizeof_ckSignAdditionalContext), func() { C.free(cContext) }
}

//go:build pkcs11

package gatewayv2

import (
	"encoding/binary"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/pkcs11"
)

func ulongBytes(v uint) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(v))
	return b
}

func TestMlDsaKeyPairTemplatesSetParameterSet(t *testing.T) {
	for _, params := range mlDsaParamsList {
		mechanisms, pubTpl, privTpl, err := generateKeyPairTemplates("ca-key", []byte{0x01}, params.keyAlgorithm)
		if err != nil {
			t.Fatalf("%s: %v", params.keyAlgorithm, err)
		}
		if len(mechanisms) != 1 || mechanisms[0].Mechanism != ckmMlDsaKeyPairGen {
			t.Fatalf("%s: expected CKM_ML_DSA_KEY_PAIR_GEN", params.keyAlgorithm)
		}
		var parameterSet []byte
		for _, attr := range pubTpl {
			if attr.Type == ckaParameterSet {
				parameterSet = attr.Value
			}
		}
		if parameterSet == nil || decodeUlong(parameterSet) != params.parameterSet {
			t.Fatalf("%s: public template must set CKA_PARAMETER_SET to %d", params.keyAlgorithm, params.parameterSet)
		}
		signable := false
		for _, attr := range privTpl {
			if attr.Type == pkcs11.CKA_SIGN && len(attr.Value) == 1 && attr.Value[0] == 1 {
				signable = true
			}
		}
		if !signable {
			t.Fatalf("%s: private template must allow signing", params.keyAlgorithm)
		}
	}
}

func TestResolveMechanismMlDsa(t *testing.T) {
	code, params, free, err := resolveMechanism(mechanismMlDsa, false, nil)
	if err != nil || code != ckmMlDsa || params != nil {
		t.Fatalf("CKM_ML_DSA must resolve to the pure mechanism with no parameters, got %x %v %v", code, params, err)
	}
	free()
	_, _, _, err = resolveMechanism(mechanismMlDsa, true, nil)
	expectCode(t, err, Pkcs11ErrBadRequest)
}

func TestResolveMechanismContext(t *testing.T) {
	code, params, free, err := resolveMechanism(mechanismMlDsa, false, []byte("COMPSIG"))
	if err != nil || code != ckmMlDsa || len(params) == 0 {
		t.Fatalf("CKM_ML_DSA with a context must resolve to the context parameters, got %x %v %v", code, params, err)
	}
	free()
	_, _, _, err = resolveMechanism("CKM_ECDSA_SHA384", false, []byte("COMPSIG"))
	expectCode(t, err, Pkcs11ErrBadRequest)
}

func TestAssertKeyTypeMatchesMechanismMlDsa(t *testing.T) {
	if err := assertKeyTypeMatchesMechanism(ulongBytes(ckkMlDsa), mechanismMlDsa); err != nil {
		t.Fatalf("an ML-DSA key must match CKM_ML_DSA: %v", err)
	}
	expectCode(t, assertKeyTypeMatchesMechanism(ulongBytes(pkcs11.CKK_EC), mechanismMlDsa), Pkcs11ErrKeyTypeMismatch)
	expectCode(t, assertKeyTypeMatchesMechanism(ulongBytes(ckkMlDsa), "CKM_ECDSA_SHA256"), Pkcs11ErrKeyTypeMismatch)
	expectCode(t, assertKeyTypeMatchesMechanism(ulongBytes(ckkMlDsa), "CKM_SHA256_RSA_PKCS"), Pkcs11ErrKeyTypeMismatch)
}

func TestMapPkcs11GenerateError(t *testing.T) {
	expectCode(t, mapPkcs11GenerateError(pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID), KeyAlgorithmRSA2048), Pkcs11ErrMechanismInvalid)
	expectCode(t, mapPkcs11GenerateError(pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID), KeyAlgorithmMLDSA65), Pkcs11ErrMechanismInvalid)
	expectCode(t, mapPkcs11GenerateError(pkcs11.Error(pkcs11.CKR_TEMPLATE_INCONSISTENT), KeyAlgorithmRSA2048), Pkcs11ErrInternal)
	expectCode(t, mapPkcs11GenerateError(pkcs11.Error(pkcs11.CKR_DEVICE_REMOVED), KeyAlgorithmMLDSA44), Pkcs11ErrDriverUnavailable)
}

func TestMlDsaAttributeReadErrorKeepsDeviceFailures(t *testing.T) {
	der, err := marshalMlDsaSpki(KeyAlgorithmMLDSA44, make([]byte, 1312))
	if err != nil {
		t.Fatal(err)
	}
	mlDsaKey, err := parseExpectedPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	expectCode(t, mlDsaAttributeReadError(pkcs11.Error(pkcs11.CKR_DEVICE_REMOVED), mlDsaKey), Pkcs11ErrDriverUnavailable)
	expectCode(t, mlDsaAttributeReadError(pkcs11.Error(pkcs11.CKR_GENERAL_ERROR), mlDsaKey), Pkcs11ErrInternal)
	for _, hidden := range []error{pkcs11.Error(pkcs11.CKR_ATTRIBUTE_SENSITIVE), pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID), nil} {
		if got := mlDsaAttributeReadError(hidden, mlDsaKey); got != nil {
			t.Fatalf("hidden attributes (%v) must fall through to the ML-DSA refusal, got %v", hidden, got)
		}
	}
	if got := mlDsaAttributeReadError(pkcs11.Error(pkcs11.CKR_DEVICE_REMOVED), nil); got != nil {
		t.Fatalf("non ML-DSA requests keep their existing behaviour, got %v", got)
	}
}

func TestMlDsaContextParamsLayout(t *testing.T) {
	if runtime.GOOS == "windows" || strconv.IntSize != 64 {
		t.Skip("asserts the 64-bit Unix layout; Windows packs CK_ULONG as 4 bytes")
	}
	params, free := mlDsaContextParams([]byte("COMPSIG"))
	defer free()
	if len(params) != 24 {
		t.Fatalf("CK_SIGN_ADDITIONAL_CONTEXT must be 24 bytes on 64-bit Unix, got %d", len(params))
	}
	if hedge := binary.LittleEndian.Uint64(params[0:8]); hedge != 0 {
		t.Fatalf("hedgeVariant must be CKH_HEDGE_PREFERRED, got %d", hedge)
	}
	if binary.LittleEndian.Uint64(params[8:16]) == 0 {
		t.Fatal("pContext must point at the context bytes")
	}
	if n := binary.LittleEndian.Uint64(params[16:24]); n != 7 {
		t.Fatalf("ulContextLen must be 7, got %d", n)
	}
}

func TestSignParamRejectionIsReportedAsUnsupported(t *testing.T) {
	expectCode(t, mapPkcs11SignError(pkcs11.Error(pkcs11.CKR_MECHANISM_PARAM_INVALID)), Pkcs11ErrMechanismInvalid)
}

func TestUnsupportedMechanismMessageIsBounded(t *testing.T) {
	_, err := mechanismCode(strings.Repeat("A", 4096), false)
	expectCode(t, err, Pkcs11ErrMechanismInvalid)
	if len(err.Error()) > 128 {
		t.Fatalf("the message must not echo the whole mechanism name, got %d bytes", len(err.Error()))
	}
}

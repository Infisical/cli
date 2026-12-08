//go:build pkcs11

package gatewayv2

func MaybeExecPkcs11Launcher(_ string, _ []string, _ *AutoUpdater) error {
	return nil
}

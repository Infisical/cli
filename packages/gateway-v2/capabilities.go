package gatewayv2

// Declared at each heartbeat. The platform stores the map verbatim, so an absent key means the gateway is
// too old to report it, not that the capability is off.
const CapabilitySessionLogMaskingBuiltInDetection = "sessionLogMaskingBuiltInDetection"

const CapabilitySupportedAccountTypes = "supported_account_types"

const CapabilityClickhouseNativeProtocol = "clickhouseNativeProtocol"

const CapabilityAzureBlobRecording = "azureBlobRecording"

const CapabilityOutputMasking = "outputMasking"

// Column masking, plus output masking for Snowflake and MongoDB, which an outputMasking-only gateway ignores.
const CapabilityColumnMasking = "columnMasking"

const CapabilityMaxRowsReturned = "maxRowsReturned"

const CapabilityCertificateScan = "certificateScan"

const CapabilityWindowsCertificateScan = "windowsCertificateScan"

const CapabilityKubernetesCertificateScan = "kubernetesCertificateScan"

const CapabilityPkcs11MlDsa = "pkcs11MlDsa"

const CapabilityPkcs11MlDsaContext = "pkcs11MlDsaContext"

const CapabilityAdcsKerberos = "adcsKerberos"

// The gateway runs browser sessions (data explorer, SSH and Redis terminals) itself, over infisical-pam-web-access.
const CapabilityPamWebAccess = "pamWebAccess"

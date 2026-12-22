package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/go-resty/resty/v2"
)

const (
	operationCallListKmsKeys     = "CallListKmsKeys"
	operationCallGetKmsKey       = "CallGetKmsKey"
	operationCallGetKmsKeyByName = "CallGetKmsKeyByName"
	operationCallCreateKmsKey    = "CallCreateKmsKey"
	operationCallUpdateKmsKey    = "CallUpdateKmsKey"
	operationCallDeleteKmsKey    = "CallDeleteKmsKey"
	operationCallRotateKmsKey    = "CallRotateKmsKey"
	operationCallGetKmsPublicKey = "CallGetKmsPublicKey"
	operationCallKmsEncrypt      = "CallKmsEncrypt"
	operationCallKmsDecrypt      = "CallKmsDecrypt"
	operationCallKmsSign         = "CallKmsSign"
	operationCallKmsVerify       = "CallKmsVerify"
	operationCallKmsGenerateMac  = "CallKmsGenerateMac"
	operationCallKmsVerifyMac    = "CallKmsVerifyMac"
)

type KmsKey struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	KeyUsage    string `json:"keyUsage"`
	Algorithm   string `json:"algorithm"`
	Version     int    `json:"version"`
	IsDisabled  bool   `json:"isDisabled"`
	// IsExportable is nil from a server that doesn't keep the setting.
	IsExportable *bool  `json:"isExportable,omitempty"`
	ProjectID    string `json:"projectId"`
	OrgID        string `json:"orgId"`
	CreatedAt    string `json:"createdAt"`
	UpdatedAt    string `json:"updatedAt"`
}

// UnmarshalJSON reads the algorithm from encryptionAlgorithm when the server doesn't send algorithm,
// as servers from before the field was renamed don't.
func (k *KmsKey) UnmarshalJSON(data []byte) error {
	type plain KmsKey
	var decoded struct {
		plain
		EncryptionAlgorithm string `json:"encryptionAlgorithm"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*k = KmsKey(decoded.plain)
	if k.Algorithm == "" {
		k.Algorithm = decoded.EncryptionAlgorithm
	}
	return nil
}

type kmsKeyResponse struct {
	Key KmsKey `json:"key"`
}

type listKmsKeysResponse struct {
	Keys       []KmsKey `json:"keys"`
	TotalCount int      `json:"totalCount"`
}

type CreateKmsKeyRequest struct {
	ProjectID   string `json:"projectId"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	KeyUsage    string `json:"keyUsage"`
	Algorithm   string `json:"algorithm"`
	// Servers from before algorithm was added read only this name, and would otherwise create an
	// aes-256-gcm key whatever algorithm was asked for.
	EncryptionAlgorithm string `json:"encryptionAlgorithm"`
	IsExportable        *bool  `json:"isExportable,omitempty"`
}

type UpdateKmsKeyRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	IsDisabled  *bool   `json:"isDisabled,omitempty"`
}

type KmsSignRequest struct {
	Data             string `json:"data"`
	SigningAlgorithm string `json:"signingAlgorithm"`
	IsDigest         bool   `json:"isDigest"`
}

type KmsSignResponse struct {
	Signature        string `json:"signature"`
	KeyID            string `json:"keyId"`
	SigningAlgorithm string `json:"signingAlgorithm"`
}

type KmsVerifyRequest struct {
	Data             string `json:"data"`
	Signature        string `json:"signature"`
	SigningAlgorithm string `json:"signingAlgorithm"`
	IsDigest         bool   `json:"isDigest"`
}

type KmsVerifyResponse struct {
	SignatureValid   bool   `json:"signatureValid"`
	KeyID            string `json:"keyId"`
	SigningAlgorithm string `json:"signingAlgorithm"`
}

type KmsMacResponse struct {
	Mac          string `json:"mac"`
	KeyID        string `json:"keyId"`
	MacAlgorithm string `json:"macAlgorithm"`
}

type KmsVerifyMacResponse struct {
	MacValid     bool   `json:"macValid"`
	KeyID        string `json:"keyId"`
	MacAlgorithm string `json:"macAlgorithm"`
}

// kmsChangingOperations change a key, so one that times out may still have been made, and running it
// again can make it twice, such as a second rotation.
var kmsChangingOperations = map[string]bool{
	operationCallCreateKmsKey: true,
	operationCallUpdateKmsKey: true,
	operationCallDeleteKmsKey: true,
	operationCallRotateKmsKey: true,
}

// kmsRequestTimeout bounds one KMS request, its retries included.
var kmsRequestTimeout = 2 * time.Minute

func kmsKeysURL(path string, segments ...string) string {
	escaped := make([]any, len(segments))
	for i, segment := range segments {
		escaped[i] = url.PathEscape(segment)
	}
	return config.INFISICAL_URL + "/v1/kms/keys" + fmt.Sprintf(path, escaped...)
}

// kmsRequest returns an error unless the answer is JSON that has every field in required, so an
// answer of another shape never reads as an empty result.
func kmsRequest[T any](httpClient *resty.Client, operation, method, endpoint string, body any, query map[string]string, required ...string) (T, error) {
	var result T
	// The shared client has no timeout, and its retries only act once an attempt returns, so a server
	// or proxy that accepts the connection and never answers would hang a deploy step until its runner
	// kills it.
	ctx, cancel := context.WithTimeout(context.Background(), kmsRequestTimeout)
	defer cancel()
	request := httpClient.R().SetContext(ctx).SetResult(&result).SetHeader("User-Agent", USER_AGENT).SetQueryParams(query)
	if body != nil {
		request.SetBody(body)
	}
	response, err := request.Execute(method, endpoint)
	// A dial timeout also matches context.DeadlineExceeded, so only this request's own deadline counts.
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		message := fmt.Sprintf("Infisical didn't answer within %s", kmsRequestTimeout)
		if kmsChangingOperations[operation] {
			message += ", so the change may have been made: check the key with infisical kms keys get <key> before you run the command again"
		}
		return result, NewGenericRequestError(operation, errors.New(message))
	}
	if err != nil {
		return result, NewGenericRequestError(operation, err)
	}
	if response.IsError() {
		return result, NewAPIErrorWithResponse(operation, response, nil)
	}
	// A proxy can answer 200 with its own page, which resty leaves undecoded: the result would be empty
	// and an output file replaced with nothing.
	if !response.IsSuccess() || !resty.IsJSONType(response.Header().Get("Content-Type")) {
		return result, NewGenericRequestError(operation, errors.New("Infisical didn't answer with JSON, so a proxy may be in the way"))
	}
	if len(required) == 0 {
		return result, nil
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(response.Body(), &fields)
	for _, field := range required {
		if value, ok := fields[field]; !ok || string(value) == "null" || string(value) == `""` {
			return result, NewGenericRequestError(operation, fmt.Errorf("Infisical's answer has no %s, so a proxy may be in the way", field))
		}
	}
	return result, nil
}

// kmsKeyResult refuses a key without an ID, so an answer of another shape never reads as a key that
// was created, changed or deleted.
func kmsKeyResult(operation string, result kmsKeyResponse, err error) (KmsKey, error) {
	if err == nil && result.Key.ID == "" {
		return KmsKey{}, NewGenericRequestError(operation, errors.New("Infisical's answer has no key ID, so a proxy may be in the way"))
	}
	return result.Key, err
}

func CallListKmsKeys(httpClient *resty.Client, projectID string, offset, limit int) ([]KmsKey, int, error) {
	result, err := kmsRequest[listKmsKeysResponse](httpClient, operationCallListKmsKeys, resty.MethodGet, kmsKeysURL(""), nil, map[string]string{
		"projectId": projectID,
		"offset":    strconv.Itoa(offset),
		"limit":     strconv.Itoa(limit),
	}, "keys", "totalCount")
	for _, key := range result.Keys {
		if err == nil && key.ID == "" {
			return nil, 0, NewGenericRequestError(operationCallListKmsKeys, errors.New("Infisical's answer has a key without an ID, so a proxy may be in the way"))
		}
	}
	return result.Keys, result.TotalCount, err
}

func CallGetKmsKey(httpClient *resty.Client, keyID string) (KmsKey, error) {
	result, err := kmsRequest[kmsKeyResponse](httpClient, operationCallGetKmsKey, resty.MethodGet, kmsKeysURL("/%s", keyID), nil, nil, "key")
	key, err := kmsKeyResult(operationCallGetKmsKey, result, err)
	if err == nil && !strings.EqualFold(key.ID, keyID) {
		return KmsKey{}, NewGenericRequestError(operationCallGetKmsKey, errors.New("Infisical's answer is for another key, so a proxy may be in the way"))
	}
	return key, err
}

func CallGetKmsKeyByName(httpClient *resty.Client, projectID, name string) (KmsKey, error) {
	result, err := kmsRequest[kmsKeyResponse](httpClient, operationCallGetKmsKeyByName, resty.MethodGet, kmsKeysURL("/key-name/%s", name), nil, map[string]string{"projectId": projectID}, "key")
	return kmsKeyResult(operationCallGetKmsKeyByName, result, err)
}

func CallCreateKmsKey(httpClient *resty.Client, request CreateKmsKeyRequest) (KmsKey, error) {
	result, err := kmsRequest[kmsKeyResponse](httpClient, operationCallCreateKmsKey, resty.MethodPost, kmsKeysURL(""), request, nil, "key")
	return kmsKeyResult(operationCallCreateKmsKey, result, err)
}

func CallUpdateKmsKey(httpClient *resty.Client, keyID string, request UpdateKmsKeyRequest) (KmsKey, error) {
	result, err := kmsRequest[kmsKeyResponse](httpClient, operationCallUpdateKmsKey, resty.MethodPatch, kmsKeysURL("/%s", keyID), request, nil, "key")
	return kmsKeyResult(operationCallUpdateKmsKey, result, err)
}

func CallDeleteKmsKey(httpClient *resty.Client, keyID string) (KmsKey, error) {
	result, err := kmsRequest[kmsKeyResponse](httpClient, operationCallDeleteKmsKey, resty.MethodDelete, kmsKeysURL("/%s", keyID), nil, nil, "key")
	return kmsKeyResult(operationCallDeleteKmsKey, result, err)
}

func CallRotateKmsKey(httpClient *resty.Client, keyID string) (KmsKey, error) {
	result, err := kmsRequest[kmsKeyResponse](httpClient, operationCallRotateKmsKey, resty.MethodPost, kmsKeysURL("/%s/rotate", keyID), nil, nil, "key")
	return kmsKeyResult(operationCallRotateKmsKey, result, err)
}

// CallGetKmsPublicKey returns the key's public key as base64 DER (SubjectPublicKeyInfo).
func CallGetKmsPublicKey(httpClient *resty.Client, keyID string) (string, error) {
	result, err := kmsRequest[struct {
		PublicKey string `json:"publicKey"`
	}](httpClient, operationCallGetKmsPublicKey, resty.MethodGet, kmsKeysURL("/%s/public-key", keyID), nil, nil, "publicKey")
	return result.PublicKey, err
}

// CallKmsEncrypt takes the plaintext as base64 and returns the ciphertext as the API gives it.
func CallKmsEncrypt(httpClient *resty.Client, keyID, plaintext string) (string, error) {
	result, err := kmsRequest[struct {
		Ciphertext string `json:"ciphertext"`
	}](httpClient, operationCallKmsEncrypt, resty.MethodPost, kmsKeysURL("/%s/encrypt", keyID), map[string]string{"plaintext": plaintext}, nil, "ciphertext")
	return result.Ciphertext, err
}

// CallKmsDecrypt returns the plaintext as base64.
func CallKmsDecrypt(httpClient *resty.Client, keyID, ciphertext string) (string, error) {
	// An empty plaintext is a real result, since the data encrypted may have been empty, so plaintext
	// isn't a required field: only a missing one is refused.
	result, err := kmsRequest[struct {
		Plaintext *string `json:"plaintext"`
	}](httpClient, operationCallKmsDecrypt, resty.MethodPost, kmsKeysURL("/%s/decrypt", keyID), map[string]string{"ciphertext": ciphertext}, nil)
	if err != nil {
		return "", err
	}
	if result.Plaintext == nil {
		return "", NewGenericRequestError(operationCallKmsDecrypt, errors.New("Infisical's answer has no plaintext, so a proxy may be in the way"))
	}
	return *result.Plaintext, nil
}

func CallKmsSign(httpClient *resty.Client, keyID string, request KmsSignRequest) (KmsSignResponse, error) {
	return kmsRequest[KmsSignResponse](httpClient, operationCallKmsSign, resty.MethodPost, kmsKeysURL("/%s/sign", keyID), request, nil, "signature")
}

func CallKmsVerify(httpClient *resty.Client, keyID string, request KmsVerifyRequest) (KmsVerifyResponse, error) {
	return kmsRequest[KmsVerifyResponse](httpClient, operationCallKmsVerify, resty.MethodPost, kmsKeysURL("/%s/verify", keyID), request, nil, "signatureValid")
}

func CallKmsGenerateMac(httpClient *resty.Client, keyID, data string) (KmsMacResponse, error) {
	return kmsRequest[KmsMacResponse](httpClient, operationCallKmsGenerateMac, resty.MethodPost, kmsKeysURL("/%s/generate-mac", keyID), map[string]string{"data": data}, nil, "mac")
}

func CallKmsVerifyMac(httpClient *resty.Client, keyID, data, mac string) (KmsVerifyMacResponse, error) {
	return kmsRequest[KmsVerifyMacResponse](httpClient, operationCallKmsVerifyMac, resty.MethodPost, kmsKeysURL("/%s/verify-mac", keyID), map[string]string{"data": data, "mac": mac}, nil, "macValid")
}

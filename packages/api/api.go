package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/go-resty/resty/v2"
	"github.com/rs/zerolog/log"
)

// USER_AGENT carries the CLI version so the platform can tell which features a caller
// supports. packages/util sets the version, because that is where ldflags injects it and
// importing util from here would be an import cycle.
var USER_AGENT = "cli"

const (
	operationCallGetRawSecretsV3                   = "CallGetRawSecretsV3"
	operationCallGetEncryptedWorkspaceKey          = "CallGetEncryptedWorkspaceKey"
	operationCallGetServiceTokenDetails            = "CallGetServiceTokenDetails"
	operationCallLogin1V3                          = "CallLogin1V3"
	operationCallVerifyMfaToken                    = "CallVerifyMfaToken"
	operationCallLogin2V3                          = "CallLogin2V3"
	operationCallLoginV3                           = "CallLoginV3"
	operationCallGetAllOrganizations               = "CallGetAllOrganizations"
	operationCallGetAllOrganizationsWithSubOrgs    = "CallGetAllOrganizationsWithSubOrgs"
	operationCallSelectOrganization                = "CallSelectOrganization"
	operationCallGetAllWorkSpacesUserBelongsTo     = "CallGetAllWorkSpacesUserBelongsTo"
	operationCallGetProjectById                    = "CallGetProjectById"
	operationCallListProjects                      = "CallListProjects"
	operationCallGetProject                        = "CallGetProject"
	operationCallCreateProject                     = "CallCreateProject"
	operationCallGetProjectEnvironments            = "CallGetProjectEnvironments"
	operationCallGetProjectBySlug                  = "CallGetProjectBySlug"
	operationCallDeleteProject                     = "CallDeleteProject"
	operationCallUpdateProject                     = "CallUpdateProject"
	operationCallGetEnvironmentBySlug              = "CallGetEnvironmentBySlug"
	operationCallCreateEnvironment                 = "CallCreateEnvironment"
	operationCallUpdateEnvironment                 = "CallUpdateEnvironment"
	operationCallDeleteEnvironment                 = "CallDeleteEnvironment"
	operationCallIsAuthenticated                   = "CallIsAuthenticated"
	operationCallGetNewAccessTokenWithRefreshToken = "CallGetNewAccessTokenWithRefreshToken"
	operationCallGetFoldersV1                      = "CallGetFoldersV1"
	operationCallCreateFolderV1                    = "CallCreateFolderV1"
	operationCallDeleteFolderV1                    = "CallDeleteFolderV1"
	operationCallListFolders                       = "CallListFolders"
	operationCallCreateFolder                      = "CallCreateFolder"
	operationCallUpdateFolder                      = "CallUpdateFolder"
	operationCallDeleteFolder                      = "CallDeleteFolder"
	operationCallDeleteSecretsV3                   = "CallDeleteSecretsV3"
	operationCallCreateServiceToken                = "CallCreateServiceToken"
	operationCallUniversalAuthLogin                = "CallUniversalAuthLogin"
	operationCallMachineIdentityRefreshAccessToken = "CallMachineIdentityRefreshAccessToken"
	operationCallFetchSingleSecretByName           = "CallFetchSingleSecretByName"
	operationCallCreateRawSecretsV3                = "CallCreateRawSecretsV3"
	operationCallUpdateRawSecretsV3                = "CallUpdateRawSecretsV3"
	operationCallGatewayHeartBeatV2                = "CallGatewayHeartBeatV2"
	operationCallGatewayMetricsReportV2            = "CallGatewayMetricsReportV2"
	operationCallBootstrapInstance                 = "CallBootstrapInstance"
	operationCallRegisterInstanceRelay             = "CallRegisterInstanceRelay"
	operationCallRegisterOrgRelay                  = "CallRegisterOrgRelay"
	operationCallGetOrgRelays                      = "CallGetOrgRelays"
	operationCallRegisterGateway                   = "CallRegisterGateway"
	operationCallConnectGateway                    = "CallConnectGateway"
	operationCallEnrollGateway                     = "CallEnrollGateway"
	operationCallGatewayLogin                      = "CallGatewayLogin"
	operationCallPAMAccess                         = "CallPAMAccess"
	operationCallPAMListAccessibleAccounts         = "CallPAMListAccessibleAccounts"
	operationCallPAMAccessApprovalRequest          = "CallPAMAccessApprovalRequest"
	operationCallPAMCreateAccessRequest            = "CallPAMCreateAccessRequest"
	operationCallPAMCheckDevice                    = "CallPAMCheckDevice"
	operationCallPAMCompleteDeviceVerification     = "CallPAMCompleteDeviceVerification"
	operationCallPAMGetDeviceVerification          = "CallPAMGetDeviceVerification"
	operationCallPAMSessionCredentials             = "CallPAMSessionCredentials"
	operationCallGetPamSessionKey                  = "CallGetPamSessionKey"
	operationCallUploadPamSessionLog               = "CallUploadPamSessionLog"
	operationCallPAMSessionTermination             = "CallPAMSessionTermination"
	operationCallUploadPamSessionEventBatch        = "CallUploadPamSessionEventBatch"
	operationCallPAMSessionChunkPresignedPut       = "CallPAMSessionChunkPresignedPut"
	operationCallPAMSessionChunkMetadata           = "CallPAMSessionChunkMetadata"
	operationCallGetMFASessionStatus               = "CallGetMFASessionStatus"
	operationCallOrgRelayHeartBeat                 = "CallOrgRelayHeartBeat"
	operationCallInstanceRelayHeartBeat            = "CallInstanceRelayHeartBeat"
	operationCallRelayLogin                        = "CallRelayLogin"
	operationCallKmipServerLogin                   = "CallKmipServerLogin"
	operationCallRelayConnect                      = "CallRelayConnect"
	operationCallRelayHeartbeatV2                  = "CallRelayHeartbeatV2"
	operationCallIssueCertificate                  = "CallIssueCertificate"
	operationCallRetrieveCertificate               = "CallRetrieveCertificate"
	operationCallGetCertificateBundle              = "CallGetCertificateBundle"
	operationCallGetCertificateBody                = "CallGetCertificateBody"
	operationCallRenewCertificate                  = "CallRenewCertificate"
	operationCallGetCertificateRequest             = "CallGetCertificateRequest"
	operationCallRevokeUserSession                 = "CallRevokeUserSession"
)

var ErrNotFound = errors.New("resource not found")

func CallGetEncryptedWorkspaceKey(httpClient *resty.Client, request GetEncryptedWorkspaceKeyRequest) (GetEncryptedWorkspaceKeyResponse, error) {
	endpoint := fmt.Sprintf("%v/v2/workspace/%v/encrypted-key", config.INFISICAL_URL, request.WorkspaceId)
	var result GetEncryptedWorkspaceKeyResponse
	response, err := httpClient.
		R().
		SetResult(&result).
		SetHeader("User-Agent", USER_AGENT).
		Get(endpoint)

	if err != nil {
		return GetEncryptedWorkspaceKeyResponse{}, NewGenericRequestError(operationCallGetEncryptedWorkspaceKey, err)
	}

	if response.IsError() {
		return GetEncryptedWorkspaceKeyResponse{}, NewAPIErrorWithResponse(operationCallGetEncryptedWorkspaceKey, response, nil)
	}

	return result, nil
}

func CallGetServiceTokenDetailsV2(httpClient *resty.Client) (GetServiceTokenDetailsResponse, error) {
	var tokenDetailsResponse GetServiceTokenDetailsResponse
	response, err := httpClient.
		R().
		SetResult(&tokenDetailsResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v2/service-token", config.INFISICAL_URL))

	if err != nil {
		return GetServiceTokenDetailsResponse{}, NewGenericRequestError(operationCallGetServiceTokenDetails, err)
	}

	if response.IsError() {
		return GetServiceTokenDetailsResponse{}, NewAPIErrorWithResponse(operationCallGetServiceTokenDetails, response, nil)
	}

	return tokenDetailsResponse, nil
}

func CallLogin1V2(httpClient *resty.Client, request GetLoginOneV2Request) (GetLoginOneV2Response, error) {
	var loginOneV2Response GetLoginOneV2Response
	response, err := httpClient.
		R().
		SetResult(&loginOneV2Response).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v3/auth/login1", config.INFISICAL_URL))

	if err != nil {
		return GetLoginOneV2Response{}, NewGenericRequestError(operationCallLogin1V3, err)
	}

	if response.IsError() {
		return GetLoginOneV2Response{}, NewAPIErrorWithResponse(operationCallLogin1V3, response, nil)
	}

	return loginOneV2Response, nil
}

func CallLoginV3(httpClient *resty.Client, request GetLoginV3Request) (GetLoginV3Response, error) {
	var loginV3Response GetLoginV3Response
	response, err := httpClient.
		R().
		SetResult(&loginV3Response).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v3/auth/login", config.INFISICAL_URL))

	if err != nil {
		return GetLoginV3Response{}, NewGenericRequestError(operationCallLoginV3, err)
	}

	if response.IsError() {
		return GetLoginV3Response{}, NewAPIErrorWithResponse(operationCallLoginV3, response, nil)
	}

	return loginV3Response, nil
}

// CallRevokeUserSession revokes a single server-side login session by its id
// (the tokenVersionId claim carried in every session JWT).
func CallRevokeUserSession(httpClient *resty.Client, sessionID string) error {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		Delete(fmt.Sprintf("%v/v2/users/me/sessions/%v", config.INFISICAL_URL, url.PathEscape(sessionID)))

	if err != nil {
		return NewGenericRequestError(operationCallRevokeUserSession, err)
	}

	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallRevokeUserSession, response, nil)
	}

	return nil
}

func CallVerifyMfaToken(httpClient *resty.Client, request VerifyMfaTokenRequest) (*VerifyMfaTokenResponse, *VerifyMfaTokenErrorResponse, error) {
	var verifyMfaTokenResponse VerifyMfaTokenResponse
	var responseError VerifyMfaTokenErrorResponse
	response, err := httpClient.
		R().
		SetResult(&verifyMfaTokenResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetError(&responseError).
		SetBody(request).
		Post(fmt.Sprintf("%v/v2/auth/mfa/verify", config.INFISICAL_URL))

	cookies := response.Cookies()
	// Find a cookie by name
	cookieName := "jid"
	var refreshToken *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == cookieName {
			refreshToken = cookie
			break
		}
	}

	// When MFA is enabled
	if refreshToken != nil {
		verifyMfaTokenResponse.RefreshToken = refreshToken.Value
	}

	if err != nil {
		return nil, nil, NewGenericRequestError(operationCallVerifyMfaToken, err)
	}

	if response.IsError() {
		return nil, &responseError, nil
	}

	return &verifyMfaTokenResponse, nil, nil
}

func CallLogin2V2(httpClient *resty.Client, request GetLoginTwoV2Request) (GetLoginTwoV2Response, error) {
	var loginTwoV2Response GetLoginTwoV2Response
	response, err := httpClient.
		R().
		SetResult(&loginTwoV2Response).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v3/auth/login2", config.INFISICAL_URL))

	cookies := response.Cookies()
	// Find a cookie by name
	cookieName := "jid"
	var refreshToken *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == cookieName {
			refreshToken = cookie
			break
		}
	}

	// When MFA is enabled
	if refreshToken != nil {
		loginTwoV2Response.RefreshToken = refreshToken.Value
	}

	if err != nil {
		return GetLoginTwoV2Response{}, NewGenericRequestError(operationCallLogin2V3, err)
	}

	if response.IsError() {
		return GetLoginTwoV2Response{}, NewAPIErrorWithResponse(operationCallLogin2V3, response, nil)
	}

	return loginTwoV2Response, nil
}

func CallGetAllOrganizationsWithSubOrgs(httpClient *resty.Client) (GetOrganizationsWithSubOrgsResponse, error) {
	var resp GetOrganizationsWithSubOrgsResponse
	response, err := httpClient.
		R().
		SetResult(&resp).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/organization/accessible-with-sub-orgs", config.INFISICAL_URL))

	if err != nil {
		return GetOrganizationsWithSubOrgsResponse{}, NewGenericRequestError(operationCallGetAllOrganizationsWithSubOrgs, err)
	}

	if response.StatusCode() == http.StatusNotFound {
		return GetOrganizationsWithSubOrgsResponse{}, ErrNotFound
	}

	if response.IsError() {
		return GetOrganizationsWithSubOrgsResponse{}, NewAPIErrorWithResponse(operationCallGetAllOrganizationsWithSubOrgs, response, nil)
	}

	return resp, nil
}

func CallGetAllOrganizations(httpClient *resty.Client) (GetOrganizationsResponse, error) {
	var orgResponse GetOrganizationsResponse
	response, err := httpClient.
		R().
		SetResult(&orgResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/organization", config.INFISICAL_URL))

	if err != nil {
		return GetOrganizationsResponse{}, NewGenericRequestError(operationCallGetAllOrganizations, err)
	}

	if response.IsError() {
		return GetOrganizationsResponse{}, NewAPIErrorWithResponse(operationCallGetAllOrganizations, response, nil)
	}

	return orgResponse, nil
}

func CallSelectOrganization(httpClient *resty.Client, request SelectOrganizationRequest) (SelectOrganizationResponse, error) {
	var selectOrgResponse SelectOrganizationResponse

	response, err := httpClient.
		R().
		SetBody(request).
		SetResult(&selectOrgResponse).
		SetHeader("User-Agent", USER_AGENT).
		Post(fmt.Sprintf("%v/v3/auth/select-organization", config.INFISICAL_URL))

	if err != nil {
		return SelectOrganizationResponse{}, NewGenericRequestError(operationCallSelectOrganization, err)
	}

	if response.IsError() {
		return SelectOrganizationResponse{}, NewAPIErrorWithResponse(operationCallSelectOrganization, response, nil)
	}

	return selectOrgResponse, nil

}

func CallGetAllWorkSpacesUserBelongsTo(httpClient *resty.Client) (GetWorkSpacesResponse, error) {
	var workSpacesResponse GetWorkSpacesResponse
	response, err := httpClient.
		R().
		SetResult(&workSpacesResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/workspace", config.INFISICAL_URL))

	if err != nil {
		return GetWorkSpacesResponse{}, err
	}

	if response.IsError() {
		return GetWorkSpacesResponse{}, fmt.Errorf("CallGetAllWorkSpacesUserBelongsTo: Unsuccessful response:  [response=%v]", response)
	}

	return workSpacesResponse, nil
}

func CallGetProjectById(httpClient *resty.Client, id string) (Project, error) {
	var projectResponse GetProjectByIdResponse
	response, err := httpClient.
		R().
		SetResult(&projectResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/workspace/%s", config.INFISICAL_URL, id))

	if err != nil {
		return Project{}, NewGenericRequestError(operationCallGetProjectById, err)
	}

	if response.IsError() {
		return Project{}, NewAPIErrorWithResponse(operationCallGetProjectById, response, nil)
	}

	return projectResponse.Project, nil
}

// CallListProjects lists the projects of the given type in the organization the token is scoped to.
func CallListProjects(httpClient *resty.Client, projectType string) ([]ProjectDetails, error) {
	var listResponse ListProjectsResponse
	response, err := httpClient.
		R().
		SetResult(&listResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetQueryParam("type", projectType).
		Get(fmt.Sprintf("%v/v1/projects", config.INFISICAL_URL))

	if err != nil {
		return nil, NewGenericRequestError(operationCallListProjects, err)
	}

	if response.IsError() {
		return nil, NewAPIErrorWithResponse(operationCallListProjects, response, nil)
	}

	return listResponse.Projects, nil
}

func CallGetProject(httpClient *resty.Client, id string) (ProjectDetails, error) {
	var projectResponse GetProjectResponse
	response, err := httpClient.
		R().
		SetResult(&projectResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/projects/%s", config.INFISICAL_URL, url.PathEscape(id)))

	if err != nil {
		return ProjectDetails{}, NewGenericRequestError(operationCallGetProject, err)
	}

	if response.IsError() {
		return ProjectDetails{}, NewAPIErrorWithResponse(operationCallGetProject, response, nil)
	}

	return projectResponse.Project, nil
}

func CallCreateProject(httpClient *resty.Client, request CreateProjectRequest) (ProjectDetails, error) {
	var createResponse CreateProjectResponse
	response, err := httpClient.
		R().
		SetBody(request).
		SetResult(&createResponse).
		SetHeader("User-Agent", USER_AGENT).
		Post(fmt.Sprintf("%v/v1/projects", config.INFISICAL_URL))

	if err != nil {
		return ProjectDetails{}, NewGenericRequestError(operationCallCreateProject, err)
	}

	if response.IsError() {
		return ProjectDetails{}, NewAPIErrorWithResponse(operationCallCreateProject, response, nil)
	}

	return createResponse.Project, nil
}

func CallGetProjectEnvironments(httpClient *resty.Client, projectID string) (ProjectEnvironments, error) {
	var projectResponse GetProjectEnvironmentsResponse
	response, err := httpClient.
		R().
		SetResult(&projectResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/projects/%s", config.INFISICAL_URL, url.PathEscape(projectID)))

	if err != nil {
		return ProjectEnvironments{}, NewGenericRequestError(operationCallGetProjectEnvironments, err)
	}

	if response.IsError() {
		return ProjectEnvironments{}, NewAPIErrorWithResponse(operationCallGetProjectEnvironments, response, nil)
	}

	return projectResponse.Project, nil
}

// CallGetEnvironmentBySlug finds an active environment; one pending deletion is a 404.
func CallGetEnvironmentBySlug(httpClient *resty.Client, projectID, slug string) (Environment, error) {
	var environmentResponse EnvironmentResponse
	response, err := httpClient.
		R().
		SetResult(&environmentResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/projects/%s/environments/slug/%s", config.INFISICAL_URL, url.PathEscape(projectID), url.PathEscape(slug)))

	if err != nil {
		return Environment{}, NewGenericRequestError(operationCallGetEnvironmentBySlug, err)
	}

	if response.IsError() {
		return Environment{}, NewAPIErrorWithResponse(operationCallGetEnvironmentBySlug, response, nil)
	}

	return environmentResponse.Environment, nil
}

func CallCreateEnvironment(httpClient *resty.Client, projectID string, request CreateEnvironmentRequest) (Environment, error) {
	var environmentResponse EnvironmentResponse
	response, err := httpClient.
		R().
		SetBody(request).
		SetResult(&environmentResponse).
		SetHeader("User-Agent", USER_AGENT).
		Post(fmt.Sprintf("%v/v1/projects/%s/environments", config.INFISICAL_URL, url.PathEscape(projectID)))

	if err != nil {
		return Environment{}, NewGenericRequestError(operationCallCreateEnvironment, err)
	}

	if response.IsError() {
		return Environment{}, NewAPIErrorWithResponse(operationCallCreateEnvironment, response, nil)
	}

	return environmentResponse.Environment, nil
}

func CallUpdateEnvironment(httpClient *resty.Client, projectID, environmentID string, request UpdateEnvironmentRequest) (Environment, error) {
	var environmentResponse EnvironmentResponse
	response, err := httpClient.
		R().
		SetBody(request).
		SetResult(&environmentResponse).
		SetHeader("User-Agent", USER_AGENT).
		Patch(fmt.Sprintf("%v/v1/projects/%s/environments/%s", config.INFISICAL_URL, url.PathEscape(projectID), url.PathEscape(environmentID)))

	if err != nil {
		return Environment{}, NewGenericRequestError(operationCallUpdateEnvironment, err)
	}

	if response.IsError() {
		return Environment{}, NewAPIErrorWithResponse(operationCallUpdateEnvironment, response, nil)
	}

	return environmentResponse.Environment, nil
}

// CallDeleteEnvironment soft-deletes the environment, or permanently deletes it with hardDelete. Backends
// without soft delete ignore hardDelete and always delete permanently; their response has no deleteAfter.
func CallDeleteEnvironment(httpClient *resty.Client, projectID, environmentID string, hardDelete bool) (Environment, error) {
	var environmentResponse EnvironmentResponse
	request := httpClient.
		R().
		SetResult(&environmentResponse).
		SetHeader("User-Agent", USER_AGENT)
	if hardDelete {
		request.SetQueryParam("hardDelete", "true")
	}
	response, err := request.Delete(fmt.Sprintf("%v/v1/projects/%s/environments/%s", config.INFISICAL_URL, url.PathEscape(projectID), url.PathEscape(environmentID)))

	if err != nil {
		return Environment{}, NewGenericRequestError(operationCallDeleteEnvironment, err)
	}

	if response.IsError() {
		return Environment{}, NewAPIErrorWithResponse(operationCallDeleteEnvironment, response, nil)
	}

	return environmentResponse.Environment, nil
}

func CallDeleteProject(httpClient *resty.Client, projectID string) (ProjectDetails, error) {
	var deleteResponse DeleteProjectResponse
	response, err := httpClient.
		R().
		SetResult(&deleteResponse).
		SetHeader("User-Agent", USER_AGENT).
		Delete(fmt.Sprintf("%v/v1/projects/%s", config.INFISICAL_URL, url.PathEscape(projectID)))

	if err != nil {
		return ProjectDetails{}, NewGenericRequestError(operationCallDeleteProject, err)
	}

	if response.IsError() {
		return ProjectDetails{}, NewAPIErrorWithResponse(operationCallDeleteProject, response, nil)
	}

	return deleteResponse.Project, nil
}

func CallUpdateProject(httpClient *resty.Client, projectID string, request UpdateProjectRequest) (ProjectDetails, error) {
	var updateResponse UpdateProjectResponse
	response, err := httpClient.
		R().
		SetBody(request).
		SetResult(&updateResponse).
		SetHeader("User-Agent", USER_AGENT).
		Patch(fmt.Sprintf("%v/v1/projects/%s", config.INFISICAL_URL, url.PathEscape(projectID)))

	if err != nil {
		return ProjectDetails{}, NewGenericRequestError(operationCallUpdateProject, err)
	}

	if response.IsError() {
		return ProjectDetails{}, NewAPIErrorWithResponse(operationCallUpdateProject, response, nil)
	}

	return updateResponse.Project, nil
}

// CallGetProjectBySlug finds an active project in the token's organization; one pending deletion is a 404.
func CallGetProjectBySlug(httpClient *resty.Client, slug string) (ProjectSettings, error) {
	var project ProjectSettings
	response, err := httpClient.
		R().
		SetResult(&project).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/projects/slug/%s", config.INFISICAL_URL, url.PathEscape(slug)))

	if err != nil {
		return ProjectSettings{}, NewGenericRequestError(operationCallGetProjectBySlug, err)
	}

	if response.IsError() {
		return ProjectSettings{}, NewAPIErrorWithResponse(operationCallGetProjectBySlug, response, nil)
	}

	return project, nil
}

func CallGetPkiApplicationByName(httpClient *resty.Client, name string) (PkiApplication, error) {
	return getPkiApplication(httpClient, "by-name/"+url.PathEscape(name), "CallGetPkiApplicationByName")
}

func CallGetPkiApplicationByID(httpClient *resty.Client, applicationId string) (PkiApplication, error) {
	return getPkiApplication(httpClient, url.PathEscape(applicationId), "CallGetPkiApplicationByID")
}

func getPkiApplication(httpClient *resty.Client, path, operation string) (PkiApplication, error) {
	var applicationResponse GetPkiApplicationResponse
	response, err := httpClient.
		R().
		SetResult(&applicationResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/cert-manager/applications/%s", config.INFISICAL_URL, path))

	if err != nil {
		return PkiApplication{}, NewGenericRequestError(operation, err)
	}

	if response.IsError() {
		return PkiApplication{}, NewAPIErrorWithResponse(operation, response, nil)
	}

	return applicationResponse.Application, nil
}

func CallGetCertificateProfileBySlug(httpClient *resty.Client, projectId, slug string) (CertificateProfile, error) {
	var profileResponse GetCertificateProfileResponse
	response, err := httpClient.
		R().
		SetResult(&profileResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetQueryParam("projectId", projectId).
		Get(fmt.Sprintf("%v/v1/cert-manager/certificate-profiles/slug/%s", config.INFISICAL_URL, url.PathEscape(slug)))

	if err != nil {
		return CertificateProfile{}, NewGenericRequestError("CallGetCertificateProfileBySlug", err)
	}

	if response.IsError() {
		return CertificateProfile{}, NewAPIErrorWithResponse("CallGetCertificateProfileBySlug", response, nil)
	}

	return profileResponse.CertificateProfile, nil
}

func CallListPkiApplicationProfiles(httpClient *resty.Client, applicationId string) ([]PkiApplicationProfile, error) {
	var listResponse ListPkiApplicationProfilesResponse
	response, err := httpClient.
		R().
		SetResult(&listResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/cert-manager/applications/%s/profiles", config.INFISICAL_URL, url.PathEscape(applicationId)))

	if err != nil {
		return nil, NewGenericRequestError("CallListPkiApplicationProfiles", err)
	}

	if response.IsError() {
		return nil, NewAPIErrorWithResponse("CallListPkiApplicationProfiles", response, nil)
	}

	return listResponse.Profiles, nil
}

func CallIsAuthenticated(httpClient *resty.Client) bool {
	var workSpacesResponse GetWorkSpacesResponse
	response, err := httpClient.
		R().
		SetResult(&workSpacesResponse).
		SetHeader("User-Agent", USER_AGENT).
		Post(fmt.Sprintf("%v/v1/auth/checkAuth", config.INFISICAL_URL))

	if err != nil {
		return false
	}

	if response.IsError() {
		log.Debug().Msgf("%s: Unsuccessful response: [response=%v]", operationCallIsAuthenticated, response)
		return false
	}

	return true
}

func CallGetNewAccessTokenWithRefreshToken(httpClient *resty.Client, refreshToken string) (GetNewAccessTokenWithRefreshTokenResponse, error) {
	var newAccessToken GetNewAccessTokenWithRefreshTokenResponse
	response, err := httpClient.
		R().
		SetResult(&newAccessToken).
		SetHeader("User-Agent", USER_AGENT).
		SetCookie(&http.Cookie{
			Name:  "jid",
			Value: refreshToken,
		}).
		Post(fmt.Sprintf("%v/v1/auth/token", config.INFISICAL_URL))

	if err != nil {
		return GetNewAccessTokenWithRefreshTokenResponse{}, NewGenericRequestError(operationCallGetNewAccessTokenWithRefreshToken, err)
	}

	if response.IsError() {
		return GetNewAccessTokenWithRefreshTokenResponse{}, NewAPIErrorWithResponse(operationCallGetNewAccessTokenWithRefreshToken, response, nil)
	}

	return newAccessToken, nil
}

func CallGetFoldersV1(httpClient *resty.Client, request GetFoldersV1Request) (GetFoldersV1Response, error) {
	var foldersResponse GetFoldersV1Response
	httpRequest := httpClient.
		R().
		SetResult(&foldersResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetQueryParam("environment", request.Environment).
		SetQueryParam("workspaceId", request.WorkspaceId).
		SetQueryParam("directory", request.FoldersPath)

	response, err := httpRequest.Get(fmt.Sprintf("%v/v1/folders", config.INFISICAL_URL))

	if err != nil {
		return GetFoldersV1Response{}, NewGenericRequestError(operationCallGetFoldersV1, err)
	}

	if response.IsError() {
		return GetFoldersV1Response{}, NewAPIErrorWithResponse(operationCallGetFoldersV1, response, nil)
	}

	return foldersResponse, nil
}

func CallCreateFolderV1(httpClient *resty.Client, request CreateFolderV1Request) (CreateFolderV1Response, error) {
	var folderResponse CreateFolderV1Response
	httpRequest := httpClient.
		R().
		SetResult(&folderResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request)

	response, err := httpRequest.Post(fmt.Sprintf("%v/v1/folders", config.INFISICAL_URL))
	if err != nil {
		return CreateFolderV1Response{}, NewGenericRequestError(operationCallCreateFolderV1, err)
	}

	if response.IsError() {
		return CreateFolderV1Response{}, NewAPIErrorWithResponse(operationCallCreateFolderV1, response, nil)
	}

	return folderResponse, nil
}

func CallDeleteFolderV1(httpClient *resty.Client, request DeleteFolderV1Request) (DeleteFolderV1Response, error) {
	var folderResponse DeleteFolderV1Response

	httpRequest := httpClient.
		R().
		SetResult(&folderResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request)

	response, err := httpRequest.Delete(fmt.Sprintf("%v/v1/folders/%v", config.INFISICAL_URL, request.FolderName))
	if err != nil {
		return DeleteFolderV1Response{}, NewGenericRequestError(operationCallDeleteFolderV1, err)
	}

	if response.IsError() {
		return DeleteFolderV1Response{}, NewAPIErrorWithResponse(operationCallDeleteFolderV1, response, nil)
	}

	return folderResponse, nil
}

func CallListFolders(httpClient *resty.Client, projectID, environment, path string) ([]Folder, error) {
	var listResponse ListFoldersResponse
	response, err := httpClient.
		R().
		SetResult(&listResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetQueryParam("projectId", projectID).
		SetQueryParam("environment", environment).
		SetQueryParam("path", path).
		Get(fmt.Sprintf("%v/v2/folders", config.INFISICAL_URL))

	if err != nil {
		return nil, NewGenericRequestError(operationCallListFolders, err)
	}

	if response.IsError() {
		return nil, NewAPIErrorWithResponse(operationCallListFolders, response, nil)
	}

	return listResponse.Folders, nil
}

func CallCreateFolder(httpClient *resty.Client, request CreateFolderRequest) (Folder, error) {
	var folderResponse FolderResponse
	response, err := httpClient.
		R().
		SetBody(request).
		SetResult(&folderResponse).
		SetHeader("User-Agent", USER_AGENT).
		Post(fmt.Sprintf("%v/v2/folders", config.INFISICAL_URL))

	if err != nil {
		return Folder{}, NewGenericRequestError(operationCallCreateFolder, err)
	}

	if response.IsError() {
		return Folder{}, NewAPIErrorWithResponse(operationCallCreateFolder, response, nil)
	}

	return folderResponse.Folder, nil
}

func CallUpdateFolder(httpClient *resty.Client, folderID string, request UpdateFolderRequest) (Folder, error) {
	var folderResponse FolderResponse
	response, err := httpClient.
		R().
		SetBody(request).
		SetResult(&folderResponse).
		SetHeader("User-Agent", USER_AGENT).
		Patch(fmt.Sprintf("%v/v2/folders/%s", config.INFISICAL_URL, url.PathEscape(folderID)))

	if err != nil {
		return Folder{}, NewGenericRequestError(operationCallUpdateFolder, err)
	}

	if response.IsError() {
		return Folder{}, NewAPIErrorWithResponse(operationCallUpdateFolder, response, nil)
	}

	return folderResponse.Folder, nil
}

func CallDeleteFolder(httpClient *resty.Client, folderID string, request DeleteFolderRequest) (Folder, error) {
	var folderResponse FolderResponse
	response, err := httpClient.
		R().
		SetBody(request).
		SetResult(&folderResponse).
		SetHeader("User-Agent", USER_AGENT).
		Delete(fmt.Sprintf("%v/v2/folders/%s", config.INFISICAL_URL, url.PathEscape(folderID)))

	if err != nil {
		return Folder{}, NewGenericRequestError(operationCallDeleteFolder, err)
	}

	if response.IsError() {
		return Folder{}, NewAPIErrorWithResponse(operationCallDeleteFolder, response, nil)
	}

	return folderResponse.Folder, nil
}

func CallDeleteSecretsRawV3(httpClient *resty.Client, request DeleteSecretV3Request) error {

	var secretsResponse GetEncryptedSecretsV3Response
	response, err := httpClient.
		R().
		SetResult(&secretsResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Delete(fmt.Sprintf("%v/v3/secrets/raw/%s", config.INFISICAL_URL, request.SecretName))

	if err != nil {
		return NewGenericRequestError(operationCallDeleteSecretsV3, err)
	}

	if response.IsError() {
		additionalContext := "Please make sure your secret path, workspace and environment name are all correct."
		return NewAPIErrorWithResponse(operationCallDeleteSecretsV3, response, &additionalContext)
	}

	return nil
}

func CallCreateServiceToken(httpClient *resty.Client, request CreateServiceTokenRequest) (CreateServiceTokenResponse, error) {
	var createServiceTokenResponse CreateServiceTokenResponse
	response, err := httpClient.
		R().
		SetResult(&createServiceTokenResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v2/service-token/", config.INFISICAL_URL))

	if err != nil {
		return CreateServiceTokenResponse{}, NewGenericRequestError(operationCallCreateServiceToken, err)
	}

	if response.IsError() {
		return CreateServiceTokenResponse{}, NewAPIErrorWithResponse(operationCallCreateServiceToken, response, nil)
	}

	return createServiceTokenResponse, nil
}

func CallUniversalAuthLogin(httpClient *resty.Client, request UniversalAuthLoginRequest) (UniversalAuthLoginResponse, error) {
	var universalAuthLoginResponse UniversalAuthLoginResponse
	response, err := httpClient.
		R().
		SetResult(&universalAuthLoginResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/auth/universal-auth/login/", config.INFISICAL_URL))

	if err != nil {
		return UniversalAuthLoginResponse{}, NewGenericRequestError(operationCallUniversalAuthLogin, err)
	}

	if response.IsError() {
		return UniversalAuthLoginResponse{}, NewAPIErrorWithResponse(operationCallUniversalAuthLogin, response, nil)
	}

	return universalAuthLoginResponse, nil
}

func CallMachineIdentityRefreshAccessToken(httpClient *resty.Client, request UniversalAuthRefreshRequest) (UniversalAuthRefreshResponse, error) {
	var universalAuthRefreshResponse UniversalAuthRefreshResponse
	response, err := httpClient.
		R().
		SetResult(&universalAuthRefreshResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/auth/token/renew", config.INFISICAL_URL))

	if err != nil {
		return UniversalAuthRefreshResponse{}, NewGenericRequestError(operationCallMachineIdentityRefreshAccessToken, err)
	}

	if response.IsError() {
		return UniversalAuthRefreshResponse{}, NewAPIErrorWithResponse(operationCallMachineIdentityRefreshAccessToken, response, nil)
	}

	return universalAuthRefreshResponse, nil
}

func CallGetSecretsV4(httpClient *resty.Client, request GetSecretsV4Request) (GetSecretsV4Response, error) {
	var getRawSecretsV4Response GetSecretsV4Response
	req := httpClient.
		R().
		SetResult(&getRawSecretsV4Response).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		SetQueryParam("projectId", request.WorkspaceId).
		SetQueryParam("environment", request.Environment).
		SetQueryParam("secretPath", request.SecretPath).
		// v4 defaults these to true, so they must always be sent explicitly to honor a false flag
		SetQueryParam("includeImports", strconv.FormatBool(request.IncludeImport)).
		SetQueryParam("recursive", strconv.FormatBool(request.Recursive)).
		SetQueryParam("expandSecretReferences", strconv.FormatBool(request.ExpandSecretReferences)).
		// v4 resolves personal overrides server-side (Priority when true, NeverInclude when false)
		SetQueryParam("includePersonalOverrides", strconv.FormatBool(request.IncludePersonalOverrides))

	if request.TagSlugs != "" {
		req.SetQueryParam("tagSlugs", request.TagSlugs)
	}

	if request.ViewSecretValue != nil {
		req.SetQueryParam("viewSecretValue", strconv.FormatBool(*request.ViewSecretValue))
	}

	response, err := req.Get(fmt.Sprintf("%v/v4/secrets", config.INFISICAL_URL))

	if err != nil {
		return GetSecretsV4Response{}, NewGenericRequestError(operationCallGetRawSecretsV3, err)
	}

	if response.IsError() &&
		(strings.Contains(response.String(), "bot_not_found_error") ||
			strings.Contains(strings.ToLower(response.String()), "failed to find bot key") ||
			strings.Contains(strings.ToLower(response.String()), "bot is not active")) {
		additionalContext := fmt.Sprintf(`Project with id %s is incompatible with your current CLI version. Upgrade your project by visiting the project settings page. If you're self-hosting and project upgrade option isn't yet available, contact your administrator to upgrade your Infisical instance to the latest release.`, request.WorkspaceId)
		return GetSecretsV4Response{}, NewAPIErrorWithResponse(operationCallGetRawSecretsV3, response, &additionalContext)
	}

	if response.IsError() {
		return GetSecretsV4Response{}, NewAPIErrorWithResponse(operationCallGetRawSecretsV3, response, nil)
	}

	getRawSecretsV4Response.ETag = response.Header().Get(("etag"))

	return getRawSecretsV4Response, nil
}

func CallFetchSingleSecretByName(httpClient *resty.Client, request GetSecretV4ByNameRequest) (GetSecretV4ByNameResponse, error) {
	var getSecretV4ByNameResponse GetSecretV4ByNameResponse
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetResult(&getSecretV4ByNameResponse).
		SetBody(request).
		SetQueryParam("expandSecretReferences", "true").
		SetQueryParam("includeImports", "true").
		SetQueryParam("environment", request.Environment).
		SetQueryParam("secretPath", request.SecretPath).
		SetQueryParam("projectId", request.WorkspaceID).
		SetQueryParam("type", "shared").
		Get(fmt.Sprintf("%v/v4/secrets/%s", config.INFISICAL_URL, request.SecretName))

	if err != nil {
		return GetSecretV4ByNameResponse{}, NewGenericRequestError(operationCallFetchSingleSecretByName, err)
	}

	if response.IsError() {
		return GetSecretV4ByNameResponse{}, NewAPIErrorWithResponse(operationCallFetchSingleSecretByName, response, nil)
	}

	getSecretV4ByNameResponse.ETag = response.Header().Get(("etag"))

	return getSecretV4ByNameResponse, nil
}

func CallCreateDynamicSecretLeaseV1(httpClient *resty.Client, request CreateDynamicSecretLeaseV1Request) (CreateDynamicSecretLeaseV1Response, error) {
	var createDynamicSecretLeaseResponse CreateDynamicSecretLeaseV1Response
	response, err := httpClient.
		R().
		SetResult(&createDynamicSecretLeaseResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/dynamic-secrets/leases", config.INFISICAL_URL))

	if err != nil {
		return CreateDynamicSecretLeaseV1Response{}, fmt.Errorf("CreateDynamicSecretLeaseV1: Unable to complete api request [err=%w]", err)
	}

	if response.IsError() {
		return CreateDynamicSecretLeaseV1Response{}, fmt.Errorf("CreateDynamicSecretLeaseV1: Unsuccessful response [%v %v] [status-code=%v] [response=%v]", response.Request.Method, response.Request.URL, response.StatusCode(), response.String())
	}

	return createDynamicSecretLeaseResponse, nil
}

func CallRevokeDynamicSecretLeaseV1(httpClient *resty.Client, request RevokeDynamicSecretLeaseV1Request) (RevokeDynamicSecretLeaseV1Response, error) {
	var res RevokeDynamicSecretLeaseV1Response
	response, err := httpClient.
		R().
		SetResult(&res).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Delete(fmt.Sprintf("%v/v1/dynamic-secrets/leases/%s", config.INFISICAL_URL, request.LeaseID))

	if err != nil {
		return RevokeDynamicSecretLeaseV1Response{}, NewGenericRequestError("CallRevokeDynamicSecretLeaseV1", err)
	}
	if response.IsError() {
		return RevokeDynamicSecretLeaseV1Response{}, NewAPIErrorWithResponse("CallRevokeDynamicSecretLeaseV1", response, nil)
	}
	return res, nil
}

func CallGetDynamicSecretLeaseV1(httpClient *resty.Client, request GetDynamicSecretLeaseV1Request) (GetDynamicSecretLeaseV1Response, error) {
	var getDynamicSecretLeaseResponse GetDynamicSecretLeaseV1Response
	response, err := httpClient.
		R().
		SetResult(&getDynamicSecretLeaseResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetQueryParam("environmentSlug", request.Environment).
		SetQueryParam("projectSlug", request.ProjectSlug).
		SetQueryParam("secretPath", request.SecretPath).
		Get(fmt.Sprintf("%v/v1/dynamic-secrets/leases/%s", config.INFISICAL_URL, request.LeaseID))

	if err != nil {
		return GetDynamicSecretLeaseV1Response{}, fmt.Errorf("CallGetDynamicSecretLeaseV1: Unable to complete api request [err=%w]", err)
	}

	if response.IsError() {
		if response.StatusCode() == http.StatusNotFound {
			return GetDynamicSecretLeaseV1Response{}, ErrNotFound
		}
		return GetDynamicSecretLeaseV1Response{}, fmt.Errorf("CallGetDynamicSecretLeaseV1: Unsuccessful response [status-code=%v] [response=%v]", response.StatusCode(), response.String())
	}

	return getDynamicSecretLeaseResponse, nil
}

func CallCreateRawSecretsV3(httpClient *resty.Client, request CreateRawSecretV3Request) error {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v3/secrets/raw/%s", config.INFISICAL_URL, request.SecretName))

	if err != nil {
		return NewGenericRequestError(operationCallCreateRawSecretsV3, err)
	}

	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallCreateRawSecretsV3, response, nil)
	}

	return nil
}

func CallUpdateRawSecretsV3(httpClient *resty.Client, request UpdateRawSecretByNameV3Request) error {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Patch(fmt.Sprintf("%v/v3/secrets/raw/%s", config.INFISICAL_URL, request.SecretName))

	if err != nil {
		return NewGenericRequestError(operationCallUpdateRawSecretsV3, err)
	}

	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallUpdateRawSecretsV3, response, nil)
	}

	return nil
}

// Returns Infisical's Date header, zero when absent, so the caller can measure clock skew.
func CallGatewayHeartBeatV2(httpClient *resty.Client, request GatewayHeartbeatRequest) (time.Time, error) {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v2/gateways/heartbeat", config.INFISICAL_URL))

	if err != nil {
		return time.Time{}, NewGenericRequestError(operationCallGatewayHeartBeatV2, err)
	}

	serverDate, _ := http.ParseTime(response.Header().Get("Date"))
	if response.IsError() {
		return serverDate, NewAPIErrorWithResponse(operationCallGatewayHeartBeatV2, response, nil)
	}

	return serverDate, nil
}

func CallGatewayMetricsReportV2(ctx context.Context, httpClient *resty.Client, request GatewayMetricsReportRequest) error {
	response, err := httpClient.
		R().
		SetContext(ctx).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v2/gateways/metrics", config.INFISICAL_URL))

	if err != nil {
		return NewGenericRequestError(operationCallGatewayMetricsReportV2, err)
	}

	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallGatewayMetricsReportV2, response, nil)
	}

	return nil
}

func CallOrgRelayHeartBeat(httpClient *resty.Client, request RelayHeartbeatRequest) error {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/relays/heartbeat-org-relay", config.INFISICAL_URL))

	if err != nil {
		return NewGenericRequestError(operationCallOrgRelayHeartBeat, err)
	}

	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallOrgRelayHeartBeat, response, nil)
	}

	return nil
}

func CallInstanceRelayHeartBeat(httpClient *resty.Client, request RelayHeartbeatRequest) error {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/relays/heartbeat-instance-relay", config.INFISICAL_URL))

	if err != nil {
		return NewGenericRequestError(operationCallInstanceRelayHeartBeat, err)
	}

	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallInstanceRelayHeartBeat, response, nil)
	}

	return nil
}

func CallBootstrapInstance(httpClient *resty.Client, request BootstrapInstanceRequest) (BootstrapInstanceResponse, error) {
	var resBody BootstrapInstanceResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/admin/bootstrap", request.Domain))

	if err != nil {
		return BootstrapInstanceResponse{}, NewGenericRequestError(operationCallBootstrapInstance, err)
	}

	if response.IsError() {
		return BootstrapInstanceResponse{}, NewAPIErrorWithResponse(operationCallBootstrapInstance, response, nil)
	}

	return resBody, nil
}

func CallRegisterInstanceRelay(httpClient *resty.Client, request RegisterRelayRequest) (RegisterRelayResponse, error) {
	var resBody RegisterRelayResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/relays/register-instance-relay", config.INFISICAL_URL))

	if err != nil {
		return RegisterRelayResponse{}, NewGenericRequestError(operationCallRegisterInstanceRelay, err)
	}

	if response.IsError() {
		return RegisterRelayResponse{}, NewAPIErrorWithResponse(operationCallRegisterInstanceRelay, response, nil)
	}

	return resBody, nil
}

func CallRegisterRelay(httpClient *resty.Client, request RegisterRelayRequest) (RegisterRelayResponse, error) {
	var resBody RegisterRelayResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/relays/register-org-relay", config.INFISICAL_URL))

	if err != nil {
		return RegisterRelayResponse{}, NewGenericRequestError(operationCallRegisterOrgRelay, err)
	}

	if response.IsError() {
		return RegisterRelayResponse{}, NewAPIErrorWithResponse(operationCallRegisterOrgRelay, response, nil)
	}

	return resBody, nil
}

func CallGetRelays(httpClient *resty.Client) (GetRelaysResponse, error) {
	var resBody GetRelaysResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/relays", config.INFISICAL_URL))

	if err != nil {
		return GetRelaysResponse{}, NewGenericRequestError(operationCallGetOrgRelays, err)
	}

	if response.IsError() {
		return GetRelaysResponse{}, NewAPIErrorWithResponse(operationCallGetOrgRelays, response, nil)
	}

	return resBody, nil
}

func CallRelayLogin(httpClient *resty.Client, request RelayLoginRequest) (RelayLoginResponse, error) {
	var resBody RelayLoginResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v2/relays/login", config.INFISICAL_URL))

	if err != nil {
		return RelayLoginResponse{}, NewGenericRequestError(operationCallRelayLogin, err)
	}

	if response.IsError() {
		return RelayLoginResponse{}, NewAPIErrorWithResponse(operationCallRelayLogin, response, nil)
	}

	return resBody, nil
}

func CallKmipServerLogin(httpClient *resty.Client, request KmipServerLoginRequest) (KmipServerLoginResponse, error) {
	var resBody KmipServerLoginResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/kmip/servers/login", config.INFISICAL_URL))

	if err != nil {
		return KmipServerLoginResponse{}, NewGenericRequestError(operationCallKmipServerLogin, err)
	}

	if response.IsError() {
		return KmipServerLoginResponse{}, NewAPIErrorWithResponse(operationCallKmipServerLogin, response, nil)
	}

	return resBody, nil
}

func CallRelayConnect(httpClient *resty.Client) (RelayConnectResponse, error) {
	var resBody RelayConnectResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		Post(fmt.Sprintf("%v/v2/relays/connect", config.INFISICAL_URL))

	if err != nil {
		return RelayConnectResponse{}, NewGenericRequestError(operationCallRelayConnect, err)
	}

	if response.IsError() {
		return RelayConnectResponse{}, NewAPIErrorWithResponse(operationCallRelayConnect, response, nil)
	}

	return resBody, nil
}

func CallRelayHeartbeatV2(httpClient *resty.Client) error {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		Post(fmt.Sprintf("%v/v2/relays/heartbeat", config.INFISICAL_URL))

	if err != nil {
		return NewGenericRequestError(operationCallRelayHeartbeatV2, err)
	}

	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallRelayHeartbeatV2, response, nil)
	}

	return nil
}

func CallConnectGateway(httpClient *resty.Client, request ConnectGatewayRequest) (RegisterGatewayResponse, error) {
	var resBody RegisterGatewayResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v3/gateways/connect", config.INFISICAL_URL))

	if err != nil {
		return RegisterGatewayResponse{}, NewGenericRequestError(operationCallConnectGateway, err)
	}

	if response.IsError() {
		return RegisterGatewayResponse{}, NewAPIErrorWithResponse(operationCallConnectGateway, response, nil)
	}

	return resBody, nil
}

func CallRegisterGateway(httpClient *resty.Client, request RegisterGatewayRequest) (RegisterGatewayResponse, error) {
	var resBody RegisterGatewayResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v2/gateways", config.INFISICAL_URL))

	if err != nil {
		return RegisterGatewayResponse{}, NewGenericRequestError(operationCallRegisterGateway, err)
	}

	if response.IsError() {
		return RegisterGatewayResponse{}, NewAPIErrorWithResponse(operationCallRegisterGateway, response, nil)
	}

	return resBody, nil
}

func CallEnrollGateway(httpClient *resty.Client, request EnrollGatewayRequest) (EnrollGatewayResponse, error) {
	var resBody EnrollGatewayResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v3/gateways/token-auth/enroll", config.INFISICAL_URL))

	if err != nil {
		return EnrollGatewayResponse{}, NewGenericRequestError(operationCallEnrollGateway, err)
	}

	if response.IsError() {
		return EnrollGatewayResponse{}, NewAPIErrorWithResponse(operationCallEnrollGateway, response, nil)
	}

	return resBody, nil
}

func CallGatewayLogin(httpClient *resty.Client, request any) (GatewayLoginResponse, error) {
	var resBody GatewayLoginResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v3/gateways/login", config.INFISICAL_URL))

	if err != nil {
		return GatewayLoginResponse{}, NewGenericRequestError(operationCallGatewayLogin, err)
	}

	if response.IsError() {
		return GatewayLoginResponse{}, NewAPIErrorWithResponse(operationCallGatewayLogin, response, nil)
	}

	return resBody, nil
}

func CallPAMAccess(httpClient *resty.Client, request PAMAccessRequest) (PAMAccessResponse, error) {
	var pamAccessResponse PAMAccessResponse
	response, err := httpClient.
		R().
		SetResult(&pamAccessResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/pam/accounts/access", config.INFISICAL_URL))

	if err != nil {
		return PAMAccessResponse{}, NewGenericRequestError(operationCallPAMAccess, err)
	}

	if response.IsError() {
		return PAMAccessResponse{}, NewAPIErrorWithResponse(operationCallPAMAccess, response, nil)
	}

	if serverTime, err := http.ParseTime(response.Header().Get("Date")); err == nil {
		pamAccessResponse.ServerTime = serverTime
	}
	return pamAccessResponse, nil
}

// CallPAMListAccessibleAccounts lists the PAM accounts the caller can see, one page at a time.
// This is a read-only lookup: it does not create a session. The PAM project is resolved
// server-side from the caller's organization, so no project ID is sent.
func CallPAMListAccessibleAccounts(httpClient *resty.Client, offset, limit int, search string) (PAMAccessibleAccountsResponse, error) {
	var accessibleAccountsResponse PAMAccessibleAccountsResponse
	params := map[string]string{
		"offset": strconv.Itoa(offset),
		"limit":  strconv.Itoa(limit),
	}
	if search != "" {
		params["search"] = search
	}
	response, err := httpClient.
		R().
		SetResult(&accessibleAccountsResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetQueryParams(params).
		Get(fmt.Sprintf("%v/v1/pam/accounts/accessible", config.INFISICAL_URL))

	if err != nil {
		return PAMAccessibleAccountsResponse{}, NewGenericRequestError(operationCallPAMListAccessibleAccounts, err)
	}

	if response.IsError() {
		return PAMAccessibleAccountsResponse{}, NewAPIErrorWithResponse(operationCallPAMListAccessibleAccounts, response, nil)
	}

	return accessibleAccountsResponse, nil
}

func CallPAMAccessApprovalRequest(httpClient *resty.Client, request PAMAccessApprovalRequest) (PAMAccessApprovalRequestResponse, error) {
	var pamAccessApprovalRequestResponse PAMAccessApprovalRequestResponse
	response, err := httpClient.
		R().
		SetResult(&pamAccessApprovalRequestResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/approval-policies/pam-access/requests", config.INFISICAL_URL))

	if err != nil {
		return PAMAccessApprovalRequestResponse{}, NewGenericRequestError(operationCallPAMAccessApprovalRequest, err)
	}

	if response.IsError() {
		return PAMAccessApprovalRequestResponse{}, NewAPIErrorWithResponse(operationCallPAMAccessApprovalRequest, response, nil)
	}

	return pamAccessApprovalRequestResponse, nil
}

func CallPAMCreateAccessRequest(httpClient *resty.Client, request PAMCreateAccessRequestBody) (PAMCreateAccessRequestResponse, error) {
	var pamCreateAccessRequestResponse PAMCreateAccessRequestResponse
	response, err := httpClient.
		R().
		SetResult(&pamCreateAccessRequestResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/pam/access-requests", config.INFISICAL_URL))

	if err != nil {
		return PAMCreateAccessRequestResponse{}, NewGenericRequestError(operationCallPAMCreateAccessRequest, err)
	}

	if response.IsError() {
		return PAMCreateAccessRequestResponse{}, NewAPIErrorWithResponse(operationCallPAMCreateAccessRequest, response, nil)
	}

	return pamCreateAccessRequestResponse, nil
}

func CallPAMCheckDevice(httpClient *resty.Client, request PAMCheckDeviceRequest) (PAMCheckDeviceResponse, error) {
	var checkDeviceResponse PAMCheckDeviceResponse
	response, err := httpClient.
		R().
		SetResult(&checkDeviceResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/pam/device-verifications/check", config.INFISICAL_URL))

	if err != nil {
		return PAMCheckDeviceResponse{}, NewGenericRequestError(operationCallPAMCheckDevice, err)
	}

	if response.IsError() {
		return PAMCheckDeviceResponse{}, NewAPIErrorWithResponse(operationCallPAMCheckDevice, response, nil)
	}

	return checkDeviceResponse, nil
}

func CallPAMCompleteDeviceVerification(httpClient *resty.Client, request PAMCompleteDeviceVerificationRequest) (PAMDeviceVerificationResponse, error) {
	var verificationResponse PAMDeviceVerificationResponse
	response, err := httpClient.
		R().
		SetResult(&verificationResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/pam/device-verifications/complete", config.INFISICAL_URL))

	if err != nil {
		return PAMDeviceVerificationResponse{}, NewGenericRequestError(operationCallPAMCompleteDeviceVerification, err)
	}

	if response.IsError() {
		return PAMDeviceVerificationResponse{}, NewAPIErrorWithResponse(operationCallPAMCompleteDeviceVerification, response, nil)
	}

	return verificationResponse, nil
}

func CallPAMGetDeviceVerification(httpClient *resty.Client, verificationId string) (PAMDeviceVerificationResponse, error) {
	var verificationResponse PAMDeviceVerificationResponse
	response, err := httpClient.
		R().
		SetResult(&verificationResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/pam/device-verifications/%s", config.INFISICAL_URL, url.PathEscape(verificationId)))

	if err != nil {
		return PAMDeviceVerificationResponse{}, NewGenericRequestError(operationCallPAMGetDeviceVerification, err)
	}

	if response.IsError() {
		return PAMDeviceVerificationResponse{}, NewAPIErrorWithResponse(operationCallPAMGetDeviceVerification, response, nil)
	}

	return verificationResponse, nil
}

func CallPAMSessionCredentials(httpClient *resty.Client, sessionId string) (PAMSessionCredentialsResponse, error) {
	var pamSessionCredentialsResponse PAMSessionCredentialsResponse
	response, err := httpClient.
		R().
		SetResult(&pamSessionCredentialsResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/pam/sessions/%s/credentials", config.INFISICAL_URL, sessionId))

	if err != nil {
		return PAMSessionCredentialsResponse{}, NewGenericRequestError(operationCallPAMSessionCredentials, err)
	}

	if response.IsError() {
		return PAMSessionCredentialsResponse{}, NewAPIErrorWithResponse(operationCallPAMSessionCredentials, response, nil)
	}

	return pamSessionCredentialsResponse, nil
}

func CallGetPamSessionKey(httpClient *resty.Client) (string, error) {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v2/gateways/pam-session-key", config.INFISICAL_URL))

	if err != nil {
		return "", NewGenericRequestError(operationCallGetPamSessionKey, err)
	}

	if response.IsError() {
		return "", NewAPIErrorWithResponse(operationCallGetPamSessionKey, response, nil)
	}

	return base64.StdEncoding.EncodeToString(response.Body()), nil
}

func CallUploadPamSessionLogs(httpClient *resty.Client, sessionId string, request UploadPAMSessionLogsRequest) error {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/pam/sessions/%s/logs", config.INFISICAL_URL, sessionId))

	if err != nil {
		return NewGenericRequestError(operationCallUploadPamSessionLog, err)
	}

	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallUploadPamSessionLog, response, nil)
	}

	return nil
}

func CallPAMSessionChunkPresignedPut(
	httpClient *resty.Client,
	sessionId, uploadToken string,
	req ChunkPresignedPutRequest,
) (ChunkPresignedPutResponse, error) {
	var resp ChunkPresignedPutResponse
	httpResp, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetHeader("X-Gateway-Upload-Token", uploadToken).
		SetBody(req).
		SetResult(&resp).
		Post(fmt.Sprintf("%v/v1/pam/sessions/%s/chunks/presigned-put", config.INFISICAL_URL, sessionId))
	if err != nil {
		return ChunkPresignedPutResponse{}, NewGenericRequestError(operationCallPAMSessionChunkPresignedPut, err)
	}
	if httpResp.IsError() {
		return ChunkPresignedPutResponse{}, NewAPIErrorWithResponse(operationCallPAMSessionChunkPresignedPut, httpResp, nil)
	}
	return resp, nil
}

func CallPAMSessionChunkMetadata(
	httpClient *resty.Client,
	sessionId, uploadToken string,
	req ChunkMetadataRequest,
) error {
	httpResp, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetHeader("X-Gateway-Upload-Token", uploadToken).
		SetBody(req).
		Post(fmt.Sprintf("%v/v1/pam/sessions/%s/chunks", config.INFISICAL_URL, sessionId))
	if err != nil {
		return NewGenericRequestError(operationCallPAMSessionChunkMetadata, err)
	}
	if httpResp.IsError() {
		return NewAPIErrorWithResponse(operationCallPAMSessionChunkMetadata, httpResp, nil)
	}
	return nil
}

func CallUploadPamSessionEventBatch(httpClient *resty.Client, sessionId string, startOffset int64, data []byte) error {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		SetHeader("Content-Type", "application/octet-stream").
		SetBody(data).
		Post(fmt.Sprintf("%v/v1/pam/sessions/%s/event-batches?startOffset=%d", config.INFISICAL_URL, sessionId, startOffset))

	if err != nil {
		return NewGenericRequestError(operationCallUploadPamSessionEventBatch, err)
	}
	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallUploadPamSessionEventBatch, response, nil)
	}
	return nil
}

func CallPAMSessionTermination(httpClient *resty.Client, sessionId string) error {
	response, err := httpClient.
		R().
		SetHeader("User-Agent", USER_AGENT).
		Post(fmt.Sprintf("%v/v1/pam/sessions/%s/end", config.INFISICAL_URL, sessionId))

	if err != nil {
		return NewGenericRequestError(operationCallPAMSessionTermination, err)
	}

	if response.IsError() {
		return NewAPIErrorWithResponse(operationCallPAMSessionTermination, response, nil)
	}

	return nil
}

func CallGetMFASessionStatus(httpClient *resty.Client, mfaSessionId string) (MFASessionStatusResponse, error) {
	var mfaSessionStatusResponse MFASessionStatusResponse
	response, err := httpClient.
		R().
		SetResult(&mfaSessionStatusResponse).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v2/mfa-sessions/%s/status", config.INFISICAL_URL, mfaSessionId))

	if err != nil {
		return MFASessionStatusResponse{}, NewGenericRequestError(operationCallGetMFASessionStatus, err)
	}

	if response.IsError() {
		return MFASessionStatusResponse{}, NewAPIErrorWithResponse(operationCallGetMFASessionStatus, response, nil)
	}

	return mfaSessionStatusResponse, nil
}

func CallIssueCertificate(httpClient *resty.Client, request IssueCertificateRequest) (*CertificateResponse, error) {
	var resBody CertificateResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/cert-manager/certificates", config.INFISICAL_URL))

	if err != nil {
		return nil, NewGenericRequestError(operationCallIssueCertificate, err)
	}

	if response.IsError() {
		return nil, NewAPIErrorWithResponse(operationCallIssueCertificate, response, nil)
	}

	return &resBody, nil
}

func CallRetrieveCertificate(ctx context.Context, httpClient *resty.Client, certificateId string) (*RetrieveCertificateResponse, error) {
	var resBody RetrieveCertificateResponse
	response, err := httpClient.
		R().
		SetContext(ctx).
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/cert-manager/certificates/%s", config.INFISICAL_URL, certificateId))

	if err != nil {
		return nil, NewGenericRequestError(operationCallRetrieveCertificate, err)
	}

	if response.IsError() {
		return nil, NewAPIErrorWithResponse(operationCallRetrieveCertificate, response, nil)
	}

	return &resBody, nil
}

func CallGetCertificateBundle(httpClient *resty.Client, certificateId string) (*CertificateBundleResponse, error) {
	var resBody CertificateBundleResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/cert-manager/certificates/%s/bundle", config.INFISICAL_URL, certificateId))

	if err != nil {
		return nil, NewGenericRequestError(operationCallGetCertificateBundle, err)
	}

	if response.IsError() {
		return nil, NewAPIErrorWithResponse(operationCallGetCertificateBundle, response, nil)
	}

	return &resBody, nil
}

func CallGetCertificateBody(httpClient *resty.Client, certificateId string) (*CertificateBodyResponse, error) {
	var resBody CertificateBodyResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/cert-manager/certificates/%s/certificate", config.INFISICAL_URL, certificateId))

	if err != nil {
		return nil, NewGenericRequestError(operationCallGetCertificateBody, err)
	}

	if response.IsError() {
		return nil, NewAPIErrorWithResponse(operationCallGetCertificateBody, response, nil)
	}

	return &resBody, nil
}

func CallRenewCertificate(httpClient *resty.Client, certificateId string, request RenewCertificateRequest) (*RenewCertificateResponse, error) {
	var resBody RenewCertificateResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/cert-manager/certificates/%s/renew", config.INFISICAL_URL, certificateId))

	if err != nil {
		return nil, NewGenericRequestError(operationCallRenewCertificate, err)
	}

	if response.IsError() {
		return nil, NewAPIErrorWithResponse(operationCallRenewCertificate, response, nil)
	}

	return &resBody, nil
}

func CallGetCertificateRequest(ctx context.Context, httpClient *resty.Client, certificateRequestId string) (*GetCertificateRequestResponse, error) {
	var resBody GetCertificateRequestResponse
	response, err := httpClient.
		R().
		SetContext(ctx).
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/cert-manager/certificates/certificate-requests/%s", config.INFISICAL_URL, certificateRequestId))

	if err != nil {
		return nil, NewGenericRequestError(operationCallGetCertificateRequest, err)
	}

	if response.IsError() {
		return nil, NewAPIErrorWithResponse(operationCallGetCertificateRequest, response, nil)
	}

	return &resBody, nil
}

func GetTagBySlug(httpClient *resty.Client, projectId string, tagSlug string) (SecretTag, error) {
	var resBody GetTagBySlugResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/projects/%s/tags/slug/%s", config.INFISICAL_URL, url.PathEscape(projectId), url.PathEscape(tagSlug)))

	if err != nil {
		return SecretTag{}, NewGenericRequestError("GetTagBySlug", err)
	}

	if response.IsError() {
		return SecretTag{}, NewAPIErrorWithResponse("GetTagBySlug", response, nil)
	}

	return resBody.Tag, nil
}

func CreateTag(httpClient *resty.Client, projectId string, request CreateTagRequest) (SecretTag, error) {
	var resBody CreateTagResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%s/v1/projects/%s/tags", config.INFISICAL_URL, url.PathEscape(projectId)))

	if err != nil {
		return SecretTag{}, NewGenericRequestError("CreateTag", err)
	}

	if response.IsError() {
		return SecretTag{}, NewAPIErrorWithResponse("CreateTag", response, nil)
	}

	return resBody.Tag, nil
}

func CallListPkiApplications(httpClient *resty.Client, offset, limit int) (ListPkiApplicationsResponse, error) {
	var listResponse ListPkiApplicationsResponse
	response, err := httpClient.
		R().
		SetResult(&listResponse).
		SetHeader("User-Agent", USER_AGENT).
		SetQueryParam("offset", fmt.Sprint(offset)).
		SetQueryParam("limit", fmt.Sprint(limit)).
		Get(fmt.Sprintf("%v/v1/cert-manager/applications", config.INFISICAL_URL))

	if err != nil {
		return ListPkiApplicationsResponse{}, NewGenericRequestError("CallListPkiApplications", err)
	}

	if response.IsError() {
		return ListPkiApplicationsResponse{}, NewAPIErrorWithResponse("CallListPkiApplications", response, nil)
	}

	return listResponse, nil
}

func CallSearchCertificates(httpClient *resty.Client, request SearchCertificatesRequest) (SearchCertificatesResponse, error) {
	var resBody SearchCertificatesResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/cert-manager/certificates/search", config.INFISICAL_URL))

	if err != nil {
		return SearchCertificatesResponse{}, NewGenericRequestError("CallSearchCertificates", err)
	}

	if response.IsError() {
		return SearchCertificatesResponse{}, NewAPIErrorWithResponse("CallSearchCertificates", response, nil)
	}

	return resBody, nil
}

func CallSearchCertificateRequests(httpClient *resty.Client, request SearchCertificateRequestsRequest) (SearchCertificateRequestsResponse, error) {
	var resBody SearchCertificateRequestsResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/cert-manager/certificates/certificate-requests/search", config.INFISICAL_URL))

	if err != nil {
		return SearchCertificateRequestsResponse{}, NewGenericRequestError("CallSearchCertificateRequests", err)
	}

	if response.IsError() {
		return SearchCertificateRequestsResponse{}, NewAPIErrorWithResponse("CallSearchCertificateRequests", response, nil)
	}

	return resBody, nil
}

// CallRevokeCertificate returns 200 with status "revoked", or 202 with status "pending_approval" and
// an approvalRequestId when the certificate's application requires approval to revoke.
func CallRevokeCertificate(httpClient *resty.Client, certificateId string, request RevokeCertificateRequest) (RevokeCertificateResponse, error) {
	var resBody RevokeCertificateResponse
	response, err := httpClient.
		R().
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		SetBody(request).
		Post(fmt.Sprintf("%v/v1/cert-manager/certificates/%s/revoke", config.INFISICAL_URL, url.PathEscape(certificateId)))

	if err != nil {
		return RevokeCertificateResponse{}, NewGenericRequestError("CallRevokeCertificate", err)
	}

	if response.IsError() {
		return RevokeCertificateResponse{}, NewAPIErrorWithResponse("CallRevokeCertificate", response, nil)
	}

	return resBody, nil
}

func CallGetCertificateRevocationApproval(ctx context.Context, httpClient *resty.Client, approvalRequestId string) (ApprovalRequestStatus, error) {
	var resBody GetApprovalRequestResponse
	response, err := httpClient.
		R().
		SetContext(ctx).
		SetResult(&resBody).
		SetHeader("User-Agent", USER_AGENT).
		Get(fmt.Sprintf("%v/v1/approval-policies/cert-revocation/requests/%s", config.INFISICAL_URL, url.PathEscape(approvalRequestId)))

	if err != nil {
		return ApprovalRequestStatus{}, NewGenericRequestError("CallGetCertificateRevocationApproval", err)
	}

	if response.IsError() {
		return ApprovalRequestStatus{}, NewAPIErrorWithResponse("CallGetCertificateRevocationApproval", response, nil)
	}

	return resBody.Request, nil
}

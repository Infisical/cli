package pam

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/infisical/cli/e2e-tests/packages/client"
	"github.com/stretchr/testify/require"
)

func TestPAM_AzureBlobRecording(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	infra := SetupPAMInfra(t, ctx, WithAzurite())
	LoginUser(t, ctx, infra)
	CreateAzuriteContainer(t, ctx)
	connectionId := CreateAzuriteAppConnection(t, ctx, infra)

	folderName := "azure-folder"
	folderId := CreatePamFolder(t, ctx, infra, folderName)
	templateId := CreateAzureRecordingPamTemplate(t, ctx, infra, "azure-ssh-template", client.CreatePamAccountTemplateJSONBodyTypeSsh, connectionId)

	_, sshHost, sshPort := startSSHContainer(t, ctx, map[string]string{})
	accountName := "azure-ssh-account"
	CreatePamAccount(t, ctx, infra, "ssh", accountName, folderId, templateId,
		map[string]interface{}{"host": sshHost, "port": sshPort},
		map[string]interface{}{"authMethod": "password", "username": sshUser, "password": sshPassword})

	marker := "recorded-to-azure-blob"
	pamCmd := runSSHSessionAndVerify(t, ctx, infra, folderName, accountName, "echo "+marker, marker)

	sessionId := FindPamSessionId(t, ctx, infra, accountName)
	EndPamAccess(t, infra, pamCmd)
	playback := WaitForSessionRecording(t, ctx, infra, sessionId)
	require.Equal(t, "azure-blob", playback.StorageBackend)

	type sshEvent struct {
		Data []byte `json:"data"`
	}
	var recorded strings.Builder
	for _, event := range ReadSessionRecording[sshEvent](t, ctx, infra, sessionId, playback) {
		recorded.Write(event.Data)
	}
	require.Contains(t, recorded.String(), marker, "the recording read back from Azurite should hold the command's output")
	slog.Info("Azure Blob Storage session recording verified", "sessionId", sessionId,
		"chunks", len(playback.Chunks))
}

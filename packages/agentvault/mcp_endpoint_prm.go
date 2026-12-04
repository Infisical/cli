package agentvault

import (
	"net/http"
)

const mcpResourceName = "Infisical Agent Vault"

// servePRM answers the RFC 9728 protected resource metadata an MCP client reads to find where to sign in. Served
// at the path-specific location and at the root, which clients try next. Built from Infisical's settings only.
func (e *mcpEndpoint) servePRM(w http.ResponseWriter, r *http.Request, cfg MCPConfig) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body := marshalJSONRPC(map[string]any{
		"resource":                 mcpResourceURL(cfg),
		"authorization_servers":    []string{cfg.AuthorizationServer},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            mcpResourceName,
	})
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "max-age=300")
	// Public metadata, which browser-based clients read from another origin.
	h.Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

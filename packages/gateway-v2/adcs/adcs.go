// Package adcs implements a Microsoft AD CS client that speaks the native
// Windows Client Certificate Enrollment Protocol (MS-WCCE) over DCOM/RPC.
//
// It is used by the gateway to discover certificate templates, read the CA
// chain, and enroll certificates on behalf of the Infisical control plane,
// which sits outside the customer network and cannot speak DCOM directly.
//
// The connection is authenticated with the supplied Windows credentials and
// sealed with RPC packet privacy (encryption + integrity), so no TLS or server
// certificate is involved. Only the ICertRequestD2 interface is bound: binding
// the older ICertRequestD first makes D2 calls resolve to the wrong interface
// and fail with RPC_S_UNKNOWN_IF.
package adcs

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"

	config "github.com/oiweiwei/go-msrpc/config"
	"github.com/oiweiwei/go-msrpc/dcerpc"
	"github.com/oiweiwei/go-msrpc/midl/uuid"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"

	"github.com/oiweiwei/go-msrpc/msrpc/dcom"
	iactivation "github.com/oiweiwei/go-msrpc/msrpc/dcom/iactivation/v0"
	iobjectexporter "github.com/oiweiwei/go-msrpc/msrpc/dcom/iobjectexporter/v0"
	"github.com/oiweiwei/go-msrpc/msrpc/dtyp"
	"github.com/oiweiwei/go-msrpc/msrpc/dtyp/filetime"

	icertadmind "github.com/oiweiwei/go-msrpc/msrpc/dcom/csra/icertadmind/v0"
	"github.com/oiweiwei/go-msrpc/msrpc/dcom/wcce"
	icertrequestd2 "github.com/oiweiwei/go-msrpc/msrpc/dcom/wcce/icertrequestd2/v0"
	winreg "github.com/oiweiwei/go-msrpc/msrpc/rrp/winreg/v1"

	"github.com/oiweiwei/go-msrpc/msrpc/erref/hresult"
	_ "github.com/oiweiwei/go-msrpc/msrpc/erref/ntstatus"
	_ "github.com/oiweiwei/go-msrpc/msrpc/erref/win32"

	"go.mozilla.org/pkcs7"
)

// clsidCertRequestD and clsidCertAdminD are the DCOM coclass CLSIDs that
// IActivation::RemoteActivation needs. go-msrpc ships the interface IIDs but not these, so
// they are the fixed GUIDs from the specs.

// CCertRequestD (MS-WCCE section 1.9): enrollment via ICertRequestD/D2.
var clsidCertRequestD = uuid.MustParse("d99e6e74-fc88-11d0-b498-00a0c90312f3")

// CCertAdminD (MS-CSRA section 2.1): administration via ICertAdminD/D2, used here for revocation.
var clsidCertAdminD = uuid.MustParse("d99e6e73-fc88-11d0-b498-00a0c90312f3")

// ErrConnect marks a failure to reach or authenticate to the CA host (as opposed to a CA-level
// rejection of the operation). Handlers collapse it to a generic message so the internal CA
// host/port is never echoed back to the control plane.
var ErrConnect = errors.New("failed to connect to the ADCS host")

// ErrNTLMRefused marks an NTLM sign-in the CA refused outright, which is how a domain that restricts NTLM shows up.
var ErrNTLMRefused = errors.New("the ADCS host refused NTLM sign-in")

const (
	crPropCASigCertChain = 0x0000000D
	crPropTemplates      = 0x0000001D

	propTypeBinary = 0x00000003
	propTypeString = 0x00000004

	propCurrentCACertIndex int32 = -1

	// dwFlags for a binary DER PKCS#10 request.
	crInBinary = 0x00000002
	crInPKCS10 = 0x00000100

	// CR_DISP_ISSUED: the request was issued.
	dispositionIssued = 3
)

// Credentials identifies and authenticates to the CA host.
type Credentials struct {
	Host       string // CA server FQDN (or IP)
	Username   string // DOMAIN\user or user@domain
	Password   string
	AuthMethod string // "" or AuthMethodUsernamePassword for NTLM, AuthMethodKerberos for Kerberos only
	Realm      string
	KDCAddress string
	SPN        string
}

// Template is a certificate template published on the CA.
type Template struct {
	Name string `json:"name"`
}

// EnrollResult is the outcome of a certificate request.
type EnrollResult struct {
	Disposition        uint32 `json:"disposition"`
	RequestID          uint32 `json:"requestId"`
	CertificatePem     string `json:"certificatePem"`
	ChainPem           string `json:"chainPem"`
	DispositionMessage string `json:"dispositionMessage,omitempty"`
	HResult            int32  `json:"hresult,omitempty"`
}

// Client is an authenticated ICertRequestD2 session against one CA host.
type Client struct {
	d2   icertrequestd2.CertRequestD2Client
	this *dcom.ORPCThis
	top  dcerpc.Conn
	dyn  dcerpc.Conn
}

// dcomSession holds the connections and identity from activating a CertSrv coclass and
// binding one of its interfaces. The caller builds its typed client from bound/bindCtx
// and applies ipid.
type dcomSession struct {
	top     dcerpc.Conn
	dyn     dcerpc.Conn
	bound   dcerpc.Conn
	bindCtx context.Context
	ipid    *dcom.IPID
	comVer  *dcom.COMVersion
}

func (s *dcomSession) close(ctx context.Context) {
	if s.dyn != nil {
		_ = s.dyn.Close(ctx)
	}
	if s.top != nil {
		_ = s.top.Close(ctx)
	}
}

// dialAndActivate opens an authenticated DCOM channel to the CA host, activates the given
// coclass, and binds the requested interface syntax, returning a session the caller turns
// into a typed interface client.
func dialAndActivate(ctx context.Context, creds Credentials, clsid *uuid.UUID, iid *dcom.IID, syntax *dcerpc.SyntaxID) (*dcomSession, error) {
	sess, err := dialAndActivateWith(ctx, creds, clsid, iid, syntax)
	if err != nil && !creds.IsKerberos() && isRPCNTLMRefusal(err) {
		return nil, fmt.Errorf("%w: %w", ErrNTLMRefused, err)
	}
	return sess, classifyKerberosError(err, creds)
}

// isRPCNTLMRefusal reports an NTLM bind refused by policy: a CA that restricts incoming NTLM fails it with an invalid
// checksum, and a domain that restricts NTLM with RPC_S_SEC_PKG_ERROR. A wrong password is ACCESS_DENIED instead.
func isRPCNTLMRefusal(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "invalid checksum") || strings.Contains(msg, "RPC_S_SEC_PKG_ERROR")
}

func dialAndActivateWith(ctx context.Context, creds Credentials, clsid *uuid.UUID, iid *dcom.IID, syntax *dcerpc.SyntaxID) (*dcomSession, error) {
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	cfg := config.New()
	cfg.Server = "ncacn_ip_tcp:" + creds.Host // ServerAddr() returns this when Protocol is empty
	cfg.Auth.Level = "privacy"                // RPC packet privacy: seals and integrity-protects the channel
	cfg.Username = creds.Username             // credential pkg parses DOMAIN\user or user@domain
	cfg.Credential.Password = creds.Password

	var krbClientOpts []dcerpc.Option
	if creds.IsKerberos() {
		var err error
		if krbClientOpts, _, err = applyKerberos(ctx, cfg, creds); err != nil {
			return nil, err
		}
	}
	clientOptions := func(ctx context.Context) []dcerpc.Option {
		return append(cfg.ClientOptions(ctx), krbClientOpts...)
	}

	sctx := gssapi.NewSecurityContext(ctx)

	top, err := dcerpc.Dial(sctx, cfg.ServerAddr(), cfg.DialOptions(sctx)...)
	if err != nil {
		return nil, fmt.Errorf("dial CA endpoint mapper (port 135): %w", err)
	}

	oxc, err := iobjectexporter.NewObjectExporterClient(sctx, top, clientOptions(sctx)...)
	if err != nil {
		_ = top.Close(sctx)
		return nil, fmt.Errorf("create object exporter client: %w", err)
	}
	srv, err := oxc.ServerAlive2(sctx, &iobjectexporter.ServerAlive2Request{})
	if err != nil {
		_ = top.Close(sctx)
		return nil, fmt.Errorf("authenticate to CA (check host and credentials): %w", err)
	}

	iact, err := iactivation.NewActivationClient(sctx, top, clientOptions(sctx)...)
	if err != nil {
		_ = top.Close(sctx)
		return nil, fmt.Errorf("create activation client: %w", err)
	}
	act, err := iact.RemoteActivation(sctx, &iactivation.RemoteActivationRequest{
		ORPCThis:                   &dcom.ORPCThis{Version: srv.COMVersion},
		ClassID:                    dtyp.GUIDFromUUID(clsid),
		IIDs:                       []*dcom.IID{iid},
		RequestedProtocolSequences: []uint16{7}, // ncacn_ip_tcp
	})
	if err != nil {
		_ = top.Close(sctx)
		return nil, fmt.Errorf("activate certificate service: %w", err)
	}
	if act.HResult != 0 {
		_ = top.Close(sctx)
		return nil, fmt.Errorf("activate certificate service: %s", hresult.FromCode(uint32(act.HResult)))
	}
	if len(act.InterfaceData) == 0 {
		_ = top.Close(sctx)
		return nil, fmt.Errorf("activation returned no interface data")
	}

	dyn, err := dcerpc.Dial(sctx, cfg.ServerAddr(),
		append(cfg.DialOptions(sctx), act.OXIDBindings.EndpointsByProtocol("ncacn_ip_tcp")...)...)
	if err != nil {
		_ = top.Close(sctx)
		return nil, fmt.Errorf("dial certificate service endpoint: %w", err)
	}

	// Fresh GSSAPI security context for the second physical connection (the dynamic
	// endpoint): the activation connection's context can't be reused across the new dial.
	bctx := gssapi.NewSecurityContext(sctx)
	// Bind ONLY the requested syntax so it is the default presentation context.
	bound, err := dyn.Bind(bctx, append(clientOptions(bctx), dcerpc.WithAbstractSyntax(syntax))...)
	if err != nil {
		_ = dyn.Close(sctx)
		_ = top.Close(sctx)
		return nil, fmt.Errorf("bind interface: %w", err)
	}

	return &dcomSession{
		top:     top,
		dyn:     dyn,
		bound:   bound,
		bindCtx: bctx,
		ipid:    act.InterfaceData[0].IPID(),
		comVer:  srv.COMVersion,
	}, nil
}

// Dial establishes an authenticated MS-WCCE (ICertRequestD2) session over DCOM.
func Dial(ctx context.Context, creds Credentials) (*Client, error) {
	sess, err := dialAndActivate(ctx, creds, clsidCertRequestD, icertrequestd2.CertRequestD2IID, icertrequestd2.CertRequestD2SyntaxV0_0)
	if err != nil {
		return nil, err
	}

	d2, err := icertrequestd2.NewCertRequestD2Client(sess.bindCtx, sess.bound, dcerpc.WithNoBind(sess.bound))
	if err != nil {
		sess.close(ctx)
		return nil, fmt.Errorf("create ICertRequestD2 client: %w", err)
	}
	d2 = d2.IPID(sess.bindCtx, sess.ipid)

	return &Client{d2: d2, this: &dcom.ORPCThis{Version: sess.comVer}, top: sess.top, dyn: sess.dyn}, nil
}

// Revoke revokes the certificate with the given serial number on the named CA via MS-CSRA
// (ICertAdminD::RevokeCertificate). serialHex is plain hex digits with no leading "0x" and
// reason is an RFC 5280 CRLReason code. Requires Manage CA / Certificate Manager rights.
func Revoke(ctx context.Context, creds Credentials, caName, serialHex string, reason uint32) error {
	sess, err := dialAndActivate(ctx, creds, clsidCertAdminD, icertadmind.CertAdminDIID, icertadmind.CertAdminDSyntaxV0_0)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConnect, err)
	}
	defer sess.close(ctx)

	admin, err := icertadmind.NewCertAdminDClient(sess.bindCtx, sess.bound, dcerpc.WithNoBind(sess.bound))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConnect, err)
	}
	admin = admin.IPID(sess.bindCtx, sess.ipid)

	// FileTime is the revocation date recorded in the CRL entry. If left nil the marshaler
	// sends a zero FILETIME (a 1601 date), so stamp it with the current time.
	resp, err := admin.RevokeCertificate(ctx, &icertadmind.RevokeCertificateRequest{
		This:         &dcom.ORPCThis{Version: sess.comVer},
		Authority:    caName,
		SerialNumber: serialHex,
		Reason:       reason,
		FileTime:     filetime.Now(),
	})
	if err != nil {
		return fmt.Errorf("revoke certificate: %w", err)
	}
	// The CA reports a rejected revocation (e.g. unknown serial, insufficient rights) via a
	// non-zero Return HRESULT rather than a transport error.
	if resp.Return != 0 {
		return fmt.Errorf("revoke certificate: %s", hresult.FromCode(uint32(resp.Return)))
	}
	return nil
}

// Close releases the underlying connections.
func (c *Client) Close(ctx context.Context) {
	if c.dyn != nil {
		_ = c.dyn.Close(ctx)
	}
	if c.top != nil {
		_ = c.top.Close(ctx)
	}
}

// Ping verifies the certificate service is answering. It needs no CA name, so
// it validates that the host is reachable and the credentials are accepted.
func (c *Client) Ping(ctx context.Context) error {
	if _, err := c.d2.Ping2(ctx, &icertrequestd2.Ping2Request{This: c.this}); err != nil {
		return fmt.Errorf("ping certificate service: %w", err)
	}
	return nil
}

func (c *Client) getStringProperty(ctx context.Context, caName string, propID int32) (string, error) {
	resp, err := c.d2.GetCAProperty(ctx, &icertrequestd2.GetCAPropertyRequest{
		This: c.this, Authority: caName, PropertyID: propID, PropertyType: propTypeString,
	})
	if err != nil {
		return "", err
	}
	// The CA reports a rejected request (e.g. wrong authority name) via a non-zero Return
	// HRESULT rather than a transport error, leaving PropertyValue undefined.
	if resp.Return != 0 {
		return "", fmt.Errorf("read CA property: %s", hresult.FromCode(uint32(resp.Return)))
	}
	if resp.PropertyValue == nil {
		return "", fmt.Errorf("read CA property: empty response")
	}
	return utf16le(resp.PropertyValue.Buffer), nil
}

func (c *Client) getChainPem(ctx context.Context, caName string) (string, error) {
	resp, err := c.d2.GetCAProperty(ctx, &icertrequestd2.GetCAPropertyRequest{
		This: c.this, Authority: caName, PropertyID: crPropCASigCertChain, PropertyIndex: propCurrentCACertIndex, PropertyType: propTypeBinary,
	})
	if err != nil {
		return "", fmt.Errorf("read CA chain: %w", err)
	}
	if resp.Return != 0 {
		return "", fmt.Errorf("read CA chain: %s", hresult.FromCode(uint32(resp.Return)))
	}
	if resp.PropertyValue == nil {
		return "", fmt.Errorf("read CA chain: empty response")
	}
	return pkcs7ToPem(resp.PropertyValue.Buffer)
}

// Templates lists the certificate templates published on the CA.
func (c *Client) Templates(ctx context.Context, caName string) ([]Template, error) {
	raw, err := c.getStringProperty(ctx, caName, crPropTemplates)
	if err != nil {
		return nil, fmt.Errorf("list templates: %w", err)
	}
	// CR_PROP_TEMPLATES returns "name\noid\nname\noid\n..." pairs; only the name is needed.
	parts := strings.Split(strings.Trim(raw, "\n"), "\n")
	var out []Template
	for i := 0; i+1 < len(parts); i += 2 {
		out = append(out, Template{Name: parts[i]})
	}
	return out, nil
}

// Enroll submits a DER-encoded PKCS#10 CSR against the named template and
// returns the issued certificate and CA chain.
func (c *Client) Enroll(ctx context.Context, caName, template string, csrDER []byte) (*EnrollResult, error) {
	if strings.ContainsAny(template, "\r\n") {
		return nil, fmt.Errorf("template name contains invalid characters")
	}

	resp, err := c.d2.Request2(ctx, &icertrequestd2.Request2Request{
		This:       c.this,
		Authority:  caName,
		Flags:      crInBinary | crInPKCS10,
		Attributes: "CertificateTemplate:" + template,
		Request:    &wcce.CertTransportBlob{Length: uint32(len(csrDER)), Buffer: csrDER},
	})
	if err != nil {
		return nil, fmt.Errorf("submit certificate request: %w", err)
	}

	result := &EnrollResult{Disposition: resp.Disposition, RequestID: resp.RequestID, HResult: resp.Return}
	if resp.DispositionMessage != nil {
		result.DispositionMessage = utf16le(resp.DispositionMessage.Buffer)
	}
	if resp.Disposition != dispositionIssued || resp.EncodedCert == nil || len(resp.EncodedCert.Buffer) == 0 {
		return result, nil
	}

	certPem, err := issuedCertToPem(resp.EncodedCert.Buffer)
	if err != nil {
		return nil, err
	}
	result.CertificatePem = certPem

	chain, err := c.getChainPem(ctx, caName)
	if err != nil {
		return nil, err
	}
	result.ChainPem = chain
	return result, nil
}

// issuedCertToPem accepts either a bare DER certificate or a PKCS#7 bundle and
// returns the leaf certificate as PEM.
func issuedCertToPem(b []byte) (string, error) {
	if cert, err := x509.ParseCertificate(b); err == nil {
		return string(certToPem(cert)), nil
	}
	p7, err := pkcs7.Parse(b)
	if err != nil {
		return "", fmt.Errorf("parse issued certificate: %w", err)
	}
	if len(p7.Certificates) == 0 {
		return "", fmt.Errorf("issued certificate response contained no certificates")
	}
	for _, cert := range p7.Certificates {
		if !cert.IsCA {
			return string(certToPem(cert)), nil
		}
	}
	return string(certToPem(p7.Certificates[0])), nil
}

// pkcs7ToPem converts a PKCS#7 (CERTTRANSBLOB) chain into concatenated PEM certs.
func pkcs7ToPem(der []byte) (string, error) {
	if len(der) == 0 {
		return "", nil
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return "", fmt.Errorf("parse PKCS#7 chain: %w", err)
	}
	var sb strings.Builder
	for _, cert := range p7.Certificates {
		sb.Write(certToPem(cert))
	}
	return sb.String(), nil
}

func certToPem(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// certSvcActiveValuePath is the registry key holding the active CA's sanitized
// name in its "Active" value. MS-WCCE offers no way to enumerate the CA name
// (every call requires it as input), so we read it from the registry over
// MS-RRP. Requires the Remote Registry service to be running on the CA host.
const certSvcActiveValuePath = `SYSTEM\CurrentControlSet\Services\CertSvc\Configuration`

// DiscoverCAName reads the active CA name from the host's registry over MS-RRP,
// using the same host and credentials as the WCCE path.
func DiscoverCAName(ctx context.Context, creds Credentials) (string, error) {
	name, err := discoverCAName(ctx, creds)
	if err != nil && !creds.IsKerberos() && isSMBNTLMRefusal(err) {
		return "", fmt.Errorf("%w: %w", ErrNTLMRefused, err)
	}
	return name, classifyKerberosError(err, creds)
}

// isSMBNTLMRefusal reports an NTLM SMB session setup that a server restricting incoming NTLM refused, which it
// answers with STATUS_NOT_SUPPORTED rather than the logon failure a wrong password gets.
func isSMBNTLMRefusal(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "open smb session") && strings.Contains(msg, "The request is not supported")
}

func discoverCAName(ctx context.Context, creds Credentials) (string, error) {
	if err := creds.Validate(); err != nil {
		return "", err
	}
	// The Remote Registry service (winreg) is exposed over named pipes (SMB), not
	// the TCP endpoint mapper, so use ncacn_np and skip EPM. SMB supports only the
	// insecure or seal (privacy) RPC security levels.
	cfg := config.New().DisableEPM()
	cfg.Protocol = "ncacn_np"
	cfg.ServerAddress = creds.Host
	cfg.Auth.Level = "privacy"
	cfg.Username = creds.Username
	cfg.Credential.Password = creds.Password

	var krbClientOpts, krbSMBDialOpts []dcerpc.Option
	if creds.IsKerberos() {
		var err error
		if krbClientOpts, krbSMBDialOpts, err = applyKerberos(ctx, cfg, creds); err != nil {
			return "", err
		}
	}

	sctx := gssapi.NewSecurityContext(ctx)
	cc, err := dcerpc.Dial(sctx, cfg.ServerAddr(), append(cfg.DialOptions(sctx), krbSMBDialOpts...)...)
	if err != nil {
		return "", fmt.Errorf("dial remote registry: %w", err)
	}
	defer func() { _ = cc.Close(sctx) }()

	cli, err := winreg.NewWinregClient(sctx, cc, append(cfg.ClientOptions(sctx), krbClientOpts...)...)
	if err != nil {
		return "", fmt.Errorf("create winreg client (is the Remote Registry service running?): %w", err)
	}

	hklm, err := cli.OpenLocalMachine(sctx, &winreg.OpenLocalMachineRequest{DesiredAccess: winreg.KeyQueryValue})
	if err != nil {
		return "", fmt.Errorf("open HKLM: %w", err)
	}
	// winreg reports failures via a non-zero Return (Win32 error code), not a transport error.
	if hklm.Return != 0 {
		return "", fmt.Errorf("open HKLM: winreg error %d", hklm.Return)
	}

	sub, err := cli.BaseRegOpenKey(sctx, &winreg.BaseRegOpenKeyRequest{
		Key:           hklm.Key,
		SubKey:        &winreg.UnicodeString{Buffer: certSvcActiveValuePath + "\x00"},
		DesiredAccess: winreg.KeyQueryValue,
	})
	if err != nil {
		return "", fmt.Errorf("open CertSvc configuration key (is AD CS installed on this host?): %w", err)
	}
	if sub.Return != 0 {
		return "", fmt.Errorf("open CertSvc configuration key (is AD CS installed on this host?): winreg error %d", sub.Return)
	}

	const bufLen = 1024
	resp, err := cli.BaseRegQueryValue(sctx, &winreg.BaseRegQueryValueRequest{
		Key:        sub.ResultKey,
		ValueName:  &winreg.UnicodeString{Buffer: "Active\x00"},
		Data:       make([]byte, bufLen),
		DataLength: bufLen,
		Length:     bufLen,
	})
	if err != nil {
		return "", fmt.Errorf("read Active CA value: %w", err)
	}
	if resp.Return != 0 {
		return "", fmt.Errorf("read Active CA value: winreg error %d", resp.Return)
	}

	decoded, err := winreg.DecodeValue(resp.Type, resp.Data)
	if err != nil {
		return "", fmt.Errorf("decode Active CA value: %w", err)
	}
	name, ok := decoded.(string)
	if !ok || name == "" {
		return "", fmt.Errorf("no active CA name found on this host")
	}
	return name, nil
}

func utf16le(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	return string(utf16.Decode(u))
}

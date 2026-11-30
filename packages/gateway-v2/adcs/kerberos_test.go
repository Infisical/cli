package adcs

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/oiweiwei/go-msrpc/config"
	"github.com/oiweiwei/go-msrpc/dcerpc"
	iobjectexporter "github.com/oiweiwei/go-msrpc/msrpc/dcom/iobjectexporter/v0"
	"github.com/oiweiwei/go-msrpc/smb2"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"
	krbclient "github.com/oiweiwei/gokrb5.fork/v9/client"
	krbconfig "github.com/oiweiwei/gokrb5.fork/v9/config"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/errorcode"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/patype"
	"github.com/oiweiwei/gokrb5.fork/v9/messages"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
)

var kerberosCreds = Credentials{
	Host:       "ca01.corp.example.com",
	Username:   "svc-pki",
	Password:   "pw",
	AuthMethod: AuthMethodKerberos,
	Realm:      "CORP.EXAMPLE.COM",
}

func TestCredentialsValidate(t *testing.T) {
	cases := []struct {
		name  string
		creds Credentials
		want  error
	}{
		{"empty method is NTLM", Credentials{}, nil},
		{"username-password", Credentials{AuthMethod: AuthMethodUsernamePassword}, nil},
		{"kerberos with realm", kerberosCreds, nil},
		{"kerberos without realm", Credentials{AuthMethod: AuthMethodKerberos, Realm: " "}, ErrRealmRequired},
		{"unknown method", Credentials{AuthMethod: "negotiate"}, ErrUnsupportedAuthMethod},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.creds.Validate(); !errors.Is(got, tc.want) {
				t.Fatalf("Validate() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestKerberosPrincipal(t *testing.T) {
	for _, username := range []string{"svc-pki", `CORP\svc-pki`, "svc-pki@corp.example.com", `CORP.EXAMPLE.COM\svc-pki`} {
		creds := kerberosCreds
		creds.Username = username
		if got := kerberosPrincipal(creds); got != `CORP.EXAMPLE.COM\svc-pki` {
			t.Errorf("kerberosPrincipal(%q) = %q", username, got)
		}
	}
}

func TestSPNs(t *testing.T) {
	cases := []struct {
		host, spn, rpc, smb string
	}{
		{"ca01.corp.example.com", "", "host/ca01.corp.example.com", "cifs/ca01.corp.example.com"},
		{"ca01.corp.example.com.", "", "host/ca01.corp.example.com", "cifs/ca01.corp.example.com"},
		{"10.0.4.20", "host/ca01.corp.example.com", "host/ca01.corp.example.com", "cifs/ca01.corp.example.com"},
		{"pki.example.com", "RestrictedKrbHost/ca01", "RestrictedKrbHost/ca01", "cifs/ca01"},
	}
	for _, tc := range cases {
		creds := kerberosCreds
		creds.Host, creds.SPN = tc.host, tc.spn
		if got := rpcSPN(creds); got != tc.rpc {
			t.Errorf("rpcSPN(%q, %q) = %q, want %q", tc.host, tc.spn, got, tc.rpc)
		}
		if got := smbSPN(creds); got != tc.smb {
			t.Errorf("smbSPN(%q, %q) = %q, want %q", tc.host, tc.spn, got, tc.smb)
		}
	}
}

func TestKerberosMechanismConfig(t *testing.T) {
	cases := []struct {
		kdcAddress string
		wantKDC    string
	}{
		{"", ""},
		{"dc01.corp.example.com", "dc01.corp.example.com:88"},
		{"dc01.corp.example.com:1088", "dc01.corp.example.com:1088"},
		{"10.0.0.5", "10.0.0.5:88"},
		{"fd00::5", "[fd00::5]:88"},
		{"[fd00::5]:88", "[fd00::5]:88"},
	}
	for _, tc := range cases {
		creds := kerberosCreds
		creds.KDCAddress = tc.kdcAddress
		mech := kerberosMechanismConfig(context.Background(), creds)
		kc, ok := mech.KRB5Config.(*krbconfig.Config)
		if !ok {
			t.Fatalf("KRB5Config is %T; anything but *config.Config makes go-msrpc load /etc/krb5.conf", mech.KRB5Config)
		}
		if !mech.DCEStyle || !mech.DisablePAFXFAST {
			t.Errorf("DCEStyle=%v DisablePAFXFAST=%v, want both true", mech.DCEStyle, mech.DisablePAFXFAST)
		}
		if kc.LibDefaults.UDPPreferenceLimit != 1 || !kc.LibDefaults.DNSLookupKDC || kc.LibDefaults.Clockskew == 0 {
			t.Errorf("libdefaults: udp=%d dns=%v skew=%v", kc.LibDefaults.UDPPreferenceLimit, kc.LibDefaults.DNSLookupKDC, kc.LibDefaults.Clockskew)
		}
		var gotKDC string
		if len(kc.Realms) == 1 && len(kc.Realms[0].KDC) == 1 {
			gotKDC = kc.Realms[0].KDC[0]
		}
		if gotKDC != tc.wantKDC {
			t.Errorf("KDC for %q = %q, want %q", tc.kdcAddress, gotKDC, tc.wantKDC)
		}
	}
}

// dcerpc merges dial and bind options; a Kerberos mechanism on both lists panics on every bind.
func TestApplyKerberosBindOptions(t *testing.T) {
	cfg := config.New()
	cfg.Server = "ncacn_ip_tcp:" + kerberosCreds.Host
	cfg.Auth.Level = "privacy"
	clientOpts, _ := applyKerberos(context.Background(), cfg, kerberosCreds)

	sctx := gssapi.NewSecurityContext(context.Background())
	opts := append(cfg.DialOptions(sctx), cfg.ClientOptions(sctx)...)
	opts = append(opts, clientOpts...)
	opts = append(opts, dcerpc.WithAbstractSyntax(iobjectexporter.ObjectExporterSyntaxV0_0))

	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("parsing merged options panicked: %v", p)
		}
	}()
	parsed, err := dcerpc.ParseOptions(sctx, opts...)
	if err != nil {
		t.Fatalf("ParseOptions: %v", err)
	}
	if parsed.Security == nil || parsed.Security.TargetName != "host/ca01.corp.example.com" {
		t.Fatalf("security = %+v, want target host/ca01.corp.example.com", parsed.Security)
	}
	if cfg.Username != `CORP.EXAMPLE.COM\svc-pki` || len(cfg.Auth.Types) != 0 || cfg.Auth.SPNEGO {
		t.Fatalf("cfg not switched to Kerberos only: user=%q types=%v spnego=%v", cfg.Username, cfg.Auth.Types, cfg.Auth.SPNEGO)
	}
}

func TestApplyKerberosSMBDialer(t *testing.T) {
	cfg := config.New().DisableEPM()
	cfg.Protocol = "ncacn_np"
	cfg.ServerAddress = kerberosCreds.Host
	cfg.Auth.Level = "privacy"
	_, smbDialOpts := applyKerberos(context.Background(), cfg, kerberosCreds)

	transport := dcerpc.NewTransport()
	for _, o := range append(cfg.DialOptions(context.Background()), smbDialOpts...) {
		if connectOption, ok := o.(dcerpc.ConnectOption); ok {
			connectOption(&transport)
		}
	}
	if transport.SMBDialer == nil {
		t.Fatal("no SMB dialer set")
	}
	initiator, ok := transport.SMBDialer.Initiator.(*smb2.Initiator)
	if !ok {
		t.Fatalf("initiator is %T", transport.SMBDialer.Initiator)
	}
	if got := fmt.Sprint(initiator.OID()); got != "1.3.6.1.5.5.2" {
		t.Fatalf("SMB initiator offers %q, want SPNEGO", got)
	}
}

func TestClassifyKerberosError(t *testing.T) {
	const asPrefix = "security provider: krb5: init: apreq: affirm login: could not get valid TGT for client's realm: [Root cause: KDC_Error] KDC_Error: AS Exchange Error: kerberos error response from KDC: "
	cases := []struct {
		name       string
		creds      Credentials
		err        string
		wantCode   string
		wantDetail map[string]any
	}{
		{"bad password", kerberosCreds, asPrefix + "KRB Error: (24) KDC_ERR_PREAUTH_FAILED Pre-authentication information was invalid", KerberosCodeBadPassword, nil},
		{"user unknown", kerberosCreds, asPrefix + "KRB Error: (6) KDC_ERR_C_PRINCIPAL_UNKNOWN Client not found in Kerberos database", KerberosCodeUserUnknown, nil},
		{"revoked", kerberosCreds, asPrefix + "KRB Error: (18) KDC_ERR_CLIENT_REVOKED Clients credentials have been revoked", KerberosCodeAccountRevoked, nil},
		{"expired", kerberosCreds, asPrefix + "KRB Error: (23) KDC_ERR_KEY_EXPIRED Password has expired", KerberosCodePasswordExpired, nil},
		{"no aes", kerberosCreds, asPrefix + "KRB Error: (14) KDC_ERR_ETYPE_NOSUPP KDC has no support for encryption type", KerberosCodeNoAESKeys, nil},
		{"skew from KDC", kerberosCreds, asPrefix + "KRB Error: (37) KRB_AP_ERR_SKEW Clock skew too great", KerberosCodeClockSkew, nil},
		{"skew local", kerberosCreds, "security provider: krb5: [Root cause: KRBMessage_Handling_Error] clock skew with KDC too large. Greater than 300 seconds", KerberosCodeClockSkew, nil},
		{"wrong realm", kerberosCreds, asPrefix + "KRB Error: (68) KDC_ERR_WRONG_REALM Reserved for future use", KerberosCodeWrongRealm, nil},
		{"netbios realm", kerberosCreds, "security provider: krb5: init: apreq: affirm login: could not get valid TGT for client's realm: [Root cause: KRBMessage_Handling_Error] KRBMessage_Handling_Error: AS Exchange Error: AS_REP is not valid or client password/keytab incorrect < KRBMessage_Handling_Error: CRealm in response does not match what was requested. Requested: CORP; Reply: CORP.PKI596.TEST", KerberosCodeWrongRealm, nil},
		{
			"spn unknown", kerberosCreds,
			"security provider: krb5: init: apreq: get service ticket: [Root cause: KDC_Error] KDC_Error: TGS Exchange Error: kerberos error response from KDC when requesting for cifs/10.0.4.20: KRB Error: (7) KDC_ERR_S_PRINCIPAL_UNKNOWN Server not found in Kerberos database",
			KerberosCodeSPNUnknown, map[string]any{"spn": "cifs/10.0.4.20"},
		},
		{
			"other kdc error", kerberosCreds, asPrefix + "KRB Error: (12) KDC_ERR_POLICY KDC policy rejects request",
			KerberosCodeFailed, map[string]any{"krbCode": 12, "krbName": "KDC_ERR_POLICY"},
		},
		{"no srv records", kerberosCreds, "security provider: krb5: init: apreq: affirm login: lookup _kerberos._tcp.CORP.EXAMPLE.COM on 127.0.0.53:53: no such host", KerberosCodeKDCNotFound, nil},
		{
			"dc unreachable via dns", kerberosCreds,
			"security provider: krb5: [Root cause: Networking_Error] Networking_Error: AS Exchange Error: failed sending AS_REQ to KDC: communication error with KDC via TCP: error sending to a KDC: error establishing connection to dc02.corp.internal:88: dial tcp: connect: connection refused",
			KerberosCodeKDCUnreachable, map[string]any{},
		},
		{
			"dc unreachable typed", func() Credentials { c := kerberosCreds; c.KDCAddress = "dc01.corp.example.com"; return c }(),
			"security provider: krb5: [Root cause: Networking_Error] Networking_Error: error establishing connection to dc01.corp.example.com:88: i/o timeout",
			KerberosCodeKDCUnreachable, map[string]any{"kdcAddress": "dc01.corp.example.com"},
		},
		{"other krb5 failure", kerberosCreds, "security provider: krb5: init: something unexpected", KerberosCodeFailed, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyKerberosError(fmt.Errorf("authenticate to CA (check host and credentials): %w", errors.New(tc.err)), tc.creds)
			var krbErr *KerberosError
			if !errors.As(got, &krbErr) {
				t.Fatalf("got %v, want KerberosError %s", got, tc.wantCode)
			}
			if krbErr.Code != tc.wantCode {
				t.Fatalf("code = %s, want %s", krbErr.Code, tc.wantCode)
			}
			if fmt.Sprint(krbErr.Details) != fmt.Sprint(tc.wantDetail) && !(len(krbErr.Details) == 0 && len(tc.wantDetail) == 0) {
				t.Fatalf("details = %v, want %v", krbErr.Details, tc.wantDetail)
			}
			if krbErr.Error() != "Kerberos sign-in failed ("+tc.wantCode+")" {
				t.Fatalf("message carries library text: %q", krbErr.Error())
			}
		})
	}
}

func TestClassifyKerberosErrorPassesOthersThrough(t *testing.T) {
	transport := errors.New("dial CA endpoint mapper (port 135): dial tcp 10.0.4.20:135: connect: connection refused")
	if got := classifyKerberosError(transport, kerberosCreds); got != transport {
		t.Fatalf("non-Kerberos error changed: %v", got)
	}
	ntlm := errors.New("KRB Error: (24) KDC_ERR_PREAUTH_FAILED")
	if got := classifyKerberosError(ntlm, Credentials{}); got != ntlm {
		t.Fatalf("NTLM credentials must never be classified: %v", got)
	}
	if got := classifyKerberosError(nil, kerberosCreds); got != nil {
		t.Fatalf("nil error became %v", got)
	}
}

func framed(body []byte) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(len(body)))
}

func preAuthRequired(t *testing.T, etype int32) []byte {
	t.Helper()
	info, err := asn1.Marshal(types.ETypeInfo2{{EType: etype}})
	if err != nil {
		t.Fatal(err)
	}
	edata, err := asn1.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}})
	if err != nil {
		t.Fatal(err)
	}
	krbErr := messages.NewKRBError(types.NewPrincipalName(2, "krbtgt/"+kerberosCreds.Realm), kerberosCreds.Realm, errorcode.KDC_ERR_PREAUTH_REQUIRED, "")
	krbErr.EData = edata
	b, err := krbErr.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeKDC answers the first AS-REQ with reply and records every request it receives.
func fakeKDC(t *testing.T, reply []byte) (addr string, requests func() [][]byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var got [][]byte
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			header := make([]byte, 4)
			if _, err := io.ReadFull(conn, header); err == nil {
				req := make([]byte, binary.BigEndian.Uint32(header))
				_, _ = io.ReadFull(conn, req)
				mu.Lock()
				got = append(got, req)
				first := len(got) == 1
				mu.Unlock()
				if first {
					_, _ = conn.Write(reply)
				}
			}
			_ = conn.Close()
		}
	}()
	return ln.Addr().String(), func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return append([][]byte(nil), got...)
	}
}

func loginThroughFakeKDC(addr string) error {
	creds := kerberosCreds
	creds.KDCAddress = addr
	mech := kerberosMechanismConfig(context.Background(), creds)
	kc := mech.KRB5Config.(*krbconfig.Config)
	kc.LibDefaults.DNSLookupKDC = false
	cl := krbclient.NewWithPassword(creds.Username, creds.Realm, creds.Password, kc,
		krbclient.DisablePAFXFAST(true), krbclient.Dialer(mech.KDCDialer))
	err := cl.Login()
	return classifyKerberosError(err, creds)
}

func TestKDCReplyTooLargeIsRefused(t *testing.T) {
	addr, _ := fakeKDC(t, append(binary.BigEndian.AppendUint32(nil, 0xFFFFFFF0), make([]byte, 1<<16)...))
	start := time.Now()
	err := loginThroughFakeKDC(addr)
	var krbErr *KerberosError
	if !errors.As(err, &krbErr) || krbErr.Code != KerberosCodeKDCUnreachable || krbErr.Details["kdcAddress"] != addr {
		t.Fatalf("err = %v, want %s for %s", err, KerberosCodeKDCUnreachable, addr)
	}
	if !bytes.Contains([]byte(krbErr.Cause().Error()), []byte(errKDCReplyTooLarge.Error())) {
		t.Fatalf("cause = %v, want %v", krbErr.Cause(), errKDCReplyTooLarge)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("refusal took %s", time.Since(start))
	}
}

func TestReadKDCReplySizeLimit(t *testing.T) {
	for _, tc := range []struct {
		size    uint32
		wantErr bool
	}{{maxKDCReplySize, false}, {maxKDCReplySize + 1, true}} {
		reply := append(binary.BigEndian.AppendUint32(nil, tc.size), make([]byte, tc.size)...)
		got, err := readKDCReply(bytes.NewReader(reply))
		if tc.wantErr != errors.Is(err, errKDCReplyTooLarge) {
			t.Fatalf("size %d: err = %v", tc.size, err)
		}
		if !tc.wantErr && !bytes.Equal(got, reply) {
			t.Fatalf("size %d: reply changed", tc.size)
		}
	}
}

func TestKDCWeakPreAuthIsRefused(t *testing.T) {
	body := preAuthRequired(t, etypeID.RC4_HMAC)
	addr, requests := fakeKDC(t, append(framed(body), body...))
	err := loginThroughFakeKDC(addr)
	var krbErr *KerberosError
	if !errors.As(err, &krbErr) || krbErr.Code != KerberosCodeKDCUnreachable {
		t.Fatalf("err = %v, want %s", err, KerberosCodeKDCUnreachable)
	}
	if !bytes.Contains([]byte(krbErr.Cause().Error()), []byte(errKDCWeakPreAuth.Error())) {
		t.Fatalf("cause = %v, want %v", krbErr.Cause(), errKDCWeakPreAuth)
	}
	if n := len(requests()); n != 1 {
		t.Fatalf("KDC received %d requests, want 1: no encrypted timestamp may be sent", n)
	}
}

func TestKDCAESPreAuthProceeds(t *testing.T) {
	body := preAuthRequired(t, etypeID.AES256_CTS_HMAC_SHA1_96)
	addr, requests := fakeKDC(t, append(framed(body), body...))
	_ = loginThroughFakeKDC(addr)
	reqs := requests()
	if len(reqs) != 2 {
		t.Fatalf("KDC received %d requests, want the pre-authenticated retry", len(reqs))
	}
	var retry messages.ASReq
	if err := retry.Unmarshal(reqs[1]); err != nil {
		t.Fatal(err)
	}
	for _, pa := range retry.PAData {
		if pa.PADataType == patype.PA_ENC_TIMESTAMP {
			return
		}
	}
	t.Fatal("retry carries no PA-ENC-TIMESTAMP")
}

func TestCheckPreAuthETypesPassesOtherReplies(t *testing.T) {
	for name, body := range map[string][]byte{
		"empty":       nil,
		"not KRB-ERR": {0x6b, 0x03, 0x02, 0x01, 0x05},
		"garbage KRB": {0x7e, 0x01, 0x00},
	} {
		if err := checkPreAuthETypes(body); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

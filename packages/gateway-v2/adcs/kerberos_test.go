package adcs

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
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
	"github.com/oiweiwei/gokrb5.fork/v9/credentials"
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
	clientOpts, _ := kerberosOptions(context.Background(), cfg, kerberosCreds, testTicketCache(t))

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
	_, smbDialOpts := kerberosOptions(context.Background(), cfg, kerberosCreds, testTicketCache(t))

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
	if !transport.SMBDialer.Negotiator.RequireMessageSigning {
		t.Fatal("SMB dialer does not require message signing")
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
			"spn unknown", func() Credentials { c := kerberosCreds; c.Host = "10.0.4.20"; return c }(),
			"security provider: krb5: init: apreq: get service ticket: [Root cause: KDC_Error] KDC_Error: TGS Exchange Error: kerberos error response from KDC when requesting for cifs/10.0.4.20: KRB Error: (7) KDC_ERR_S_PRINCIPAL_UNKNOWN Server not found in Kerberos database",
			KerberosCodeSPNUnknown, map[string]any{"spn": "cifs/10.0.4.20"},
		},
		{
			"spn unknown named only by the kdc's text", kerberosCreds,
			asPrefix + "KRB Error: (7) KDC_ERR_S_PRINCIPAL_UNKNOWN Server not found in Kerberos database - x when requesting for Call-the-helpdesk-at-https://evil.example",
			KerberosCodeSPNUnknown, map[string]any{"spn": "host/ca01.corp.example.com"},
		},
		{
			"no aes with an spn named only by the kdc's text", kerberosCreds,
			asPrefix + "KRB Error: (14) KDC_ERR_ETYPE_NOSUPP KDC has no support for encryption type - x when requesting for host/evil.example",
			KerberosCodeNoAESKeys, nil,
		},
		{
			"other kdc error", kerberosCreds, asPrefix + "KRB Error: (12) KDC_ERR_POLICY KDC policy rejects request",
			KerberosCodeFailed, map[string]any{"krbCode": 12, "krbName": "KDC_ERR_POLICY"},
		},
		{"no srv records", kerberosCreds, "[Root cause: Networking_Error] Networking_Error: AS Exchange Error: failed sending AS_REQ to KDC: communication error with KDC via TCP: no KDC SRV records found for realm CORP.EXAMPLE.COM", KerberosCodeKDCNotFound, nil},
		{"srv lookup failed", kerberosCreds, "[Root cause: Networking_Error] Networking_Error: AS Exchange Error: failed sending AS_REQ to KDC: communication error with KDC via TCP: lookup _kerberos._tcp.CORP.EXAMPLE.COM on 127.0.0.53:53: no such host", KerberosCodeKDCNotFound, nil},
		{
			"ca account has no aes", kerberosCreds,
			"security provider: krb5: init: apreq: get service ticket: [Root cause: KDC_Error] KDC_Error: TGS Exchange Error: kerberos error response from KDC when requesting for host/ca01.corp.example.com: KRB Error: (14) KDC_ERR_ETYPE_NOSUPP KDC has no support for encryption type",
			KerberosCodeSPNNoAES, map[string]any{"spn": "host/ca01.corp.example.com"},
		},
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

func preAuthRequired(t *testing.T, etype int32, s2kParams []byte) []byte {
	t.Helper()
	info, err := asn1.Marshal(types.ETypeInfo2{{EType: etype, S2KParams: s2kParams}})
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
	_, err := kerberosTicketCache(context.Background(), creds)
	return err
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
	body := preAuthRequired(t, etypeID.RC4_HMAC, nil)
	addr, requests := fakeKDC(t, append(framed(body), body...))
	err := loginThroughFakeKDC(addr)
	var krbErr *KerberosError
	if !errors.As(err, &krbErr) || krbErr.Code != KerberosCodeKDCUnreachable {
		t.Fatalf("err = %v, want %s", err, KerberosCodeKDCUnreachable)
	}
	if !bytes.Contains([]byte(krbErr.Cause().Error()), []byte(errKDCWeakKey.Error())) {
		t.Fatalf("cause = %v, want %v", krbErr.Cause(), errKDCWeakKey)
	}
	if n := len(requests()); n != 1 {
		t.Fatalf("KDC received %d requests, want 1: no encrypted timestamp may be sent", n)
	}
}

func TestKDCAESPreAuthProceeds(t *testing.T) {
	body := preAuthRequired(t, etypeID.AES256_CTS_HMAC_SHA1_96, nil)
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

func TestCheckKDCReplyKeyParamsPassesOtherReplies(t *testing.T) {
	for name, body := range map[string][]byte{
		"empty":       nil,
		"not KRB-ERR": {0x6b, 0x03, 0x02, 0x01, 0x05},
		"garbage KRB": {0x7e, 0x01, 0x00},
	} {
		if err := checkKDCReplyKeyParams(body); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func asRep(t *testing.T, encEType int32, s2kParams []byte) []byte {
	t.Helper()
	info, err := asn1.Marshal(types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, S2KParams: s2kParams}})
	if err != nil {
		t.Fatal(err)
	}
	krbtgt := types.NewPrincipalName(2, "krbtgt/"+kerberosCreds.Realm)
	rep := messages.ASRep{KDCRepFields: messages.KDCRepFields{
		PVNO:    5,
		MsgType: 11,
		PAData:  types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}},
		CRealm:  kerberosCreds.Realm,
		CName:   types.NewPrincipalName(1, kerberosCreds.Username),
		Ticket: messages.Ticket{TktVNO: 5, Realm: kerberosCreds.Realm, SName: krbtgt,
			EncPart: types.EncryptedData{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Cipher: make([]byte, 32)}},
		EncPart: types.EncryptedData{EType: encEType, Cipher: make([]byte, 64)},
	}}
	b, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKDCIterationCountIsRefused(t *testing.T) {
	for name, s2k := range map[string][]byte{"one iteration": {0, 0, 0, 1}, "4 billion": {0xff, 0xff, 0xff, 0xff}} {
		body := preAuthRequired(t, etypeID.AES256_CTS_HMAC_SHA1_96, s2k)
		addr, requests := fakeKDC(t, append(framed(body), body...))
		start := time.Now()
		err := loginThroughFakeKDC(addr)
		var krbErr *KerberosError
		if !errors.As(err, &krbErr) || krbErr.Code != KerberosCodeKDCUnreachable {
			t.Fatalf("%s: err = %v, want %s", name, err, KerberosCodeKDCUnreachable)
		}
		if !bytes.Contains([]byte(krbErr.Cause().Error()), []byte(errKDCIterationCount.Error())) {
			t.Fatalf("%s: cause = %v, want %v", name, krbErr.Cause(), errKDCIterationCount)
		}
		if n := len(requests()); n != 1 {
			t.Fatalf("%s: KDC received %d requests, want 1", name, n)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("%s: refusal took %s", name, time.Since(start))
		}
	}
}

func TestKDCDefaultIterationCountProceeds(t *testing.T) {
	body := preAuthRequired(t, etypeID.AES256_CTS_HMAC_SHA1_96, aesDefaultS2KParams)
	addr, requests := fakeKDC(t, append(framed(body), body...))
	_ = loginThroughFakeKDC(addr)
	if n := len(requests()); n != 2 {
		t.Fatalf("KDC received %d requests, want the pre-authenticated retry", n)
	}
}

func TestKDCASRepKeyParamsAreChecked(t *testing.T) {
	for name, tc := range map[string]struct {
		body []byte
		want error
	}{
		"4 billion iterations": {asRep(t, etypeID.AES256_CTS_HMAC_SHA1_96, []byte{0xff, 0xff, 0xff, 0xff}), errKDCIterationCount},
		"RC4 enc-part":         {asRep(t, etypeID.RC4_HMAC, nil), errKDCWeakKey},
	} {
		addr, _ := fakeKDC(t, append(framed(tc.body), tc.body...))
		start := time.Now()
		err := loginThroughFakeKDC(addr)
		var krbErr *KerberosError
		if !errors.As(err, &krbErr) || !bytes.Contains([]byte(krbErr.Cause().Error()), []byte(tc.want.Error())) {
			t.Fatalf("%s: err = %v, want cause %v", name, err, tc.want)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("%s: refusal took %s", name, time.Since(start))
		}
	}
	if err := checkKDCReplyKeyParams(asRep(t, etypeID.AES256_CTS_HMAC_SHA1_96, nil)); err != nil {
		t.Fatalf("AES AS-REP without iteration count refused: %v", err)
	}
}

// Replies captured from a Windows Server 2022 domain controller: a PREAUTH_REQUIRED KRB-ERROR and an AS-REP, both
// with ETYPE-INFO2 for AES256 and no iteration count.
func TestCheckKDCReplyKeyParamsAcceptsRealAD(t *testing.T) {
	for name, h := range map[string]string{
		"KRB-ERROR": "7e81bd3081baa003020105a10302011ea411180f32303236313133303135313734355aa5050203046c36a603020119a9121b" +
			"10434f52502e504b493539362e54455354aa253023a003020102a11c301a1b066b72627467741b10434f52502e504b493539" +
			"362e54455354ac5404523050302da103020113a226042430223020a003020112a1191b17434f52502e504b493539362e5445" +
			"53547376632d706b693009a103020102a20204003009a103020110a20204003009a10302010fa2020400",
		"AS-REP": "6b82062f3082062ba003020105a10302010ba231302f302da103020113a226042430223020a003020112a1191b17434f5250" +
			"2e504b493539362e544553547376632d706b69a3121b10434f52502e504b493539362e54455354a4143012a003020101a10b" +
			"30091b077376632d706b69a582048e6182048a30820486a003020105a1121b10434f52502e504b493539362e54455354a225" +
			"3023a003020102a11c301a1b066b72627467741b10434f52502e504b493539362e54455354a38204423082043ea003020112" +
			"a103020102a28204300482042c19cff28db6d85ca34f5f35d3fe62cebbf1035e4fd8681346413e2f6d03bfe57e530f372cf9" +
			"142ff4857831f3540909194eb76bf908306f853f154c792a25b46914459ea03f69f799f17b7fe30578e57a19b1197594b3ae" +
			"a0b6d782a0a330468e7419426129bb970e4c60d7dd4a44aaf5365c629677a97577a12ffcab3d83065c2328c025956d7a69cc" +
			"d5cb48ca5b6f79e898a674a4dd542bcc346f302bd276d035c00e0727e214df65345bf9ee674f4c38d543b0bcf1f3d75fb464" +
			"634619b45926bf35a987296f58187a812d2e760b17de00355642bd33d35c1cf530b9130ab833c5ae67601bdbe890f35b06e1" +
			"b0be8ff530e3f252c55b3a33f7700e38071899226cb5fec21353a4aff8b19cfde9bc9afcd96d191031723c73d58c5cfb1d41" +
			"b0be73ee5dc453febb4ab12e3d1d7eb07f54cec67a5fae03b6a9023c8475b715313e201b48de6cb8938872da9fccacd6f9a2" +
			"e5e5c6293bded9cb2ba0e3feee3b4d775a80162d8a13cc99706f6cd3444c90fbc25c7205e4264b33742ab0e1b8a3c2d65dc3" +
			"5c00a254e1dcccf17b8ec68dca7c790515dbf50a03007796526dedffb0190569d755c524db0ac62e180a9e2b7a18fb38c97a" +
			"866db8cc0b479c48193c2c223b9a6a300f72129432aed7bdddb1ddf3f8d02cee5b65defe41507a3bf83a2784c51c3cea30cb" +
			"ccc8d5e9dc0917aebf0c0f7cb9f97b54a9ac2bd4a1e1ba86d8ba380bb777201d3a394bdf511566df1bd2809f6c583003405f" +
			"f7a7b325f64555a526cf72411752e7dbae199516d6ec16b3c8fa2168c59217154ea28258bf5659dd916da6597300bcb8a855" +
			"8101ae9982ca064efcf95cc13e50d3fd44f145bf2f88e8373cce0587df016a6d0ef33bd3e6690a1c00839ecfd3726fdb63ce" +
			"688f7734f31d782b5eec2640afaf853841bb8b2d04e9242c511843d22647020b79459bbed5ec45783baf442fe5135e5f6cfb" +
			"15895c0770438683135930069c6e2f6acdb980faf5b6c8955852e5b2786bfc9442cbacea00f731d178db4e51ff8f0b21ce87" +
			"0ab38cd1d1125d5e130befc6fe1665b6ce231730eb97d7af4c51f1d70e52ef488c43838c68b02d6274363eba968b886b0117" +
			"bd42abf77b6fc4e0cc29d433a6060e9b0c57a7f90d1af3d44c21813eea338cf9967bec69be08fbd87a011206b15fbcc10929" +
			"4b842afc47fae76a27a50b55a1ba15e85a1caba105a1b4523b38406a188a2e1c168690ae5f4b9161923034b16b65916c2eef" +
			"f74f16f6554b0060b8e3069cdaa2f0e9171bd24eef01bb6b5324aa900e761ffe3612cfce02d466d6ef734ebfb9dc8f6ac1ac" +
			"3fd060c771abb834a652c59ef99c3e33167ea3970aad82b6046d67032b5d73b5aa4fde7ccaa89b59be6ed54f837ed588b88f" +
			"108e0c3134d69bd9a174fef2195402b45817cc8aed853e81579a08716febb3b7d1aa5be911515c7f69615726c2d537060f34" +
			"71be432c6e906a1ff538156779aad3d0d1dd0c3c0271c7ebce8290f65a5d71a682012e3082012aa003020112a103020102a2" +
			"82011c0482011829961a57dd453c19d4902931efffa4d69574118575e7b56f7f36b7445bd4e2480ac5688bc3ebdc41133a3c" +
			"064cce60e6114db82a60a1f7c4c8745e23cf60624e3ae4a2f972f2af19b5bcec545a511307331d59a928cd6c39349c1f0f6c" +
			"5b3b22b40d434c3fa8b15a9ca5b1ba44ca6ebb718ad001a44e005cb567c05beee256c7da795db061be5c90aaf92183f08708" +
			"58b02b7bb168531697cd6fc989e35d323cc62619c75809e1f69b4344bbc0fc68ed86884c3d05e09d854108e060b088d8b8a4" +
			"9840593c13bb9bd3aad7d9869b653b9ff28b7d6d09771c6f2b5e13b1f7e8143a1c60a1f483d966a1d6f0737b9cbc3690b648" +
			"1721fabf39b74c3b680611658e1794c2c97118b2567db27ba30028fdc21922ec8281238932",
	} {
		body, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkKDCReplyKeyParams(body); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func testTicketCache(t *testing.T) *credentials.CCache {
	t.Helper()
	cc, err := ticketCacheFromASRep(testASRep())
	if err != nil {
		t.Fatal(err)
	}
	return cc
}

func testASRep() messages.ASRep {
	now := time.Now().UTC().Truncate(time.Second)
	return messages.ASRep{KDCRepFields: messages.KDCRepFields{
		CRealm: kerberosCreds.Realm,
		CName:  types.NewPrincipalName(1, "svc-pki"),
		Ticket: messages.Ticket{TktVNO: 5, Realm: kerberosCreds.Realm, SName: types.NewPrincipalName(2, "krbtgt/"+kerberosCreds.Realm),
			EncPart: types.EncryptedData{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Cipher: make([]byte, 32)}},
		DecryptedEncPart: messages.EncKDCRepPart{
			Key:       types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)},
			AuthTime:  now,
			StartTime: now,
			EndTime:   now.Add(10 * time.Hour),
			RenewTill: now.Add(7 * 24 * time.Hour),
		},
	}}
}

// The cache must load as a session go-msrpc can request service tickets from, without the TGT renewal goroutine
// that Login starts.
func TestTicketCacheLoadsWithoutRenewal(t *testing.T) {
	cc := testTicketCache(t)
	krbtgt := types.NewPrincipalName(2, "krbtgt/"+kerberosCreds.Realm)
	if !cc.Contains(krbtgt) || cc.DefaultPrincipal.Realm != kerberosCreds.Realm {
		t.Fatalf("cache = %+v, want a krbtgt entry for %s", cc.DefaultPrincipal, kerberosCreds.Realm)
	}
	before := runtime.NumGoroutine()
	cl, err := krbclient.NewFromCCacheOptionalTGT(cc, kerberosLibConfig(kerberosCreds))
	if err != nil {
		t.Fatal(err)
	}
	if cl.Credentials.HasPassword() {
		t.Fatal("client built from the cache holds a password")
	}
	if after := runtime.NumGoroutine(); after != before {
		t.Fatalf("goroutines %d -> %d, want no renewal goroutine", before, after)
	}
}

func TestSignInErrorNeverPassesLibraryText(t *testing.T) {
	err := signInError(errors.New("unexpected reply from dc07.corp.internal"), kerberosCreds)
	var krbErr *KerberosError
	if !errors.As(err, &krbErr) || krbErr.Code != KerberosCodeFailed {
		t.Fatalf("err = %v, want %s", err, KerberosCodeFailed)
	}
}

func krbErrorWithPAData(t *testing.T, paType int32, value []byte) []byte {
	t.Helper()
	edata, err := asn1.Marshal(types.PADataSequence{{PADataType: paType, PADataValue: value}})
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

// gokrb5 reads the first entry of either list without checking its length, so an empty list must be refused before
// gokrb5 sees it or the request panics.
func TestKDCEmptyETypeListIsRefused(t *testing.T) {
	emptyInfo2, err := asn1.Marshal(types.ETypeInfo2{})
	if err != nil {
		t.Fatal(err)
	}
	emptyInfo, err := asn1.Marshal(types.ETypeInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"ETYPE-INFO2": krbErrorWithPAData(t, patype.PA_ETYPE_INFO2, emptyInfo2),
		"ETYPE-INFO":  krbErrorWithPAData(t, patype.PA_ETYPE_INFO, emptyInfo),
	} {
		addr, _ := fakeKDC(t, append(framed(body), body...))
		err := loginThroughFakeKDC(addr)
		var krbErr *KerberosError
		if !errors.As(err, &krbErr) || !bytes.Contains([]byte(krbErr.Cause().Error()), []byte("empty encryption type list")) {
			t.Fatalf("%s: err = %v, want an empty-list refusal", name, err)
		}
	}

	var rep messages.ASRep
	if err := rep.Unmarshal(asRep(t, etypeID.AES256_CTS_HMAC_SHA1_96, nil)); err != nil {
		t.Fatal(err)
	}
	rep.PAData = types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: emptyInfo2}}
	body, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkKDCReplyKeyParams(body); !errors.Is(err, errKDCWeakKey) {
		t.Fatalf("AS-REP with an empty ETYPE-INFO2: err = %v, want %v", err, errKDCWeakKey)
	}
}

package adcs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oiweiwei/go-msrpc/config"
	"github.com/oiweiwei/go-msrpc/dcerpc"
	"github.com/oiweiwei/go-msrpc/smb2"
	"github.com/oiweiwei/go-msrpc/ssp"
	"github.com/oiweiwei/go-msrpc/ssp/credential"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"
	"github.com/oiweiwei/go-msrpc/ssp/krb5"
	krbclient "github.com/oiweiwei/gokrb5.fork/v9/client"
	krbconfig "github.com/oiweiwei/gokrb5.fork/v9/config"
	"github.com/oiweiwei/gokrb5.fork/v9/credentials"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/asnAppTag"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/patype"
	"github.com/oiweiwei/gokrb5.fork/v9/messages"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
)

const (
	AuthMethodUsernamePassword = "username-password"
	AuthMethodKerberos         = "kerberos"

	kdcDialTimeout = 5 * time.Second
	// AD replies stay under 64 KB, the most MaxTokenSize can be raised to.
	maxKDCReplySize = 1 << 20
)

var aesEnctypeIDs = []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96}

// ErrUnsupportedAuthMethod is returned for an auth method this gateway does not know, so a newer platform
// never gets a silent NTLM sign-in for a method it asked to be something else.
var ErrUnsupportedAuthMethod = errors.New("unsupported authentication method")

var ErrRealmRequired = errors.New("realm is required for Kerberos")

func (c Credentials) IsKerberos() bool {
	return c.AuthMethod == AuthMethodKerberos
}

// Validate rejects credentials the gateway cannot sign in with as asked. An empty method is NTLM so that
// platforms predating the field keep working.
func (c Credentials) Validate() error {
	switch c.AuthMethod {
	case "", AuthMethodUsernamePassword:
		return nil
	case AuthMethodKerberos:
		if strings.TrimSpace(c.Realm) == "" {
			return ErrRealmRequired
		}
		return nil
	default:
		return ErrUnsupportedAuthMethod
	}
}

// Kerberos error codes sent to the platform, which owns the wording shown to the user.
const (
	KerberosCodeUserUnknown     = "kerberos_user_unknown"
	KerberosCodeSPNUnknown      = "kerberos_spn_unknown"
	KerberosCodeBadPassword     = "kerberos_bad_password"
	KerberosCodeAccountRevoked  = "kerberos_account_revoked"
	KerberosCodePasswordExpired = "kerberos_password_expired"
	KerberosCodeNoAESKeys       = "kerberos_no_aes_keys"
	KerberosCodeSPNNoAES        = "kerberos_spn_no_aes"
	KerberosCodeClockSkew       = "kerberos_clock_skew"
	KerberosCodeWrongRealm      = "kerberos_wrong_realm"
	KerberosCodeKDCNotFound     = "kerberos_kdc_not_found"
	KerberosCodeKDCUnreachable  = "kerberos_kdc_unreachable"
	KerberosCodeFailed          = "kerberos_failed"
)

// KerberosError is a Kerberos sign-in failure reduced to a code and values the admin typed or that are safe to
// show. The library's own text is never carried, since it can name internal domain controllers found through DNS.
type KerberosError struct {
	Code    string
	Details map[string]any
	// cause is the library's own error, kept for the gateway's local log only.
	cause error
}

func (e *KerberosError) Cause() error {
	return e.cause
}

func (e *KerberosError) Error() string {
	return "Kerberos sign-in failed (" + e.Code + ")"
}

var (
	krbErrorPattern  = regexp.MustCompile(`KRB Error: \((\d+)\) (\S+)`)
	requestedSPNText = regexp.MustCompile(`when requesting for (\S+?):?(\s|$)`)
)

var krbErrorCodes = map[int]string{
	6:  KerberosCodeUserUnknown,
	7:  KerberosCodeSPNUnknown,
	14: KerberosCodeNoAESKeys,
	18: KerberosCodeAccountRevoked,
	23: KerberosCodePasswordExpired,
	24: KerberosCodeBadPassword,
	37: KerberosCodeClockSkew,
	68: KerberosCodeWrongRealm,
}

// classifyKerberosError maps a sign-in failure to a KerberosError. gokrb5 flattens KDC errors into text with no
// unwrappable type, but always prints the code as "KRB Error: (N) NAME", so the number is read from there.
// Errors that did not come from Kerberos (for example the CA refusing the TCP connection) are returned unchanged.
func classifyKerberosError(err error, creds Credentials) error {
	if err == nil || !creds.IsKerberos() {
		return err
	}
	var already *KerberosError
	if errors.As(err, &already) {
		return err
	}
	classified := classifyKerberosText(err.Error(), creds)
	if classified == nil {
		return err
	}
	classified.cause = err
	return classified
}

func classifyKerberosText(msg string, creds Credentials) *KerberosError {
	if m := krbErrorPattern.FindStringSubmatch(msg); m != nil {
		n, _ := strconv.Atoi(m[1])
		code, ok := krbErrorCodes[n]
		spn, spnRequested := requestedSPN(msg, creds)
		switch {
		case code == KerberosCodeSPNUnknown:
			if !spnRequested {
				spn = rpcSPN(creds)
			}
			return &KerberosError{Code: code, Details: map[string]any{"spn": spn}}
		// Only the service ticket request names an SPN, so ETYPE_NOSUPP there is about the CA server's account,
		// not the user's.
		case code == KerberosCodeNoAESKeys && spnRequested:
			return &KerberosError{Code: KerberosCodeSPNNoAES, Details: map[string]any{"spn": spn}}
		case ok:
			return &KerberosError{Code: code}
		default:
			return &KerberosError{Code: KerberosCodeFailed, Details: map[string]any{"krbCode": n, "krbName": m[2]}}
		}
	}

	switch {
	case strings.Contains(msg, "clock skew with KDC too large"):
		return &KerberosError{Code: KerberosCodeClockSkew}
	// AD accepts the NetBIOS domain name as a realm but answers with the DNS realm, which gokrb5 rejects.
	case strings.Contains(msg, "CRealm in response does not match"):
		return &KerberosError{Code: KerberosCodeWrongRealm}
	case strings.Contains(msg, "no KDC SRV records found"),
		strings.Contains(msg, "lookup _kerberos."),
		strings.Contains(msg, "no KDCs defined in configuration"):
		return &KerberosError{Code: KerberosCodeKDCNotFound}
	case strings.Contains(msg, "Networking_Error"), strings.Contains(msg, "error establishing connection to"):
		details := map[string]any{}
		if creds.KDCAddress != "" {
			details["kdcAddress"] = creds.KDCAddress
		}
		return &KerberosError{Code: KerberosCodeKDCUnreachable, Details: details}
	case strings.Contains(msg, "krb5:"):
		return &KerberosError{Code: KerberosCodeFailed}
	}
	return nil
}

// requestedSPN returns the SPN gokrb5 says it requested, but only if it is one we built. The KDC's own error text
// is appended to the same message, so a name we did not build came from whoever answered on port 88.
func requestedSPN(msg string, creds Credentials) (string, bool) {
	s := requestedSPNText.FindStringSubmatch(msg)
	if s == nil || (!strings.EqualFold(s[1], rpcSPN(creds)) && !strings.EqualFold(s[1], smbSPN(creds))) {
		return "", false
	}
	return s[1], true
}

// kerberosServiceName is the CA host as Kerberos knows it: the override's host part, or CA Host itself. The
// service class is chosen per protocol, because Windows SMB clients ask for cifs/ and servers that enforce SMB
// SPN validation expect it, while RPC is served under host/.
func kerberosServiceName(creds Credentials) string {
	if spn := strings.TrimSpace(creds.SPN); spn != "" {
		if i := strings.Index(spn, "/"); i >= 0 {
			return spn[i+1:]
		}
		return spn
	}
	return strings.TrimSuffix(creds.Host, ".")
}

func rpcSPN(creds Credentials) string {
	if spn := strings.TrimSpace(creds.SPN); spn != "" {
		return spn
	}
	return "host/" + kerberosServiceName(creds)
}

func smbSPN(creds Credentials) string {
	return "cifs/" + kerberosServiceName(creds)
}

// kerberosPrincipal is DOMAIN\user with the realm as the domain, because go-msrpc takes the Kerberos realm from
// the credential's domain part and a typed CORP\ or @corp.example.com would point it at the wrong realm.
func kerberosPrincipal(creds Credentials) string {
	return creds.Realm + `\` + kerberosUser(creds)
}

func kerberosUser(creds Credentials) string {
	user := creds.Username
	if i := strings.LastIndex(user, `\`); i >= 0 {
		user = user[i+1:]
	}
	if i := strings.Index(user, "@"); i >= 0 {
		user = user[:i]
	}
	return user
}

type kdcDialer struct{ ctx context.Context }

func (d kdcDialer) Dial(network, addr string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: kdcDialTimeout}).DialContext(d.ctx, network, addr)
	if err != nil || network != "tcp" {
		return conn, err
	}
	return &kdcConn{Conn: conn}, nil
}

var (
	errKDCReplyTooLarge  = errors.New("KDC reply too large")
	errKDCWeakKey        = errors.New("KDC asked for a non-AES key")
	errKDCIterationCount = errors.New("KDC asked for a non-default AES iteration count")
)

// aesDefaultS2KParams is RFC 3962's default of 4096 PBKDF2 iterations. AD always uses it and omits the field.
var aesDefaultS2KParams = []byte{0x00, 0x00, 0x10, 0x00}

// kdcConn checks a KDC's reply before gokrb5 reads it. gokrb5 allocates whatever length the reply claims before
// anything is verified, and derives the password key with whatever encryption type and PBKDF2 iteration count the
// KDC names, without checking PermittedEnctypeIDs. A fake KDC could exhaust the gateway's memory, ask for RC4
// (whose key is the password's NT hash) or one iteration to make the pre-auth timestamp cheap to guess, or billions
// of iterations to tie up a CPU. gokrb5 opens one connection per reply, so only the first reply is checked.
type kdcConn struct {
	net.Conn
	checked bool
	reply   []byte
}

func (c *kdcConn) Read(p []byte) (int, error) {
	if !c.checked {
		c.checked = true
		reply, err := readKDCReply(c.Conn)
		if err != nil {
			return 0, err
		}
		c.reply = reply
	}
	if len(c.reply) > 0 {
		n := copy(p, c.reply)
		c.reply = c.reply[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// readKDCReply reads one length-prefixed KDC reply (RFC 4120 7.2.2) and returns it with its prefix.
func readKDCReply(r io.Reader) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header)
	if size > maxKDCReplySize {
		return nil, fmt.Errorf("%w: %d bytes", errKDCReplyTooLarge, size)
	}
	reply := make([]byte, 4+int(size))
	copy(reply, header)
	if _, err := io.ReadFull(r, reply[4:]); err != nil {
		return nil, err
	}
	if err := checkKDCReplyKeyParams(reply[4:]); err != nil {
		return nil, err
	}
	return reply, nil
}

// checkKDCReplyKeyParams refuses a KRB-ERROR or AS-REP that names a non-AES key, a non-default AES iteration count,
// or no key at all (gokrb5 reads the first entry without checking), since gokrb5 derives the password key from either
// one's padata. Every entry is checked rather than only the one gokrb5 picks, since AD only lists types from our
// AES-only request. Anything else, or anything that does not parse, passes through for gokrb5 to handle.
func checkKDCReplyKeyParams(body []byte) error {
	if len(body) == 0 {
		return nil
	}
	var pas types.PADataSequence
	switch body[0] {
	case 0x60 | asnAppTag.KRBError:
		var krbErr messages.KRBError
		if krbErr.Unmarshal(body) != nil || len(krbErr.EData) == 0 || pas.Unmarshal(krbErr.EData) != nil {
			return nil
		}
	case 0x60 | asnAppTag.ASREP:
		var asRep messages.ASRep
		if asRep.Unmarshal(body) != nil {
			return nil
		}
		if !slices.Contains(aesEnctypeIDs, asRep.EncPart.EType) {
			return fmt.Errorf("%w: etype %d", errKDCWeakKey, asRep.EncPart.EType)
		}
		pas = asRep.PAData
	default:
		return nil
	}

	for _, pa := range pas {
		switch pa.PADataType {
		case patype.PA_ETYPE_INFO2:
			info, err := pa.GetETypeInfo2()
			if err != nil {
				return nil
			}
			if len(info) == 0 {
				return fmt.Errorf("%w: empty encryption type list", errKDCWeakKey)
			}
			for _, entry := range info {
				if !slices.Contains(aesEnctypeIDs, entry.EType) {
					return fmt.Errorf("%w: etype %d", errKDCWeakKey, entry.EType)
				}
				if len(entry.S2KParams) > 0 && !bytes.Equal(entry.S2KParams, aesDefaultS2KParams) {
					return fmt.Errorf("%w: %x", errKDCIterationCount, entry.S2KParams)
				}
			}
		case patype.PA_ETYPE_INFO:
			info, err := pa.GetETypeInfo()
			if err != nil {
				return nil
			}
			if len(info) == 0 {
				return fmt.Errorf("%w: empty encryption type list", errKDCWeakKey)
			}
			for _, entry := range info {
				if !slices.Contains(aesEnctypeIDs, entry.EType) {
					return fmt.Errorf("%w: etype %d", errKDCWeakKey, entry.EType)
				}
			}
		}
	}
	return nil
}

var clearCCacheEnv sync.Once

func kerberosLibConfig(creds Credentials) *krbconfig.Config {
	kc := krbconfig.New()
	kc.LibDefaults.DefaultRealm = creds.Realm
	// TCP only: with UDP first, every exchange stalls for seconds where only TCP 88 is open.
	kc.LibDefaults.UDPPreferenceLimit = 1
	kc.LibDefaults.DefaultTktEnctypeIDs = aesEnctypeIDs
	kc.LibDefaults.DefaultTGSEnctypeIDs = aesEnctypeIDs
	kc.LibDefaults.PermittedEnctypeIDs = aesEnctypeIDs
	// DNS stays on even with a typed KDC: the typed one still wins for the realm, and a referral to another
	// realm can only be followed through DNS.
	kc.LibDefaults.DNSLookupKDC = true
	if creds.KDCAddress != "" {
		kdc := creds.KDCAddress
		if _, _, err := net.SplitHostPort(kdc); err != nil {
			kdc = net.JoinHostPort(strings.Trim(kdc, "[]"), "88")
		}
		kc.Realms = []krbconfig.Realm{{Realm: creds.Realm, KDC: []string{kdc}}}
	}
	return kc
}

func kerberosMechanismConfig(ctx context.Context, creds Credentials) *krb5.Config {
	// go-msrpc loads any ticket cache named by KRB5_CCACHE before it uses ours, and fails if that cache is broken.
	clearCCacheEnv.Do(func() { _ = os.Unsetenv("KRB5_CCACHE") })

	return &krb5.Config{
		KRB5Config:         kerberosLibConfig(creds),
		DCEStyle:           true,
		DisablePAFXFAST:    true,
		AnyServiceClassSPN: true,
		KDCDialer:          kdcDialer{ctx: ctx},
	}
}

// kerberosTicketCache signs in once and returns the TGT as an in-memory ticket cache. It uses ASExchange rather
// than Login, and go-msrpc is given the cache rather than the password, because Login starts a TGT renewal
// goroutine that holds the client, password included, until the ticket expires, and go-msrpc never stops it.
// The cache also means one sign-in per request instead of one per RPC or SMB connection.
func kerberosTicketCache(ctx context.Context, creds Credentials) (*credentials.CCache, error) {
	kc := kerberosLibConfig(creds)
	cl := krbclient.NewWithPassword(kerberosUser(creds), creds.Realm, creds.Password, kc,
		krbclient.DisablePAFXFAST(true), krbclient.Dialer(kdcDialer{ctx: ctx}))
	defer cl.Destroy()

	asReq, err := messages.NewASReqForTGT(creds.Realm, kc, cl.Credentials.CName())
	if err != nil {
		return nil, signInError(err, creds)
	}
	asRep, err := cl.ASExchange(creds.Realm, asReq, 0)
	if err != nil {
		return nil, signInError(err, creds)
	}
	return ticketCacheFromASRep(asRep)
}

func ticketCacheFromASRep(asRep messages.ASRep) (*credentials.CCache, error) {
	tgt, err := asRep.Ticket.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal TGT: %w", err)
	}
	client := credentials.Principal{Realm: asRep.CRealm, PrincipalName: asRep.CName}
	part := asRep.DecryptedEncPart
	return &credentials.CCache{
		Version:          4,
		DefaultPrincipal: client,
		Credentials: []*credentials.Credential{{
			Client:      client,
			Server:      credentials.Principal{Realm: asRep.Ticket.Realm, PrincipalName: asRep.Ticket.SName},
			Key:         part.Key,
			AuthTime:    part.AuthTime,
			StartTime:   part.StartTime,
			EndTime:     part.EndTime,
			RenewTill:   part.RenewTill,
			TicketFlags: part.Flags,
			Ticket:      tgt,
		}},
	}, nil
}

// signInError classifies a failure of our own sign-in. Unlike go-msrpc's errors it carries no "krb5:" marker, so
// anything unrecognised becomes kerberos_failed instead of passing the library's text through to the platform.
func signInError(err error, creds Credentials) error {
	classified := classifyKerberosError(err, creds)
	var krbErr *KerberosError
	if errors.As(classified, &krbErr) {
		return classified
	}
	return &KerberosError{Code: KerberosCodeFailed, cause: err}
}

// applyKerberos signs in and switches cfg to Kerberos-only, returning the options to add. clientOpts go on every
// client and bind: dcerpc merges dial and bind options, so a mechanism on both lists is registered twice and
// panics. smbDialOpts replace the SMB dialer cfg.DialOptions always builds, which would otherwise carry no
// mechanism. cfg adds no credentials of its own, since go-msrpc uses the first credential that fits and with no
// password set that would be an anonymous one.
func applyKerberos(ctx context.Context, cfg *config.Config, creds Credentials) (clientOpts, smbDialOpts []dcerpc.Option, err error) {
	cc, err := kerberosTicketCache(ctx, creds)
	if err != nil {
		return nil, nil, err
	}
	clientOpts, smbDialOpts = kerberosOptions(ctx, cfg, creds, cc)
	return clientOpts, smbDialOpts, nil
}

func kerberosOptions(ctx context.Context, cfg *config.Config, creds Credentials, cc *credentials.CCache) (clientOpts, smbDialOpts []dcerpc.Option) {
	cfg.Auth.Types = nil
	cfg.Auth.SPNEGO = false
	cfg.Username = kerberosPrincipal(creds)
	cfg.Credential.Password = ""
	cfg.UseGlobalCredentials()

	mech := kerberosMechanismConfig(ctx, creds)
	cred := credential.NewFromCCacheV9(cfg.Username, cc)

	clientOpts = []dcerpc.Option{
		dcerpc.WithMechanism(ssp.SPNEGO),
		dcerpc.WithMechanism(ssp.KRB5, mech),
		dcerpc.WithTargetName(rpcSPN(creds)),
		dcerpc.WithCredentials(cred),
	}
	smbDialOpts = []dcerpc.Option{dcerpc.WithSMBDialer(smb2.NewDialer(smb2.WithSecurity(
		gssapi.WithMechanismFactory(ssp.SPNEGO),
		gssapi.WithMechanismFactory(ssp.KRB5, mech),
		gssapi.WithTargetName(smbSPN(creds)),
		gssapi.WithCredential(cred),
	), smb2.WithSign()))}
	return clientOpts, smbDialOpts
}

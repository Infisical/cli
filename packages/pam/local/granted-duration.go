package pam

import (
	"crypto/x509"
	"encoding/pem"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/rs/zerolog/log"
)

// The server adds this to a session certificate's NotAfter for clock skew.
const sessionCertClockSkew = 2 * time.Minute

const grantedDurationTolerance = time.Minute

// grantedDuration returns how long the session the server created will actually last. The server
// silently caps the requested duration (max session duration policy, approval grant), and the
// response carries the cap only as the lifetime of the session certificates.
func grantedDuration(response *api.PAMAccessResponse, requested string, now time.Time) string {
	requestedDuration, err := time.ParseDuration(requested)
	if err != nil {
		return requested
	}

	expiry, ok := sessionCertExpiry(response)
	if !ok {
		return requested
	}

	granted := expiry.Sub(now).Round(time.Second)
	if granted <= 0 || granted >= requestedDuration-grantedDurationTolerance {
		return requested
	}

	log.Warn().Msgf("Requested a %s session, but this account allows %s. The session ends when that runs out.", requestedDuration, granted)
	return granted.String()
}

func sessionCertExpiry(response *api.PAMAccessResponse) (time.Time, bool) {
	for _, certPEM := range []string{response.GatewayClientCertificate, response.RelayClientCertificate} {
		block, _ := pem.Decode([]byte(certPEM))
		if block == nil {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		return cert.NotAfter.Add(-sessionCertClockSkew), true
	}
	return time.Time{}, false
}

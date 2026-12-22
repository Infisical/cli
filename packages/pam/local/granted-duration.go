package pam

import (
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/rs/zerolog/log"
)

// Since v0.163.0 the server widens session certificates by this much on each end for clock skew.
const sessionCertClockSkew = 2 * time.Minute

// Absorbs rounding, and how long the request took against a skewed certificate's start.
const grantedDurationTolerance = 15 * time.Second

// GrantedDuration returns how long the session the server created will actually last. The server
// silently caps the requested duration (max session duration policy, approval grant), and the
// response says the granted duration, or on older servers only the session certificates' lifetime.
func GrantedDuration(response *api.PAMAccessResponse, requested time.Duration, now time.Time) time.Duration {
	granted, ok := sessionCertLifetime(response, now)
	if response.SessionDurationMs != nil {
		granted, ok = time.Duration(*response.SessionDurationMs)*time.Millisecond, true
	}
	if !ok || granted <= 0 || granted >= requested-grantedDurationTolerance {
		return requested
	}

	granted = granted.Round(time.Second)
	log.Warn().Msgf("Requested a %s session, but only %s was granted, by the account's maximum session duration or the time left on your approved access. The session ends when that runs out.", requested, granted)
	return granted
}

func sessionCertLifetime(response *api.PAMAccessResponse, now time.Time) (time.Duration, bool) {
	for _, certPEM := range []string{response.GatewayClientCertificate, response.RelayClientCertificate} {
		notBefore, notAfter, ok := certificateValidity(certPEM)
		if !ok {
			continue
		}
		lifetime := notAfter.Sub(notBefore)
		// The server's clock tells a padded certificate from an older server's unpadded one; the client's may be off.
		issuedAt := now
		if !response.ServerTime.IsZero() {
			issuedAt = response.ServerTime
		}
		if age := issuedAt.Sub(notBefore); age > sessionCertClockSkew/2 || age < -sessionCertClockSkew/2 {
			lifetime -= 2 * sessionCertClockSkew
		}
		return lifetime, true
	}
	return 0, false
}

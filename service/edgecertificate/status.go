package edgecertificate

import (
	"fmt"
	"slices"
	"strings"
	"time"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Status is the renewal state of one declared certificate. Zero times: no
// certificate has been issued, or nothing is planned.
type Status struct {
	Name                string
	NotBefore, NotAfter time.Time
	RenewAt             time.Time
	Failures            int // orders failed since the last success
	NextAttempt         time.Time
	LastError           string
}

func (r *Renewer) status(it *pbaccess.ResourceEdgeCertificateActionGetResponseDTO) Status {
	st := r.state(it.Name, specOf(it))
	r.mu.Lock()
	before, ok := r.ordering[it.Name]
	r.mu.Unlock()
	if ok && before.Spec == st.Spec && before.Serial == st.Serial {
		st = before
	}
	out := Status{
		Name: it.Name, NotBefore: st.NotBefore, NotAfter: st.NotAfter, RenewAt: st.RenewAt,
		Failures: st.Failures, LastError: st.LastError,
	}
	if st.Failures > 0 {
		out.NextAttempt = st.NextAttempt
	}
	return out
}

// Statuses returns the state of every declared certificate, by name.
func (r *Renewer) Statuses() []Status {
	var out []Status
	for _, it := range r.Store.Desired() {
		out = append(out, r.status(it))
	}
	slices.SortFunc(out, func(a, b Status) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Problem is something an operator should know about a certificate.
type Problem struct {
	Expiring bool // the certificate runs out; otherwise orders fail
	Critical bool
	Message  string
}

// failuresToReport is how many failed orders in a row are a problem while the
// certificate in hand is still good: the third fails half an hour after the first.
const failuresToReport = 3

// Problems judges the state at now. The limits are shares of the lifetime, as a
// number of days that suits a 90-day certificate is no warning for a 6-day one:
// less than a quarter left once the renewal is due, or, critical, an eighth.
func (s Status) Problems(now time.Time) []Problem {
	why := ""
	if s.LastError != "" {
		why = ": " + s.LastError
	}
	if s.Failures > 0 {
		why = fmt.Sprintf("; %d order(s) failed, next at %s%s", s.Failures, formatTime(s.NextAttempt), why)
	}
	if s.NotAfter.IsZero() {
		if s.LastError == "" {
			return nil
		}
		return []Problem{{Message: "no certificate has been issued" + why}}
	}
	left, lifetime := s.NotAfter.Sub(now), s.NotAfter.Sub(s.NotBefore)
	switch {
	case left <= 0:
		return []Problem{{Expiring: true, Critical: true, Message: "certificate expired at " + formatTime(s.NotAfter) + why}}
	case left < lifetime/8, left < lifetime/4 && !now.Before(s.RenewAt):
		return []Problem{{Expiring: true, Critical: left < lifetime/8, Message: fmt.Sprintf("certificate expires in %s%s", left.Round(time.Minute), why)}}
	case s.Failures >= failuresToReport:
		return []Problem{{Message: fmt.Sprintf("renewal fails, certificate expires in %s%s", left.Round(time.Minute), why)}}
	}
	return nil
}

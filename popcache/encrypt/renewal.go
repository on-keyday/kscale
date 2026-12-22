package encrypt

import "time"

// Window is a CA's suggested renewal window (ARI, RFC 9773 section 4.2).
type Window struct{ Start, End time.Time }

// UsableFor reports whether the window can be followed for a certificate that
// ends at notAfter. One that does not end after it starts is invalid and counts
// as no answer (RFC 9773 section 4.2). One that reaches past the certificate's
// end is treated the same: following it could let the certificate expire.
func (w *Window) UsableFor(notAfter time.Time) bool {
	return w != nil && w.End.After(w.Start) && !w.End.After(notAfter)
}

// RenewAt is when to renew a certificate valid from notBefore to notAfter: the
// point at fraction (0 to 1, chosen at random by the caller, once per window) of
// the CA's suggested window, or without a usable window two thirds into the
// lifetime. The renewal is due from that time on; it may be in the past.
func RenewAt(notBefore, notAfter time.Time, window *Window, fraction float64) time.Time {
	if window.UsableFor(notAfter) {
		return window.Start.Add(time.Duration(fraction * float64(window.End.Sub(window.Start))))
	}
	return notBefore.Add(notAfter.Sub(notBefore) / 3 * 2)
}

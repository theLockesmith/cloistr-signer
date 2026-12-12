package relayaddr

import (
	"errors"
	"net/http"
	"strings"
)

// CheckRedirect refuses a redirect to an address the installed policy would not
// allow, and stops after three. Install it on the client websocket dials use.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("too many redirects")
	}
	u := *req.URL
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	return Allowed(u.String())
}

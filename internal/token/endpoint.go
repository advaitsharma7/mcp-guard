package token

import (
	"mime"
	"net/http"
	"slices"
	"strings"
)

const maxFormBytes = 64 << 10

// tokenResponse is the RFC 6749 section 5.1 success body.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
}

// ServeToken handles POST /oauth/token for the client_credentials grant.
func (s *Server) ServeToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.deny(w, "", &oauthError{Status: http.StatusMethodNotAllowed, Code: "invalid_request", Description: "use POST"})
		return
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType != "application/x-www-form-urlencoded" {
		s.deny(w, "", &oauthError{Status: http.StatusBadRequest, Code: "invalid_request",
			Description: "content type must be application/x-www-form-urlencoded"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		s.deny(w, "", &oauthError{Status: http.StatusBadRequest, Code: "invalid_request", Description: "unreadable form body"})
		return
	}

	client, claimedID, oerr := s.authenticate(r)
	if oerr != nil {
		s.deny(w, claimedID, oerr)
		return
	}
	if gt := r.PostForm.Get("grant_type"); gt != "client_credentials" {
		s.deny(w, client.ID, &oauthError{Status: http.StatusBadRequest, Code: "unsupported_grant_type",
			Description: "only client_credentials is supported"})
		return
	}

	scopes, oerr := grantedScopes(client.Scopes, r.PostForm.Get("scope"))
	if oerr != nil {
		s.deny(w, client.ID, oerr)
		return
	}

	now := s.Now()
	claims := Claims{
		Issuer:    s.cfg.Issuer,
		Subject:   client.ID,
		Audience:  s.cfg.Audience,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(s.cfg.TokenTTL()).Unix(),
		ID:        newJTI(),
		Scope:     strings.Join(scopes, " "),
	}
	signed, err := Sign(s.key, s.kid, claims)
	if err != nil {
		s.deny(w, client.ID, &oauthError{Status: http.StatusInternalServerError, Code: "server_error", Description: "could not issue token"})
		return
	}
	s.emit(Event{ClientID: client.ID, Granted: true, Scopes: scopes})
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: signed,
		TokenType:   "Bearer",
		ExpiresIn:   int(s.cfg.TokenTTL().Seconds()),
		Scope:       claims.Scope,
	})
}

// grantedScopes returns the scopes to put in the token: everything the client
// may have when none are requested, otherwise the requested subset. A request
// for anything outside the client's allowance fails whole rather than being
// silently narrowed, so a client never believes it holds access it lacks.
func grantedScopes(allowed []string, requested string) ([]string, *oauthError) {
	if strings.TrimSpace(requested) == "" {
		return slices.Clone(allowed), nil
	}
	var out []string
	for _, sc := range strings.Fields(requested) {
		if !slices.Contains(allowed, sc) {
			return nil, &oauthError{Status: http.StatusBadRequest, Code: "invalid_scope",
				Description: "requested scope exceeds what this client may hold"}
		}
		if !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return out, nil
}

// deny writes an RFC 6749 error and reports the outcome.
func (s *Server) deny(w http.ResponseWriter, clientID string, e *oauthError) {
	if e.BasicChallenge {
		w.Header().Set("WWW-Authenticate", `Basic realm="mcp-guard", charset="UTF-8"`)
	}
	s.emit(Event{ClientID: clientID, Reason: e.Code})
	writeJSON(w, e.Status, map[string]string{"error": e.Code, "error_description": e.Description})
}

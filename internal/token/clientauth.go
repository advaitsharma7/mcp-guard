package token

import (
	"net/http"

	"github.com/advaitsharma7/mcp-guard/internal/config"
)

// oauthError is an RFC 6749 section 5.2 error response.
type oauthError struct {
	Status      int
	Code        string
	Description string
	// BasicChallenge asks the client to retry with HTTP Basic credentials.
	BasicChallenge bool
}

// authenticate identifies the client from HTTP Basic credentials or from
// client_id/client_secret body parameters (RFC 6749 section 2.3.1). Using both
// at once is rejected. The request form must already be parsed.
func (s *Server) authenticate(r *http.Request) (config.Client, string, *oauthError) {
	basicID, basicSecret, usedBasic := r.BasicAuth()
	formID, formSecret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	usedForm := formSecret != ""

	if usedBasic && usedForm {
		return config.Client{}, basicID, &oauthError{
			Status: http.StatusBadRequest, Code: "invalid_request",
			Description: "use only one client authentication method",
		}
	}
	id, secret := formID, formSecret
	if usedBasic {
		id, secret = basicID, basicSecret
	}
	if id == "" {
		return config.Client{}, "", &oauthError{
			Status: http.StatusUnauthorized, Code: "invalid_client",
			Description: "client authentication required", BasicChallenge: true,
		}
	}

	client, known := s.cfg.Client(id)
	if !secretMatches(known, client.SecretSHA256, secret) {
		return config.Client{}, id, &oauthError{
			Status: http.StatusUnauthorized, Code: "invalid_client",
			Description: "client authentication failed", BasicChallenge: usedBasic,
		}
	}
	return client, id, nil
}

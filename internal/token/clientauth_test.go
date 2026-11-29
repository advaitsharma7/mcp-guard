package token

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/config"
)

func testServer(t *testing.T) *Server {
	t.Helper()
	cfg := &config.Config{
		Issuer: "http://gw", Audience: "mcp-guard", TokenTTLSeconds: 300,
		Clients: []config.Client{
			{ID: "agent", SecretSHA256: hashOf("s3cret"), Scopes: []string{"tools:demo/*", "deny:demo/delete_repo"}},
			{ID: "other", SecretSHA256: hashOf("pw"), Scopes: []string{"tools:demo/search"}},
		},
	}
	_, priv := newKey(t)
	s := NewServer(cfg, priv)
	s.Now = func() time.Time { return testNow }
	return s
}

func formRequest(form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = r.ParseForm()
	return r
}

func TestAuthenticate(t *testing.T) {
	s := testServer(t)
	tests := []struct {
		name     string
		build    func() *http.Request
		wantID   string
		wantCode string // empty = success
		wantAuth bool   // WWW-Authenticate expected
	}{
		{"basic ok", func() *http.Request {
			r := formRequest(url.Values{})
			r.SetBasicAuth("agent", "s3cret")
			return r
		}, "agent", "", false},
		{"body params ok", func() *http.Request {
			return formRequest(url.Values{"client_id": {"agent"}, "client_secret": {"s3cret"}})
		}, "agent", "", false},
		{"basic wrong secret", func() *http.Request {
			r := formRequest(url.Values{})
			r.SetBasicAuth("agent", "nope")
			return r
		}, "", "invalid_client", true},
		{"body wrong secret", func() *http.Request {
			return formRequest(url.Values{"client_id": {"agent"}, "client_secret": {"nope"}})
		}, "", "invalid_client", false},
		{"unknown client", func() *http.Request {
			r := formRequest(url.Values{})
			r.SetBasicAuth("ghost", "s3cret")
			return r
		}, "", "invalid_client", true},
		{"no credentials", func() *http.Request { return formRequest(url.Values{}) }, "", "invalid_client", true},
		{"both methods", func() *http.Request {
			r := formRequest(url.Values{"client_id": {"agent"}, "client_secret": {"s3cret"}})
			r.SetBasicAuth("agent", "s3cret")
			return r
		}, "", "invalid_request", false},
		{"id without secret", func() *http.Request {
			return formRequest(url.Values{"client_id": {"agent"}})
		}, "", "invalid_client", false},
		{"other client secret does not work", func() *http.Request {
			r := formRequest(url.Values{})
			r.SetBasicAuth("agent", "pw")
			return r
		}, "", "invalid_client", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, _, oerr := s.authenticate(tc.build())
			if tc.wantCode == "" {
				if oerr != nil || client.ID != tc.wantID {
					t.Fatalf("got client %q, err %+v", client.ID, oerr)
				}
				return
			}
			if oerr == nil || oerr.Code != tc.wantCode || oerr.BasicChallenge != tc.wantAuth {
				t.Errorf("err = %+v, want code %s challenge %v", oerr, tc.wantCode, tc.wantAuth)
			}
		})
	}
}

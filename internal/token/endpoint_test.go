package token

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func postToken(t *testing.T, s *Server, form url.Values, user, pass string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		r.SetBasicAuth(user, pass)
	}
	w := httptest.NewRecorder()
	s.ServeToken(w, r)
	return w
}

func decodeBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("body is not JSON: %q", w.Body.String())
	}
	return m
}

func TestIssueTokenForAllScopesByDefault(t *testing.T) {
	s := testServer(t)
	var events []Event
	s.OnEvent = func(e Event) { events = append(events, e) }

	w := postToken(t, s, url.Values{"grant_type": {"client_credentials"}}, "agent", "s3cret")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
		t.Error("token responses must not be cacheable")
	}
	body := decodeBody(t, w)
	if body["token_type"] != "Bearer" || body["expires_in"] != float64(300) {
		t.Errorf("body = %v", body)
	}
	claims, err := s.Verifier().Verify(body["access_token"].(string))
	if err != nil {
		t.Fatalf("issued token does not verify: %v", err)
	}
	if claims.Subject != "agent" || claims.Scope != "tools:demo/* deny:demo/delete_repo" {
		t.Errorf("claims = %+v", claims)
	}
	if claims.ExpiresAt-claims.IssuedAt != 300 || claims.ID == "" {
		t.Errorf("lifetime or jti wrong: %+v", claims)
	}
	if len(events) != 1 || !events[0].Granted || events[0].ClientID != "agent" {
		t.Errorf("events = %+v", events)
	}
}

func TestIssueTokenForRequestedSubset(t *testing.T) {
	s := testServer(t)
	w := postToken(t, s, url.Values{"grant_type": {"client_credentials"}, "scope": {"tools:demo/*  tools:demo/*"}}, "agent", "s3cret")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	if got := decodeBody(t, w)["scope"]; got != "tools:demo/*" {
		t.Errorf("scope = %v", got)
	}
}

func TestTokenEndpointErrors(t *testing.T) {
	s := testServer(t)
	tests := []struct {
		name       string
		form       url.Values
		user, pass string
		status     int
		code       string
	}{
		{"scope beyond allowance", url.Values{"grant_type": {"client_credentials"}, "scope": {"tools:demo/* tools:other/*"}}, "agent", "s3cret", 400, "invalid_scope"},
		{"scope of another client", url.Values{"grant_type": {"client_credentials"}, "scope": {"tools:demo/search"}}, "agent", "s3cret", 400, "invalid_scope"},
		{"wrong grant", url.Values{"grant_type": {"password"}}, "agent", "s3cret", 400, "unsupported_grant_type"},
		{"missing grant", url.Values{}, "agent", "s3cret", 400, "unsupported_grant_type"},
		{"bad secret", url.Values{"grant_type": {"client_credentials"}}, "agent", "wrong", 401, "invalid_client"},
		{"no credentials", url.Values{"grant_type": {"client_credentials"}}, "", "", 401, "invalid_client"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var ev Event
			s.OnEvent = func(e Event) { ev = e }
			w := postToken(t, s, tc.form, tc.user, tc.pass)
			if w.Code != tc.status || decodeBody(t, w)["error"] != tc.code {
				t.Errorf("status %d body %s; want %d %s", w.Code, w.Body, tc.status, tc.code)
			}
			if ev.Granted || ev.Reason != tc.code {
				t.Errorf("event = %+v", ev)
			}
			if tc.status == 401 && tc.user != "" && w.Header().Get("WWW-Authenticate") == "" {
				t.Error("401 with Basic credentials must carry WWW-Authenticate")
			}
		})
	}
}

func TestTokenEndpointRejectsWrongMethodAndContentType(t *testing.T) {
	s := testServer(t)
	get := httptest.NewRecorder()
	s.ServeToken(get, httptest.NewRequest(http.MethodGet, "/oauth/token?grant_type=client_credentials", nil))
	if get.Code != http.StatusMethodNotAllowed || get.Header().Get("Allow") != "POST" {
		t.Errorf("GET: status %d allow %q", get.Code, get.Header().Get("Allow"))
	}

	r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(`{"grant_type":"client_credentials"}`))
	r.Header.Set("Content-Type", "application/json")
	r.SetBasicAuth("agent", "s3cret")
	w := httptest.NewRecorder()
	s.ServeToken(w, r)
	if w.Code != http.StatusBadRequest || decodeBody(t, w)["error"] != "invalid_request" {
		t.Errorf("JSON body: status %d %s", w.Code, w.Body)
	}
}

func TestTokenEndpointIgnoresCredentialsInQueryString(t *testing.T) {
	s := testServer(t)
	r := httptest.NewRequest(http.MethodPost, "/oauth/token?client_id=agent&client_secret=s3cret&grant_type=client_credentials", nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.ServeToken(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("secrets in the URL must not authenticate; status = %d", w.Code)
	}
}

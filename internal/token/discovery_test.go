package token

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJWKSPublishesVerifiableKey(t *testing.T) {
	s := testServer(t)
	w := httptest.NewRecorder()
	s.ServeJWKS(w, httptest.NewRequest(http.MethodGet, JWKSPath, nil))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d type %q", w.Code, w.Header().Get("Content-Type"))
	}
	var doc struct{ Keys []JWK }
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || len(doc.Keys) != 1 {
		t.Fatalf("bad document: %v %s", err, w.Body)
	}
	k := doc.Keys[0]
	x, err := b64.DecodeString(k.X)
	if err != nil {
		t.Fatal(err)
	}
	// A resource server that only has the JWKS must be able to verify tokens.
	remote := &Verifier{Keys: map[string]ed25519.PublicKey{k.Kid: x}, Issuer: s.cfg.Issuer, Audience: s.cfg.Audience, Now: s.Now}
	tok, _ := Sign(s.key, s.kid, Claims{Issuer: s.cfg.Issuer, Subject: "a", Audience: s.cfg.Audience, ExpiresAt: testNow.Unix() + 60})
	if _, err := remote.Verify(tok); err != nil {
		t.Errorf("token does not verify with the published key: %v", err)
	}
	if strings.Contains(w.Body.String(), `"d"`) {
		t.Error("JWKS must not contain private key material")
	}
}

func TestMetadataDescribesEndpoints(t *testing.T) {
	s := testServer(t)
	w := httptest.NewRecorder()
	s.ServeMetadata(w, httptest.NewRequest(http.MethodGet, MetadataPath, nil))
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["issuer"] != "http://gw" || m["token_endpoint"] != "http://gw/oauth/token" || m["jwks_uri"] != "http://gw/.well-known/jwks.json" {
		t.Errorf("metadata = %v", m)
	}
	grants := m["grant_types_supported"].([]any)
	if len(grants) != 1 || grants[0] != "client_credentials" {
		t.Errorf("grants = %v", grants)
	}
	scopes := m["scopes_supported"].([]any)
	if len(scopes) != 3 {
		t.Errorf("scopes = %v (want the sorted union across clients)", scopes)
	}
}

func TestDiscoveryEndpointsRejectUnsafeMethods(t *testing.T) {
	s := testServer(t)
	for _, h := range []http.HandlerFunc{s.ServeJWKS, s.ServeMetadata} {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodPost, "/x", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("status = %d", w.Code)
		}
	}
}

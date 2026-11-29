package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// forge assembles a token from arbitrary header and claims JSON.
func forge(t *testing.T, hdr any, claims Claims, sig []byte) string {
	t.Helper()
	h, _ := json.Marshal(hdr)
	p, _ := json.Marshal(claims)
	return b64.EncodeToString(h) + "." + b64.EncodeToString(p) + "." + b64.EncodeToString(sig)
}

func TestVerifyRejectsOtherAlgorithms(t *testing.T) {
	pub, _ := newKey(t)
	v := testVerifier(pub)
	c := goodClaims()

	t.Run("alg none with empty signature", func(t *testing.T) {
		tok := forge(t, map[string]string{"alg": "none", "typ": "at+jwt", "kid": "k1"}, c, nil)
		if _, err := v.Verify(tok); !errors.Is(err, ErrAlgorithm) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("alg None capitalised", func(t *testing.T) {
		tok := forge(t, map[string]string{"alg": "None", "typ": "at+jwt", "kid": "k1"}, c, nil)
		if _, err := v.Verify(tok); !errors.Is(err, ErrAlgorithm) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("HS256 keyed with the public key", func(t *testing.T) {
		hdr := map[string]string{"alg": "HS256", "typ": "at+jwt", "kid": "k1"}
		h, _ := json.Marshal(hdr)
		p, _ := json.Marshal(c)
		input := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
		mac := hmac.New(sha256.New, pub)
		mac.Write([]byte(input))
		tok := input + "." + b64.EncodeToString(mac.Sum(nil))
		if _, err := v.Verify(tok); !errors.Is(err, ErrAlgorithm) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("RS256", func(t *testing.T) {
		tok := forge(t, map[string]string{"alg": "RS256", "typ": "at+jwt", "kid": "k1"}, c, make([]byte, 64))
		if _, err := v.Verify(tok); !errors.Is(err, ErrAlgorithm) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("missing alg", func(t *testing.T) {
		tok := forge(t, map[string]string{"typ": "at+jwt", "kid": "k1"}, c, make([]byte, 64))
		if _, err := v.Verify(tok); !errors.Is(err, ErrAlgorithm) {
			t.Errorf("err = %v", err)
		}
	})
}

func TestVerifyRejectsTampering(t *testing.T) {
	pub, priv := newKey(t)
	v := testVerifier(pub)
	tok, _ := Sign(priv, "k1", goodClaims())
	parts := strings.Split(tok, ".")

	t.Run("swapped payload", func(t *testing.T) {
		evil := goodClaims()
		evil.Scope = "tools:*/*"
		p, _ := json.Marshal(evil)
		forged := parts[0] + "." + b64.EncodeToString(p) + "." + parts[2]
		if _, err := v.Verify(forged); !errors.Is(err, ErrSignature) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("flipped signature bit", func(t *testing.T) {
		sig, _ := b64.DecodeString(parts[2])
		sig[0] ^= 1
		forged := parts[0] + "." + parts[1] + "." + b64.EncodeToString(sig)
		if _, err := v.Verify(forged); !errors.Is(err, ErrSignature) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("signed by another key", func(t *testing.T) {
		_, otherPriv := newKey(t)
		other, _ := Sign(otherPriv, "k1", goodClaims())
		if _, err := v.Verify(other); !errors.Is(err, ErrSignature) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("unknown kid", func(t *testing.T) {
		other, _ := Sign(priv, "k2", goodClaims())
		if _, err := v.Verify(other); !errors.Is(err, ErrUnknownKey) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("wrong typ", func(t *testing.T) {
		tokWrongTyp := forge(t, map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": "k1"}, goodClaims(), make([]byte, 64))
		if _, err := v.Verify(tokWrongTyp); !errors.Is(err, ErrMalformed) {
			t.Errorf("err = %v", err)
		}
	})
}

func TestVerifyRejectsMalformedTokens(t *testing.T) {
	pub, priv := newKey(t)
	v := testVerifier(pub)
	good, _ := Sign(priv, "k1", goodClaims())
	parts := strings.Split(good, ".")
	tests := map[string]string{
		"empty":             "",
		"one segment":       "abc",
		"two segments":      parts[0] + "." + parts[1],
		"four segments":     good + ".x",
		"header not base64": "!!!." + parts[1] + "." + parts[2],
		"header not json":   b64.EncodeToString([]byte("nope")) + "." + parts[1] + "." + parts[2],
		"short signature":   parts[0] + "." + parts[1] + "." + b64.EncodeToString([]byte("short")),
		"padded base64":     parts[0] + "=." + parts[1] + "." + parts[2],
		"claims not json":   parts[0] + "." + b64.EncodeToString([]byte("[1,2")) + "." + parts[2],
	}
	for name, tok := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(tok); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

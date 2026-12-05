package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

const (
	fakeClientID     = "pqc-interop"
	fakeClientSecret = "s3cret/with+form&chars"
)

// fakeIssuer serves what the live run reads from a QAuth server: RFC 8414
// metadata, the JWKS, client_credentials tokens and introspection with the
// detached signature. Its knobs make it misbehave the ways the run has to
// catch.
type fakeIssuer struct {
	f *fixture
	// changeJWKS edits the AKP entry before the JWKS is served.
	changeJWKS func(akp map[string]any)
	// sameSignature hands every token the first token's ML-DSA-65 signature.
	sameSignature bool

	mu         sync.Mutex
	signatures map[string]string
	first      string
	issued     int
}

func newFakeIssuer(t *testing.T, f *fixture) (*fakeIssuer, *httptest.Server) {
	fake := &fakeIssuer{f: f, signatures: map[string]string{}}
	server := httptest.NewServer(fake.handler(t))
	t.Cleanup(server.Close)
	return fake, server
}

func (fake *fakeIssuer) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	var issuer string
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		issuer = "http://" + r.Host
		writeJSON(w, map[string]any{
			"issuer":                 issuer,
			"jwks_uri":               issuer + "/.well-known/jwks.json",
			"token_endpoint":         issuer + "/oauth/token",
			"introspection_endpoint": issuer + "/oauth/introspect",
		})
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		entries := fake.f.entries()
		if fake.changeJWKS != nil {
			fake.changeJWKS(entries[0])
		}
		writeJSON(w, map[string]any{"keys": entries})
	})
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if !fake.authenticated(w, r) {
			return
		}
		if r.PostFormValue("grant_type") != "client_credentials" || r.PostFormValue("scope") != "pqc:interop" {
			http.Error(w, "bad grant", http.StatusBadRequest)
			return
		}
		fake.mu.Lock()
		fake.issued++
		jti := fmt.Sprintf("jti-%d", fake.issued)
		fake.mu.Unlock()
		compact, signature := fake.f.issue(t, claims(jti))
		fake.mu.Lock()
		if fake.first == "" {
			fake.first = signature
		}
		if fake.sameSignature {
			signature = fake.first
		}
		fake.signatures[compact] = signature
		fake.mu.Unlock()
		writeJSON(w, map[string]any{"access_token": compact, "token_type": "Bearer", "expires_in": 900})
	})
	mux.HandleFunc("POST /oauth/introspect", func(w http.ResponseWriter, r *http.Request) {
		if !fake.authenticated(w, r) {
			return
		}
		fake.mu.Lock()
		signature, found := fake.signatures[r.PostFormValue("token")]
		fake.mu.Unlock()
		if !found {
			writeJSON(w, map[string]any{"active": false})
			return
		}
		writeJSON(w, map[string]any{"active": true, "pqc_signature": signature, "pqc_alg": algMLDSA65})
	})
	return mux
}

// authenticated holds the client to client_secret_basic, with the id and
// secret form-decoded after the Basic decoding (RFC 6749 §2.3.1). The secret
// has a "+" in it, which a client that skips the form encoding sends as is
// and which decodes here to a space.
func (fake *fakeIssuer) authenticated(w http.ResponseWriter, r *http.Request) bool {
	id, secret, ok := r.BasicAuth()
	if ok {
		id, idErr := url.QueryUnescape(id)
		secret, secretErr := url.QueryUnescape(secret)
		if idErr == nil && secretErr == nil && id == fakeClientID && secret == fakeClientSecret {
			return true
		}
	}
	http.Error(w, "invalid_client", http.StatusUnauthorized)
	return false
}

func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func runAgainst(t *testing.T, server *httptest.Server, keyPath string) (int, string) {
	t.Helper()
	secretPath := writeFile(t, "secret", []byte(fakeClientSecret+"\n"))
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"live",
		"-issuer", server.URL,
		"-client-id", fakeClientID,
		"-client-secret-file", secretPath,
		"-ed25519-key", keyPath,
	}, &stdout, &stderr)
	if stderr.Len() > 0 {
		t.Logf("stderr: %s", stderr.String())
	}
	return code, stdout.String()
}

func TestLiveAcceptsAnHonestIssuerAndRefusesEveryCase(t *testing.T) {
	f := newFixture(t)
	_, server := newFakeIssuer(t, f)
	code, out := runAgainst(t, server, f.writeKey(t))
	if code != exitOK {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, line := range []string{
		"ok    the published JWKS has the RFC 9964 AKP shape",
		"ok    accepts hybrid token 1",
		"ok    accepts hybrid token 2",
		"ok    refuses a tampered payload, re-signed with Ed25519",
		"ok    refuses the ML-DSA-65 signature of another token",
		"ok    refuses a signed pqc_kid that names another published ML-DSA-65 key",
		"ok    refuses a signed pqc_kid that names the Ed25519 key",
		"ok    refuses a signed pqc_kid that names no published key",
		"ok    refuses the token when the key its pqc_kid names did not sign it",
		"ok    refuses the JWKS when the AKP key has no pub",
		"ok    refuses the JWKS when the AKP key carries priv",
		"ok    refuses the JWKS when the AKP key's alg is ML-DSA-44",
		"ok    refuses the JWKS when the AKP key's pub is an SPKI, not the raw key",
		"13 checks, 0 failed",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("missing %q in:\n%s", line, out)
		}
	}
}

// The job's acceptance criterion: a JWKS whose AKP entry changes shape fails
// the run.
func TestLiveFailsWhenThePublishedAKPKeyChangesShape(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"pub missing": func(akp map[string]any) { delete(akp, "pub") },
		"priv added":  func(akp map[string]any) { akp["priv"] = "AAAA" },
		"wrong alg":   func(akp map[string]any) { akp["alg"] = "ML-DSA-87" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			fake, server := newFakeIssuer(t, f)
			fake.changeJWKS = change
			code, out := runAgainst(t, server, f.writeKey(t))
			if code != exitFailed || !strings.Contains(out, "FAIL  the published JWKS has the RFC 9964 AKP shape") {
				t.Fatalf("exit %d:\n%s", code, out)
			}
		})
	}
}

func TestLiveFailsWhenTheServerSignsWithAContext(t *testing.T) {
	f := newFixture(t)
	f.context = "qauth"
	_, server := newFakeIssuer(t, f)
	code, out := runAgainst(t, server, f.writeKey(t))
	if code != exitFailed || !strings.Contains(out, "FAIL  accepts hybrid token 1") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestLiveFailsWhenTheServerHandsOutAnotherTokensSignature(t *testing.T) {
	f := newFixture(t)
	fake, server := newFakeIssuer(t, f)
	fake.sameSignature = true
	code, out := runAgainst(t, server, f.writeKey(t))
	if code != exitFailed || !strings.Contains(out, "FAIL  accepts hybrid token 2") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestLiveStopsWhenTheKeyIsNotTheServers(t *testing.T) {
	f := newFixture(t)
	_, server := newFakeIssuer(t, f)
	other := *f
	_, other.edKey, _ = ed25519.GenerateKey(rand.Reader)
	code, out := runAgainst(t, server, other.writeKey(t))
	if code != exitFailed || !strings.Contains(out, "is not the key the server signs with") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestVerifySubcommand(t *testing.T) {
	f := newFixture(t)
	jwks := writeFile(t, "jwks.json", f.jwks(t))
	compact, signature := f.issue(t, claims("a"))
	token := writeFile(t, "token", []byte(compact+"\n"))
	introspection := func(signature string) string {
		body, _ := json.Marshal(map[string]any{"active": true, "pqc_signature": signature, "pqc_alg": algMLDSA65})
		return writeFile(t, "introspection.json", body)
	}
	_, otherSignature := f.issue(t, claims("b"))

	var stdout, stderr bytes.Buffer
	if code := run([]string{"verify", "-jwks", jwks, "-token", token, "-introspection", introspection(signature)}, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "accepted") {
		t.Fatalf("output: %s", stdout.String())
	}

	stdout.Reset()
	if code := run([]string{"verify", "-jwks", jwks, "-token", token, "-introspection", introspection(otherSignature)}, &stdout, &stderr); code != exitFailed {
		t.Fatalf("exit %d: %s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "ML-DSA-65: refused") || !strings.Contains(stdout.String(), "Ed25519:   verifies") {
		t.Fatalf("output: %s", stdout.String())
	}
}

func TestUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	for _, args := range [][]string{
		nil,
		{"sign"},
		{"verify", "-jwks", "x"},
		{"live", "-issuer", "http://x"},
		{"verify", "-bogus"},
	} {
		if code := run(args, &stdout, &stderr); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
	if code := run([]string{"help"}, &stdout, &stderr); code != exitOK {
		t.Errorf("help: exit %d", code)
	}
}

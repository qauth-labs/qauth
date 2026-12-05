package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// fixture is an issuer made of Go's own keys: it signs hybrid tokens the way
// the carrier describes them, so the tests exercise this tool's reading
// without a server. The live run is the check against QAuth.
type fixture struct {
	edKey ed25519.PrivateKey
	edKid string
	mlKey *mldsa.PrivateKey
	mlKid string
	// context is the ML-DSA context the fixture signs with; QAuth's is empty.
	context string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{edKey: edKey, edKid: "ed-kid", mlKey: mlKey, mlKid: "ml-kid"}
}

// entries is the fixture's JWKS as QAuth shapes it: one AKP, one OKP entry.
func (f *fixture) entries() []map[string]any {
	return []map[string]any{
		{
			"kty": "AKP",
			"alg": algMLDSA65,
			"kid": f.mlKid,
			"use": "sig",
			"pub": base64URL.EncodeToString(f.mlKey.PublicKey().Bytes()),
		},
		{
			"kty": "OKP",
			"crv": "Ed25519",
			"alg": algEdDSA,
			"kid": f.edKid,
			"use": "sig",
			"x":   base64URL.EncodeToString(f.edKey.Public().(ed25519.PublicKey)),
		},
	}
}

func encodeJWKS(t *testing.T, entries []map[string]any) []byte {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{"keys": entries})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func (f *fixture) jwks(t *testing.T) []byte {
	return encodeJWKS(t, f.entries())
}

// issue signs a hybrid token over claims and returns it with its detached
// ML-DSA-65 signature.
func (f *fixture) issue(t *testing.T, claims map[string]any) (string, string) {
	t.Helper()
	header, err := json.Marshal(map[string]any{
		"alg":     algEdDSA,
		"kid":     f.edKid,
		"typ":     "at+jwt",
		"pqc_ver": parallelHybridID,
		"pqc_alg": algMLDSA65,
		"pqc_kid": f.mlKid,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64URL.EncodeToString(header) + "." + base64URL.EncodeToString(payload)
	// A nil interface, not a nil *mldsa.Options: no context at all.
	var opts crypto.SignerOpts
	if f.context != "" {
		opts = &mldsa.Options{Context: f.context}
	}
	pqcSignature, err := f.mlKey.Sign(nil, []byte(input), opts)
	if err != nil {
		t.Fatal(err)
	}
	compact := input + "." + base64URL.EncodeToString(ed25519.Sign(f.edKey, []byte(input)))
	return compact, base64URL.EncodeToString(pqcSignature)
}

func claims(jti string) map[string]any {
	return map[string]any{"iss": "https://issuer.test", "sub": "pqc-interop", "jti": jti, "exp": 2000000000}
}

// writeKey writes the fixture's Ed25519 key as PKCS#8 PEM, as openssl
// genpkey does.
func (f *fixture) writeKey(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(f.edKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ed25519.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFile(t *testing.T, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

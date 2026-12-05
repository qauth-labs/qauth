package main

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestParseKeySetAcceptsQAuthsShape(t *testing.T) {
	f := newFixture(t)
	keys, err := ParseKeySet(f.jwks(t))
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	if keys.mldsa[f.mlKid] == nil || keys.ed25519[f.edKid] == nil {
		t.Fatalf("keys not indexed by kid: %+v", keys)
	}
	if keys.mldsa[f.edKid] != nil || keys.ed25519[f.mlKid] != nil {
		t.Fatal("a kid resolves across key types")
	}
}

func TestParseKeySetIgnoresOtherKeyTypes(t *testing.T) {
	f := newFixture(t)
	entries := append(f.entries(), map[string]any{"kty": "RSA", "kid": "rsa-kid", "alg": "RS256", "n": "AQAB", "e": "AQAB"})
	if _, err := ParseKeySet(encodeJWKS(t, entries)); err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
}

func TestParseKeySetRefusesAChangedAKPShape(t *testing.T) {
	cases := []struct {
		name   string
		member string
		change func(f *fixture, akp map[string]any)
	}{
		{"missing pub", "pub", func(_ *fixture, akp map[string]any) { delete(akp, "pub") }},
		{"empty pub", "pub", func(_ *fixture, akp map[string]any) { akp["pub"] = "" }},
		{"pub not a string", "pub", func(_ *fixture, akp map[string]any) { akp["pub"] = 1952 }},
		{"padded pub", "pub", func(_ *fixture, akp map[string]any) { akp["pub"] = akp["pub"].(string) + "=" }},
		{"pub with a line break", "pub", func(_ *fixture, akp map[string]any) {
			pub := akp["pub"].(string)
			akp["pub"] = pub[:64] + "\n" + pub[64:]
		}},
		{"pub in the standard alphabet", "pub", func(f *fixture, akp map[string]any) {
			akp["pub"] = base64.RawStdEncoding.EncodeToString(f.mlKey.PublicKey().Bytes())
		}},
		{"truncated pub", "pub", func(f *fixture, akp map[string]any) {
			akp["pub"] = base64URL.EncodeToString(f.mlKey.PublicKey().Bytes()[:1951])
		}},
		{"pub as an SPKI", "pub", func(f *fixture, akp map[string]any) {
			akp["pub"] = base64URL.EncodeToString(append(append([]byte{}, mlDSA65SPKIPrefix...), f.mlKey.PublicKey().Bytes()...))
		}},
		{"priv", "priv", func(f *fixture, akp map[string]any) { akp["priv"] = base64URL.EncodeToString(f.mlKey.Bytes()) }},
		{"wrong alg", "alg", func(_ *fixture, akp map[string]any) { akp["alg"] = "ML-DSA-44" }},
		{"alg spelled as a COSE name", "alg", func(_ *fixture, akp map[string]any) { akp["alg"] = "ML-DSA65" }},
		{"missing alg", "alg", func(_ *fixture, akp map[string]any) { delete(akp, "alg") }},
		{"missing kid", "kid", func(_ *fixture, akp map[string]any) { delete(akp, "kid") }},
		{"kid not a string", "kid", func(_ *fixture, akp map[string]any) { akp["kid"] = 7 }},
		{"use enc", "use", func(_ *fixture, akp map[string]any) { akp["use"] = "enc" }},
		{"empty use", "use", func(_ *fixture, akp map[string]any) { akp["use"] = "" }},
		{"null use", "use", func(_ *fixture, akp map[string]any) { akp["use"] = nil }},
		{"null kid", "kid", func(_ *fixture, akp map[string]any) { akp["kid"] = nil }},
		{"null pub", "pub", func(_ *fixture, akp map[string]any) { akp["pub"] = nil }},
		{"a member QAuth does not publish", "key_ops", func(_ *fixture, akp map[string]any) { akp["key_ops"] = []string{"verify"} }},
		{"kty not a string", "kty", func(_ *fixture, akp map[string]any) { akp["kty"] = true }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			entries := f.entries()
			c.change(f, entries[0])
			_, err := ParseKeySet(encodeJWKS(t, entries))
			var shape *ShapeError
			if !errors.As(err, &shape) {
				t.Fatalf("ParseKeySet = %v, want a ShapeError", err)
			}
			if shape.Member != c.member {
				t.Fatalf("refused for %q, want %q: %v", shape.Member, c.member, err)
			}
		})
	}
}

func TestParseKeySetRefusesPrivateMembersOnAnyKey(t *testing.T) {
	for _, member := range privateMembers {
		t.Run(member, func(t *testing.T) {
			f := newFixture(t)
			entries := append(f.entries(), map[string]any{"kty": "RSA", "kid": "rsa-kid", "n": "AQAB", "e": "AQAB"})
			entries[1][member] = "AAAA"
			entries[2][member] = "AAAA"
			_, err := ParseKeySet(encodeJWKS(t, entries))
			var shape *ShapeError
			if !errors.As(err, &shape) || shape.Member != member {
				t.Fatalf("ParseKeySet = %v, want a ShapeError on %q", err, member)
			}
		})
	}
}

func TestParseKeySetRefusesTwoKeysUnderOneKid(t *testing.T) {
	f := newFixture(t)
	entries := f.entries()
	entries[1]["kid"] = f.mlKid
	_, err := ParseKeySet(encodeJWKS(t, entries))
	var shape *ShapeError
	if !errors.As(err, &shape) || shape.Member != "kid" {
		t.Fatalf("ParseKeySet = %v, want a ShapeError on kid", err)
	}
}

func TestParseKeySetRefusesASetWithoutAKPKey(t *testing.T) {
	f := newFixture(t)
	_, err := ParseKeySet(encodeJWKS(t, f.entries()[1:]))
	if err == nil || !strings.Contains(err.Error(), "no AKP") {
		t.Fatalf("ParseKeySet = %v, want a refusal for the missing AKP key", err)
	}
}

func TestParseKeySetRefusesMalformedDocuments(t *testing.T) {
	f := newFixture(t)
	for name, raw := range map[string]string{
		"not JSON":              "keys",
		"no keys member":        `{"jwks":[]}`,
		"keys not an array":     `{"keys":{}}`,
		"data after the object": string(f.jwks(t)) + "}",
		"two documents":         string(f.jwks(t)) + string(f.jwks(t)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseKeySet([]byte(raw)); err == nil {
				t.Fatal("ParseKeySet accepted it")
			}
		})
	}
}

func TestDecodeBase64URLIsStrict(t *testing.T) {
	if _, err := decodeBase64URL("AQAB"); err != nil {
		t.Fatalf("AQAB: %v", err)
	}
	// "AR" carries a set bit past the one decoded byte.
	for _, encoded := range []string{"AQAB=", "AQ+B", "AQ/B", "AQ\nAB", " AQAB", "AR", "A"} {
		if _, err := decodeBase64URL(encoded); err == nil {
			t.Errorf("%q decoded", encoded)
		}
	}
}

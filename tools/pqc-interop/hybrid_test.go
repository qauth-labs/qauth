package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"strings"
	"testing"
)

func verifyFixture(t *testing.T, keys *KeySet, compact, pqcSignature string) Outcome {
	t.Helper()
	token, err := ParseToken(compact)
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	return Verify(keys, token, pqcSignature)
}

// refusedByMLDSAOnly requires the Ed25519 half to accept and the ML-DSA-65
// half to refuse, with a reason that names want.
func refusedByMLDSAOnly(t *testing.T, outcome Outcome, want string) {
	t.Helper()
	if outcome.Ed25519 != nil {
		t.Fatalf("Ed25519 refused: %v", outcome.Ed25519)
	}
	if outcome.MLDSA == nil {
		t.Fatal("ML-DSA-65 accepted")
	}
	if !strings.Contains(outcome.MLDSA.Error(), want) {
		t.Fatalf("ML-DSA-65 refused with %q, want %q", outcome.MLDSA, want)
	}
	if outcome.Accepted() {
		t.Fatal("Accepted() with a refused half")
	}
}

func TestVerifyAcceptsAHybridToken(t *testing.T) {
	f := newFixture(t)
	keys, err := ParseKeySet(f.jwks(t))
	if err != nil {
		t.Fatal(err)
	}
	compact, signature := f.issue(t, claims("a"))
	if outcome := verifyFixture(t, keys, compact, signature); !outcome.Accepted() {
		t.Fatalf("refused: %+v", outcome)
	}
}

func TestVerifyRefusesWithTheMLDSAHalfAlone(t *testing.T) {
	f := newFixture(t)
	jwks := f.jwks(t)
	keys, err := ParseKeySet(jwks)
	if err != nil {
		t.Fatal(err)
	}
	compact, signature := f.issue(t, claims("a"))
	_, otherSignature := f.issue(t, claims("b"))
	token, err := ParseToken(compact)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("tampered payload", func(t *testing.T) {
		forged, err := tamperedPayload(f.edKey, token)
		if err != nil {
			t.Fatal(err)
		}
		refusedByMLDSAOnly(t, verifyFixture(t, keys, forged, signature), "does not verify")
	})
	t.Run("signature of another token", func(t *testing.T) {
		refusedByMLDSAOnly(t, verifyFixture(t, keys, compact, otherSignature), "does not verify")
	})
	t.Run("pqc_kid naming another ML-DSA-65 key", func(t *testing.T) {
		widened, err := withSecondMLDSAKey(jwks)
		if err != nil {
			t.Fatal(err)
		}
		widenedKeys, err := ParseKeySet(widened)
		if err != nil {
			t.Fatal(err)
		}
		forged, err := withPqcKid(f.edKey, token, secondKeyKid)
		if err != nil {
			t.Fatal(err)
		}
		refusedByMLDSAOnly(t, verifyFixture(t, widenedKeys, forged, signature), "does not verify under pqc_kid \""+secondKeyKid)
	})
	t.Run("the key under pqc_kid is not the one that signed", func(t *testing.T) {
		moved, err := withSigningKeyMoved(jwks, token)
		if err != nil {
			t.Fatal(err)
		}
		movedKeys, err := ParseKeySet(moved)
		if err != nil {
			t.Fatal(err)
		}
		if movedKeys.mldsa[movedKeyKid] == nil || !movedKeys.mldsa[movedKeyKid].Equal(f.mlKey.PublicKey()) {
			t.Fatal("the signing key is not published under the moved kid")
		}
		refusedByMLDSAOnly(t, verifyFixture(t, movedKeys, compact, signature), "does not verify under pqc_kid \""+f.mlKid)
	})
	t.Run("pqc_kid naming the Ed25519 key", func(t *testing.T) {
		forged, err := withPqcKid(f.edKey, token, f.edKid)
		if err != nil {
			t.Fatal(err)
		}
		refusedByMLDSAOnly(t, verifyFixture(t, keys, forged, signature), "no ML-DSA-65 key is published")
	})
	t.Run("pqc_kid naming no key", func(t *testing.T) {
		forged, err := withPqcKid(f.edKey, token, unpublishedKid)
		if err != nil {
			t.Fatal(err)
		}
		refusedByMLDSAOnly(t, verifyFixture(t, keys, forged, signature), "no ML-DSA-65 key is published")
	})
	t.Run("truncated signature", func(t *testing.T) {
		refusedByMLDSAOnly(t, verifyFixture(t, keys, compact, signature[:len(signature)-4]), "bytes, expected 3309")
	})
	t.Run("padded signature", func(t *testing.T) {
		refusedByMLDSAOnly(t, verifyFixture(t, keys, compact, signature+"="), "not unpadded base64url")
	})
}

// A signature made with a context string other than the empty one RFC 9964
// uses is refused: the reader does not guess contexts.
func TestVerifyRefusesASignatureWithAContext(t *testing.T) {
	f := newFixture(t)
	f.context = "qauth"
	keys, err := ParseKeySet(f.jwks(t))
	if err != nil {
		t.Fatal(err)
	}
	compact, signature := f.issue(t, claims("a"))
	refusedByMLDSAOnly(t, verifyFixture(t, keys, compact, signature), "does not verify")
}

func TestVerifyHoldsToTheSignedHeader(t *testing.T) {
	f := newFixture(t)
	keys, err := ParseKeySet(f.jwks(t))
	if err != nil {
		t.Fatal(err)
	}
	compact, signature := f.issue(t, claims("a"))
	token, err := ParseToken(compact)
	if err != nil {
		t.Fatal(err)
	}
	for member, value := range map[string]string{
		"pqc_ver": "urn:qauth:jws:parallel-hybrid:v1",
		"pqc_alg": "ML-DSA-44",
	} {
		t.Run(member, func(t *testing.T) {
			changed := &Token{Header: map[string]json.RawMessage{}, SigningInput: token.SigningInput, Ed25519Signature: token.Ed25519Signature}
			for k, v := range token.Header {
				changed.Header[k] = v
			}
			changed.Header[member] = json.RawMessage(`"` + value + `"`)
			if outcome := Verify(keys, changed, signature); outcome.MLDSA == nil || !strings.Contains(outcome.MLDSA.Error(), member) {
				t.Fatalf("ML-DSA-65 = %v, want a refusal naming %s", outcome.MLDSA, member)
			}
			delete(changed.Header, member)
			if outcome := Verify(keys, changed, signature); outcome.MLDSA == nil || !strings.Contains(outcome.MLDSA.Error(), member+" missing") {
				t.Fatalf("ML-DSA-65 = %v, want a refusal for the missing %s", outcome.MLDSA, member)
			}
		})
	}
}

func TestVerifyReportsTheEd25519HalfApart(t *testing.T) {
	f := newFixture(t)
	keys, err := ParseKeySet(f.jwks(t))
	if err != nil {
		t.Fatal(err)
	}
	compact, signature := f.issue(t, claims("a"))
	token, err := ParseToken(compact)
	if err != nil {
		t.Fatal(err)
	}
	token.Ed25519Signature = append([]byte{}, token.Ed25519Signature...)
	token.Ed25519Signature[0] ^= 1
	outcome := Verify(keys, token, signature)
	if outcome.Ed25519 == nil || outcome.MLDSA != nil || outcome.Accepted() {
		t.Fatalf("outcome %+v, want the Ed25519 half alone refused", outcome)
	}

	// A token whose classical half is signed by a key the set does not hold.
	_, stranger, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := tamperedPayload(stranger, token)
	if err != nil {
		t.Fatal(err)
	}
	if outcome := verifyFixture(t, keys, forged, signature); outcome.Ed25519 == nil {
		t.Fatal("Ed25519 accepted a signature by a key the set does not hold")
	}
}

func TestParseTokenRefusesMalformedTokens(t *testing.T) {
	f := newFixture(t)
	compact, _ := f.issue(t, claims("a"))
	parts := strings.Split(compact, ".")
	for name, value := range map[string]string{
		"two parts":         parts[0] + "." + parts[1],
		"four parts":        compact + ".",
		"padded header":     parts[0] + "=." + parts[1] + "." + parts[2],
		"header not JSON":   base64URL.EncodeToString([]byte("header")) + "." + parts[1] + "." + parts[2],
		"payload not JSON":  parts[0] + "." + base64URL.EncodeToString([]byte("[]")) + "." + parts[2],
		"header JSON array": base64URL.EncodeToString([]byte("[]")) + "." + parts[1] + "." + parts[2],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseToken(value); err == nil {
				t.Fatal("ParseToken accepted it")
			}
		})
	}
}

func TestParseIntrospection(t *testing.T) {
	signature := strings.Repeat("A", 4412)
	if got, err := ParseIntrospection([]byte(`{"active":true,"pqc_signature":"` + signature + `","pqc_alg":"ML-DSA-65"}`)); err != nil || got.PqcSignature != signature {
		t.Fatalf("ParseIntrospection = %+v, %v", got, err)
	}
	for name, body := range map[string]string{
		"inactive":         `{"active":false}`,
		"active missing":   `{"pqc_signature":"AAAA","pqc_alg":"ML-DSA-65"}`,
		"no signature":     `{"active":true,"pqc_alg":"ML-DSA-65"}`,
		"empty signature":  `{"active":true,"pqc_signature":"","pqc_alg":"ML-DSA-65"}`,
		"no pqc_alg":       `{"active":true,"pqc_signature":"AAAA"}`,
		"another pqc_alg":  `{"active":true,"pqc_signature":"AAAA","pqc_alg":"ML-DSA-44"}`,
		"active as string": `{"active":"true","pqc_signature":"AAAA","pqc_alg":"ML-DSA-65"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseIntrospection([]byte(body)); err == nil {
				t.Fatal("ParseIntrospection accepted it")
			}
		})
	}
}

// The SPKI prefix wraps exactly a raw ML-DSA-65 public key.
func TestSPKIPrefixLengths(t *testing.T) {
	total := len(mlDSA65SPKIPrefix) + mldsa.MLDSA65PublicKeySize
	if got := 4 + int(mlDSA65SPKIPrefix[2])<<8 + int(mlDSA65SPKIPrefix[3]); got != total {
		t.Fatalf("SEQUENCE length %d, want %d", got, total)
	}
	if got := int(mlDSA65SPKIPrefix[19])<<8 + int(mlDSA65SPKIPrefix[20]); got != mldsa.MLDSA65PublicKeySize+1 {
		t.Fatalf("BIT STRING length %d, want %d", got, mldsa.MLDSA65PublicKeySize+1)
	}
}

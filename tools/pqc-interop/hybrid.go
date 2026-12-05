package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// parallelHybridID is the version a hybrid token names in its signed pqc_ver
// header member: the rules this reader follows.
const parallelHybridID = "urn:qauth:jws:parallel-hybrid:v1-rc.0"

var base64URL = base64.RawURLEncoding.Strict()

// Token is a compact JWS split into what both halves of a hybrid token sign.
type Token struct {
	EncodedHeader  string
	EncodedPayload string
	Header         map[string]json.RawMessage
	// SigningInput is the JWS Signing Input (RFC 7515 §5.1): the ASCII bytes
	// of BASE64URL(header) "." BASE64URL(payload). The Ed25519 signature and
	// the detached ML-DSA-65 signature both sign exactly these bytes.
	SigningInput     []byte
	Ed25519Signature []byte
}

// ParseToken splits a compact JWS and decodes its protected header.
func ParseToken(compact string) (*Token, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("token: %d parts, expected the 3 of a compact JWS", len(parts))
	}
	headerJSON, err := decodeBase64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("token: header: %w", err)
	}
	var header map[string]json.RawMessage
	if err := decodeStrictJSON(headerJSON, &header); err != nil || header == nil {
		return nil, errors.New("token: the header is not a JSON object")
	}
	payloadJSON, err := decodeBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("token: payload: %w", err)
	}
	var payload map[string]json.RawMessage
	if err := decodeStrictJSON(payloadJSON, &payload); err != nil || payload == nil {
		return nil, errors.New("token: the payload is not a JSON object")
	}
	signature, err := decodeBase64URL(parts[2])
	if err != nil {
		return nil, fmt.Errorf("token: signature: %w", err)
	}
	return &Token{
		EncodedHeader:    parts[0],
		EncodedPayload:   parts[1],
		Header:           header,
		SigningInput:     []byte(parts[0] + "." + parts[1]),
		Ed25519Signature: signature,
	}, nil
}

// Outcome is what each half of a hybrid token came to: nil when it verifies,
// otherwise why not. The halves are checked apart, so a check can show that
// the ML-DSA-65 half refuses a token on its own.
type Outcome struct {
	Ed25519 error
	MLDSA   error
}

// Accepted reports whether the token verifies as a whole. The ML-DSA-65 half
// reads pqc_kid from the protected header, which only the Ed25519 signature
// authenticates; a header is trusted only when both halves hold.
func (o Outcome) Accepted() bool { return o.Ed25519 == nil && o.MLDSA == nil }

// Verify checks a hybrid token's two signatures with the published keys: the
// Ed25519 signature with the OKP key the header's kid names, the detached
// ML-DSA-65 signature with the AKP key the header's pqc_kid names.
func Verify(keys *KeySet, token *Token, pqcSignature string) Outcome {
	return Outcome{
		Ed25519: verifyEd25519(keys, token),
		MLDSA:   verifyMLDSA(keys, token, pqcSignature),
	}
}

func verifyEd25519(keys *KeySet, token *Token) error {
	alg, err := headerString(token, "alg")
	if err != nil {
		return err
	}
	if alg != algEdDSA {
		return fmt.Errorf("header alg %q, expected %q", alg, algEdDSA)
	}
	kid, err := headerString(token, "kid")
	if err != nil {
		return err
	}
	key, found := keys.ed25519[kid]
	if !found {
		return fmt.Errorf("no Ed25519 key is published under kid %q", kid)
	}
	if !ed25519.Verify(key, token.SigningInput, token.Ed25519Signature) {
		return errors.New("the Ed25519 signature does not verify")
	}
	return nil
}

func verifyMLDSA(keys *KeySet, token *Token, pqcSignature string) error {
	version, err := headerString(token, "pqc_ver")
	if err != nil {
		return err
	}
	if version != parallelHybridID {
		return fmt.Errorf("header pqc_ver %q, expected %q", version, parallelHybridID)
	}
	alg, err := headerString(token, "pqc_alg")
	if err != nil {
		return err
	}
	if alg != algMLDSA65 {
		return fmt.Errorf("header pqc_alg %q, expected %q", alg, algMLDSA65)
	}
	kid, err := headerString(token, "pqc_kid")
	if err != nil {
		return err
	}
	key, found := keys.mldsa[kid]
	if !found {
		return fmt.Errorf("no ML-DSA-65 key is published under pqc_kid %q", kid)
	}
	signature, err := decodeBase64URL(pqcSignature)
	if err != nil {
		return fmt.Errorf("pqc_signature: %w", err)
	}
	if len(signature) != mldsa.MLDSA65SignatureSize {
		return fmt.Errorf("pqc_signature: %d bytes, expected %d", len(signature), mldsa.MLDSA65SignatureSize)
	}
	// Pure ML-DSA with the empty context string, as RFC 9964 uses it in JOSE.
	if err := mldsa.Verify(key, token.SigningInput, signature, nil); err != nil {
		return fmt.Errorf("the ML-DSA-65 signature does not verify under pqc_kid %q: %v", kid, err)
	}
	return nil
}

func headerString(token *Token, member string) (string, error) {
	raw, present := token.Header[member]
	if !present {
		return "", fmt.Errorf("header %s missing", member)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || value == "" {
		return "", fmt.Errorf("header %s is not a non-empty string", member)
	}
	return value, nil
}

// Introspection is the part of an RFC 7662 response this check reads.
type Introspection struct {
	PqcSignature string
}

// ParseIntrospection reads an introspection response and refuses it unless
// the token is active and the response hands over its ML-DSA-65 signature.
// The response's pqc_alg is a transport hint: the token's signed pqc_alg is
// the one Verify holds to, and the two have to agree.
func ParseIntrospection(raw []byte) (*Introspection, error) {
	var body struct {
		Active       *bool   `json:"active"`
		PqcSignature *string `json:"pqc_signature"`
		PqcAlg       *string `json:"pqc_alg"`
	}
	if err := decodeStrictJSON(raw, &body); err != nil {
		return nil, fmt.Errorf("introspection: %w", err)
	}
	if body.Active == nil || !*body.Active {
		return nil, errors.New("introspection: the token is not active")
	}
	if body.PqcSignature == nil || *body.PqcSignature == "" {
		return nil, errors.New("introspection: no pqc_signature")
	}
	if body.PqcAlg == nil || *body.PqcAlg != algMLDSA65 {
		return nil, fmt.Errorf("introspection: pqc_alg is not %q", algMLDSA65)
	}
	return &Introspection{PqcSignature: *body.PqcSignature}, nil
}

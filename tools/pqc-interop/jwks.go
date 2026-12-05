package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// algMLDSA65 is the RFC 9964 algorithm name of ML-DSA-65, the only
	// ML-DSA parameter set QAuth signs with.
	algMLDSA65 = "ML-DSA-65"
	// algEdDSA is the JWS algorithm of the classical half (RFC 8037).
	algEdDSA = "EdDSA"
)

// akpMembers are the members a published AKP key may carry. RFC 9964 makes
// kty, alg and pub required; use and kid are RFC 7517's. Any other member,
// priv above all, is a change of shape that someone has to look at.
var akpMembers = map[string]bool{"kty": true, "alg": true, "pub": true, "use": true, "kid": true}

// privateMembers are the members that carry private key material in any key
// type: RFC 9964's priv, RFC 7518's d, p, q, dp, dq, qi, oth and k. None of
// them belongs in a published key set (RFC 7517 §9.3).
var privateMembers = []string{"priv", "d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// ShapeError says which member of which published key is wrong.
type ShapeError struct {
	Index   int
	Kid     string
	Member  string
	Problem string
}

func (e *ShapeError) Error() string {
	return fmt.Sprintf("jwks: key %d (kid %q): %s: %s", e.Index, e.Kid, e.Member, e.Problem)
}

// KeySet holds the keys of a JWKS that a hybrid token is checked with, each
// by its kid and kept apart by type: a pqc_kid resolves only among the AKP
// keys, a kid only among the Ed25519 ones.
type KeySet struct {
	ed25519 map[string]ed25519.PublicKey
	mldsa   map[string]*mldsa.PublicKey
}

// ParseKeySet reads a JWKS and refuses it unless every AKP key has exactly
// the RFC 9964 shape QAuth publishes: kty "AKP", alg "ML-DSA-65", pub the
// base64url of the 1952-byte raw public key, a kid, and no private member.
// It also refuses a private member on a key of any type, two keys under one
// kid, and a set without an AKP key.
func ParseKeySet(raw []byte) (*KeySet, error) {
	var doc struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := decodeStrictJSON(raw, &doc); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	if doc.Keys == nil {
		return nil, errors.New("jwks: no keys member")
	}

	set := &KeySet{ed25519: map[string]ed25519.PublicKey{}, mldsa: map[string]*mldsa.PublicKey{}}
	kids := map[string]bool{}
	for index, entry := range doc.Keys {
		kid, err := optionalString(entry, "kid")
		if err != nil {
			return nil, &ShapeError{Index: index, Member: "kid", Problem: err.Error()}
		}
		shape := func(member, problem string) error {
			return &ShapeError{Index: index, Kid: kid, Member: member, Problem: problem}
		}
		for _, member := range privateMembers {
			if _, present := entry[member]; present {
				return nil, shape(member, "a private key member in a published key set")
			}
		}
		if kid != "" {
			if kids[kid] {
				return nil, shape("kid", "two keys are published under this kid")
			}
			kids[kid] = true
		}
		kty, err := requiredString(entry, "kty")
		if err != nil {
			return nil, shape("kty", err.Error())
		}

		switch kty {
		case "AKP":
			key, problemMember, problem := parseAKP(entry, kid)
			if problem != "" {
				return nil, shape(problemMember, problem)
			}
			set.mldsa[kid] = key
		case "OKP":
			key, problemMember, problem := parseEd25519(entry, kid)
			if problem != "" {
				return nil, shape(problemMember, problem)
			}
			if key != nil {
				set.ed25519[kid] = key
			}
		}
		// Other key types (RSA for RS256) verify nothing here; the private
		// member check above is all they get.
	}
	if len(set.mldsa) == 0 {
		return nil, errors.New("jwks: no AKP (ML-DSA-65) key is published")
	}
	return set, nil
}

// parseAKP reads one AKP entry. It returns the member at fault and why when
// the entry is refused.
func parseAKP(entry map[string]json.RawMessage, kid string) (*mldsa.PublicKey, string, string) {
	for member := range entry {
		if !akpMembers[member] {
			return nil, member, "not a member of a published AKP key"
		}
	}
	if kid == "" {
		return nil, "kid", "missing: a pqc_kid could not name this key"
	}
	alg, err := requiredString(entry, "alg")
	if err != nil {
		return nil, "alg", err.Error()
	}
	if alg != algMLDSA65 {
		return nil, "alg", fmt.Sprintf("%q, expected %q", alg, algMLDSA65)
	}
	if problem := checkUse(entry); problem != "" {
		return nil, "use", problem
	}
	encoded, err := requiredString(entry, "pub")
	if err != nil {
		return nil, "pub", err.Error()
	}
	raw, err := decodeBase64URL(encoded)
	if err != nil {
		return nil, "pub", err.Error()
	}
	if len(raw) != mldsa.MLDSA65PublicKeySize {
		return nil, "pub", fmt.Sprintf("%d bytes, expected the %d-byte raw ML-DSA-65 public key", len(raw), mldsa.MLDSA65PublicKeySize)
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, "pub", fmt.Sprintf("not an ML-DSA-65 public key: %v", err)
	}
	return key, "", ""
}

// parseEd25519 reads one OKP entry: an Ed25519 key is returned, a key on
// another curve is skipped.
func parseEd25519(entry map[string]json.RawMessage, kid string) (ed25519.PublicKey, string, string) {
	crv, err := requiredString(entry, "crv")
	if err != nil {
		return nil, "crv", err.Error()
	}
	if crv != "Ed25519" {
		return nil, "", ""
	}
	if kid == "" {
		return nil, "kid", "missing: a token's kid could not name this key"
	}
	alg, err := optionalString(entry, "alg")
	if err != nil {
		return nil, "alg", err.Error()
	}
	if alg != "" && alg != algEdDSA {
		return nil, "alg", fmt.Sprintf("%q, expected %q", alg, algEdDSA)
	}
	if problem := checkUse(entry); problem != "" {
		return nil, "use", problem
	}
	encoded, err := requiredString(entry, "x")
	if err != nil {
		return nil, "x", err.Error()
	}
	raw, err := decodeBase64URL(encoded)
	if err != nil {
		return nil, "x", err.Error()
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, "x", fmt.Sprintf("%d bytes, expected %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), "", ""
}

// checkUse refuses a use other than "sig"; the member may be absent.
func checkUse(entry map[string]json.RawMessage) string {
	use, err := optionalString(entry, "use")
	if err != nil {
		return err.Error()
	}
	if use != "" && use != "sig" {
		return fmt.Sprintf("%q, expected \"sig\"", use)
	}
	return ""
}

func requiredString(entry map[string]json.RawMessage, member string) (string, error) {
	if _, present := entry[member]; !present {
		return "", errors.New("missing")
	}
	return optionalString(entry, member)
}

// optionalString reads a member that may be absent. A member that is present
// must be a non-empty string: null and "" are refused, not read as absent.
func optionalString(entry map[string]json.RawMessage, member string) (string, error) {
	raw, present := entry[member]
	if !present {
		return "", nil
	}
	var value *string
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return "", errors.New("not a string")
	}
	if *value == "" {
		return "", errors.New("empty")
	}
	return *value, nil
}

// decodeBase64URL decodes unpadded base64url (RFC 7515 §2) and nothing else:
// no padding, no standard-alphabet characters, no line breaks (which Go's
// decoder would otherwise skip) and no stray trailing bits.
func decodeBase64URL(encoded string) ([]byte, error) {
	if strings.ContainsAny(encoded, "=+/\r\n \t") {
		return nil, errors.New("not unpadded base64url")
	}
	raw, err := base64URL.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("not unpadded base64url: %v", err)
	}
	return raw, nil
}

// decodeStrictJSON decodes one JSON value and refuses anything after it.
func decodeStrictJSON(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON value")
	}
	return nil
}

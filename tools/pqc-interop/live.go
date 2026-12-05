package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// maxResponseBytes bounds every response read from the server.
const maxResponseBytes = 1 << 20

// Kids the negative cases point pqc_kid at. Neither is one the server
// publishes: kids it makes are JWK thumbprints.
const (
	secondKeyKid   = "pqc-interop-second-key"
	unpublishedKid = "pqc-interop-unpublished-key"
	movedKeyKid    = "pqc-interop-moved-key"
)

// mlDSA65SPKIPrefix is the DER that wraps a raw ML-DSA-65 public key into a
// SubjectPublicKeyInfo (id-ml-dsa-65, 2.16.840.1.101.3.4.3.18): a pub of this
// shape is the key in the wrong encoding.
var mlDSA65SPKIPrefix = []byte{
	0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
	0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
}

type liveRun struct {
	http         *http.Client
	clientID     string
	clientSecret string
	scope        string
	out          io.Writer
	checks       int
	failed       int
}

func runLive(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("live", flag.ContinueOnError)
	flags.SetOutput(stderr)
	issuer := flags.String("issuer", "", "the server's issuer; its RFC 8414 metadata names the endpoints")
	clientID := flags.String("client-id", "", "a confidential client with the client_credentials grant")
	secretPath := flags.String("client-secret-file", "", "a file holding the client's secret")
	keyPath := flags.String("ed25519-key", "", "the server's Ed25519 signing key, PKCS#8 PEM")
	scope := flags.String("scope", "pqc:interop", "the scope to ask for")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if *issuer == "" || *clientID == "" || *secretPath == "" || *keyPath == "" || flags.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	secret, err := os.ReadFile(*secretPath)
	if err != nil {
		fmt.Fprintf(stderr, "pqc-interop: %v\n", err)
		return exitUsage
	}
	signingKey, err := readEd25519Key(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "pqc-interop: %v\n", err)
		return exitUsage
	}

	r := &liveRun{
		http:         &http.Client{Timeout: 15 * time.Second},
		clientID:     *clientID,
		clientSecret: strings.TrimSpace(string(secret)),
		scope:        *scope,
		out:          stdout,
	}
	if err := r.all(*issuer, signingKey); err != nil {
		r.fail("the run stopped", err)
	}
	fmt.Fprintf(stdout, "%d checks, %d failed\n", r.checks, r.failed)
	if r.failed > 0 {
		return exitFailed
	}
	return exitOK
}

func (r *liveRun) pass(name, detail string) {
	r.checks++
	if detail != "" {
		fmt.Fprintf(r.out, "ok    %s (%s)\n", name, detail)
		return
	}
	fmt.Fprintf(r.out, "ok    %s\n", name)
}

func (r *liveRun) fail(name string, err error) {
	r.checks++
	r.failed++
	fmt.Fprintf(r.out, "FAIL  %s: %v\n", name, err)
}

// all runs every check. An error return means a later check could not run.
func (r *liveRun) all(issuer string, signingKey ed25519.PrivateKey) error {
	metadata, err := r.metadata(issuer)
	if err != nil {
		return err
	}

	jwks, err := r.get(metadata.JWKSURI)
	if err != nil {
		return err
	}
	keys, err := ParseKeySet(jwks)
	if err != nil {
		r.fail("the published JWKS has the RFC 9964 AKP shape", err)
		return errors.New("no key set to verify with")
	}
	r.pass("the published JWKS has the RFC 9964 AKP shape", fmt.Sprintf("%d ML-DSA-65 key(s)", len(keys.mldsa)))

	first, firstSignature, err := r.hybridToken(metadata)
	if err != nil {
		return err
	}
	second, secondSignature, err := r.hybridToken(metadata)
	if err != nil {
		return err
	}
	for index, issued := range []struct {
		token     *Token
		signature string
	}{{first, firstSignature}, {second, secondSignature}} {
		name := fmt.Sprintf("accepts hybrid token %d with the key its signed pqc_kid names", index+1)
		outcome := Verify(keys, issued.token, issued.signature)
		if !outcome.Accepted() {
			r.fail(name, fmt.Errorf("Ed25519: %s; ML-DSA-65: %s", describe(outcome.Ed25519), describe(outcome.MLDSA)))
			return errors.New("the server's own tokens do not verify")
		}
		pqcKid, _ := headerString(issued.token, "pqc_kid")
		r.pass(name, "pqc_kid "+pqcKid)
	}

	// The negative cases are signed with the server's Ed25519 key, as an
	// attacker who can forge the classical signature would sign them. That
	// only holds if the key given is the one the server signs with.
	kid, _ := headerString(first, "kid")
	if published := keys.ed25519[kid]; !published.Equal(signingKey.Public()) {
		return fmt.Errorf("the -ed25519-key is not the key the server signs with (kid %q)", kid)
	}

	r.negativeCases(keys, jwks, signingKey, first, firstSignature, secondSignature)
	r.shapeChanges(jwks, first)
	return nil
}

// negativeCases: each token below keeps a valid Ed25519 signature, so only
// the ML-DSA-65 half stands between it and acceptance, and that half has to
// refuse it.
func (r *liveRun) negativeCases(keys *KeySet, jwks []byte, signingKey ed25519.PrivateKey, token *Token, signature, otherSignature string) {
	refuse := func(name string, compact, pqcSignature string, keys *KeySet, err error) {
		if err != nil {
			r.fail(name, fmt.Errorf("the case could not be built: %v", err))
			return
		}
		forged, err := ParseToken(compact)
		if err != nil {
			r.fail(name, fmt.Errorf("the case could not be built: %v", err))
			return
		}
		outcome := Verify(keys, forged, pqcSignature)
		switch {
		case outcome.Ed25519 != nil:
			r.fail(name, fmt.Errorf("inconclusive, the Ed25519 half refused too: %v", outcome.Ed25519))
		case outcome.MLDSA == nil:
			r.fail(name, errors.New("the ML-DSA-65 half accepted it"))
		default:
			r.pass(name, "ML-DSA-65: "+outcome.MLDSA.Error())
		}
	}

	compact, err := tamperedPayload(signingKey, token)
	refuse("refuses a tampered payload, re-signed with Ed25519", compact, signature, keys, err)

	issued := string(token.SigningInput) + "." + base64URL.EncodeToString(token.Ed25519Signature)
	refuse("refuses the ML-DSA-65 signature of another token", issued, otherSignature, keys, nil)

	// The token as issued, with a key set in which the key its pqc_kid names
	// is another one and the key that signed sits, first, under another kid:
	// only resolution by pqc_kid refuses it, not a changed signing input.
	moved, err := withSigningKeyMoved(jwks, token)
	var movedKeys *KeySet
	if err == nil {
		movedKeys, err = ParseKeySet(moved)
	}
	refuse("refuses the token when the key its pqc_kid names did not sign it", issued, signature, movedKeys, err)

	widened, err := withSecondMLDSAKey(jwks)
	var widenedKeys *KeySet
	if err == nil {
		widenedKeys, err = ParseKeySet(widened)
	}
	compact, buildErr := withPqcKid(signingKey, token, secondKeyKid)
	refuse("refuses a signed pqc_kid that names another published ML-DSA-65 key", compact, signature, widenedKeys, errors.Join(err, buildErr))

	kid, _ := headerString(token, "kid")
	compact, err = withPqcKid(signingKey, token, kid)
	refuse("refuses a signed pqc_kid that names the Ed25519 key", compact, signature, keys, err)

	compact, err = withPqcKid(signingKey, token, unpublishedKid)
	refuse("refuses a signed pqc_kid that names no published key", compact, signature, keys, err)
}

// shapeChanges: the server's own JWKS with its AKP entry changed in each of
// the ways a third-party verifier would trip on must be refused.
func (r *liveRun) shapeChanges(jwks []byte, token *Token) {
	pqcKid, _ := headerString(token, "pqc_kid")
	cases := []struct {
		name   string
		member string
		change func(entry map[string]any)
	}{
		{"refuses the JWKS when the AKP key has no pub", "pub", func(entry map[string]any) {
			delete(entry, "pub")
		}},
		{"refuses the JWKS when the AKP key carries priv", "priv", func(entry map[string]any) {
			entry["priv"] = base64URL.EncodeToString(make([]byte, mldsa.PrivateKeySize))
		}},
		{"refuses the JWKS when the AKP key's alg is ML-DSA-44", "alg", func(entry map[string]any) {
			entry["alg"] = "ML-DSA-44"
		}},
		{"refuses the JWKS when the AKP key's pub is an SPKI, not the raw key", "pub", func(entry map[string]any) {
			raw, _ := decodeBase64URL(fmt.Sprint(entry["pub"]))
			entry["pub"] = base64URL.EncodeToString(append(append([]byte{}, mlDSA65SPKIPrefix...), raw...))
		}},
	}
	for _, c := range cases {
		changed, err := changeAKPEntry(jwks, pqcKid, c.change)
		if err != nil {
			r.fail(c.name, fmt.Errorf("the case could not be built: %v", err))
			continue
		}
		_, err = ParseKeySet(changed)
		var shape *ShapeError
		switch {
		case err == nil:
			r.fail(c.name, errors.New("the changed JWKS was accepted"))
		case !errors.As(err, &shape) || shape.Member != c.member:
			r.fail(c.name, fmt.Errorf("refused, but not for %s: %v", c.member, err))
		default:
			r.pass(c.name, err.Error())
		}
	}
}

// tamperedPayload extends the token's expiry by a day and signs the result
// with Ed25519; the header, and with it pqc_kid, is unchanged.
func tamperedPayload(signingKey ed25519.PrivateKey, token *Token) (string, error) {
	payloadJSON, err := decodeBase64URL(token.EncodedPayload)
	if err != nil {
		return "", err
	}
	var payload map[string]any
	if err := decodeStrictJSON(payloadJSON, &payload); err != nil {
		return "", err
	}
	exp, ok := payload["exp"].(json.Number)
	if !ok {
		return "", errors.New("the payload has no numeric exp")
	}
	seconds, err := exp.Int64()
	if err != nil {
		return "", err
	}
	payload["exp"] = json.Number(strconv.FormatInt(seconds+86400, 10))
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return signCompact(signingKey, token.EncodedHeader, base64URL.EncodeToString(encoded)), nil
}

// withPqcKid points the signed pqc_kid at another kid and signs the result
// with Ed25519; the payload is unchanged.
func withPqcKid(signingKey ed25519.PrivateKey, token *Token, kid string) (string, error) {
	header := map[string]json.RawMessage{}
	for member, value := range token.Header {
		header[member] = value
	}
	encodedKid, err := json.Marshal(kid)
	if err != nil {
		return "", err
	}
	header["pqc_kid"] = encodedKid
	encoded, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	return signCompact(signingKey, base64URL.EncodeToString(encoded), token.EncodedPayload), nil
}

func signCompact(signingKey ed25519.PrivateKey, encodedHeader, encodedPayload string) string {
	input := encodedHeader + "." + encodedPayload
	return input + "." + base64URL.EncodeToString(ed25519.Sign(signingKey, []byte(input)))
}

// withSecondMLDSAKey adds a second, freshly generated ML-DSA-65 key to the
// key set, as a set holds two during a key rotation.
func withSecondMLDSAKey(jwks []byte) ([]byte, error) {
	doc, keys, err := decodeKeySet(jwks)
	if err != nil {
		return nil, err
	}
	second, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	doc["keys"] = append(keys, map[string]any{
		"kty": "AKP",
		"alg": algMLDSA65,
		"kid": secondKeyKid,
		"use": "sig",
		"pub": base64URL.EncodeToString(second.PublicKey().Bytes()),
	})
	return json.Marshal(doc)
}

// withSigningKeyMoved publishes the key the token's pqc_kid names under
// another kid, first in the set, and a freshly generated ML-DSA-65 key under
// the token's pqc_kid. A verifier that took the first AKP key, or any key
// that verifies, would accept the token against this set.
func withSigningKeyMoved(jwks []byte, token *Token) ([]byte, error) {
	pqcKid, err := headerString(token, "pqc_kid")
	if err != nil {
		return nil, err
	}
	doc, keys, err := decodeKeySet(jwks)
	if err != nil {
		return nil, err
	}
	var signing map[string]any
	rest := make([]any, 0, len(keys))
	for _, key := range keys {
		entry, ok := key.(map[string]any)
		if ok && signing == nil && entry["kty"] == "AKP" && entry["kid"] == pqcKid {
			signing = entry
			continue
		}
		rest = append(rest, key)
	}
	if signing == nil {
		return nil, fmt.Errorf("no AKP entry under kid %q", pqcKid)
	}
	signing["kid"] = movedKeyKid
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	doc["keys"] = append(append([]any{signing}, rest...), map[string]any{
		"kty": "AKP",
		"alg": algMLDSA65,
		"kid": pqcKid,
		"use": "sig",
		"pub": base64URL.EncodeToString(other.PublicKey().Bytes()),
	})
	return json.Marshal(doc)
}

// changeAKPEntry applies change to the AKP entry published under kid.
func changeAKPEntry(jwks []byte, kid string, change func(map[string]any)) ([]byte, error) {
	doc, keys, err := decodeKeySet(jwks)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		entry, ok := key.(map[string]any)
		if ok && entry["kty"] == "AKP" && entry["kid"] == kid {
			change(entry)
			return json.Marshal(doc)
		}
	}
	return nil, fmt.Errorf("no AKP entry under kid %q", kid)
}

func decodeKeySet(jwks []byte) (map[string]any, []any, error) {
	var doc map[string]any
	if err := decodeStrictJSON(jwks, &doc); err != nil {
		return nil, nil, err
	}
	keys, ok := doc["keys"].([]any)
	if !ok {
		return nil, nil, errors.New("no keys array")
	}
	return doc, keys, nil
}

type serverMetadata struct {
	Issuer                string `json:"issuer"`
	JWKSURI               string `json:"jwks_uri"`
	TokenEndpoint         string `json:"token_endpoint"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
}

// metadata reads the RFC 8414 authorization server metadata, whose issuer
// must be the one asked for (RFC 8414 §3.3).
func (r *liveRun) metadata(issuer string) (*serverMetadata, error) {
	body, err := r.get(strings.TrimSuffix(issuer, "/") + "/.well-known/oauth-authorization-server")
	if err != nil {
		return nil, err
	}
	var metadata serverMetadata
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil, fmt.Errorf("metadata: %v", err)
	}
	if metadata.Issuer != issuer {
		return nil, fmt.Errorf("metadata: issuer %q, expected %q", metadata.Issuer, issuer)
	}
	if metadata.JWKSURI == "" || metadata.TokenEndpoint == "" || metadata.IntrospectionEndpoint == "" {
		return nil, errors.New("metadata: jwks_uri, token_endpoint or introspection_endpoint missing")
	}
	return &metadata, nil
}

// hybridToken issues a client_credentials token and introspects it for its
// detached ML-DSA-65 signature.
func (r *liveRun) hybridToken(metadata *serverMetadata) (*Token, string, error) {
	body, err := r.post(metadata.TokenEndpoint, url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {r.scope},
	})
	if err != nil {
		return nil, "", fmt.Errorf("token request: %w", err)
	}
	var issued struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &issued); err != nil || issued.AccessToken == "" {
		return nil, "", errors.New("token request: no access_token in the response")
	}
	token, err := ParseToken(issued.AccessToken)
	if err != nil {
		return nil, "", err
	}
	body, err = r.post(metadata.IntrospectionEndpoint, url.Values{"token": {issued.AccessToken}})
	if err != nil {
		return nil, "", fmt.Errorf("introspection: %w", err)
	}
	introspection, err := ParseIntrospection(body)
	if err != nil {
		return nil, "", err
	}
	return token, introspection.PqcSignature, nil
}

func (r *liveRun) get(target string) ([]byte, error) {
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	return r.send(request)
}

// post sends a form with client_secret_basic authentication (RFC 6749
// §2.3.1: the id and secret form-encoded before the Basic encoding).
func (r *liveRun) post(target string, form url.Values) ([]byte, error) {
	request, err := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(url.QueryEscape(r.clientID), url.QueryEscape(r.clientSecret))
	return r.send(request)
}

func (r *liveRun) send(request *http.Request) ([]byte, error) {
	response, err := r.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("%s %s: the response is over %d bytes", request.Method, request.URL, maxResponseBytes)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: status %d: %s", request.Method, request.URL, response.StatusCode, bytes.TrimSpace(body))
	}
	return body, nil
}

func readEd25519Key(path string) (ed25519.PrivateKey, error) {
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(encoded)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: not a PKCS#8 PEM private key", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return key, nil
}

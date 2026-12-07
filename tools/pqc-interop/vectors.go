package main

// The readers of QAuth's post-quantum test vectors (test-vectors/pqc/, #1200),
// written from each file's description alone, on Go's standard library: the
// cross-check by an implementation that shares no code with either QAuth
// backend. Each reader returns what the file's expected member holds, so a
// test compares the two member for member. The standard library has no
// SLH-DSA: the hash-based signature of the parallel hybrid JWS (#1247) is
// checked with the CIRCL module's sign/slhdsa, which shares no code with
// OpenSSL or @noble/post-quantum either.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// vectorFormats are the vector formats these readers know: qauth-vectors/1-rc.1
// (#1247) has the members of 1-rc.0.
var vectorFormats = map[string]bool{
	"qauth-vectors/1-rc.0": true,
	"qauth-vectors/1-rc.1": true,
}

// vectorFile is a qauth-vectors/1-rc.0 or 1-rc.1 file.
type vectorFile struct {
	Schema      string       `json:"schema"`
	ID          string       `json:"id"`
	Description string       `json:"description"`
	Source      string       `json:"source"`
	Cases       []vectorCase `json:"cases"`
}

type vectorCase struct {
	ID       string          `json:"id"`
	Input    json.RawMessage `json:"input"`
	Expected json.RawMessage `json:"expected"`
	Notes    string          `json:"notes"`
}

// vectorOutcome is the expected member of every post-quantum file: valid, the
// reason when it is not, and the thumbprint of a valid AKP key.
type vectorOutcome struct {
	Valid      bool   `json:"valid"`
	Reason     string `json:"reason,omitempty"`
	Thumbprint string `json:"thumbprint,omitempty"`
}

func refused(reason string) vectorOutcome { return vectorOutcome{Reason: reason} }

// parseVectorFile reads a vector file and refuses a format it does not know.
func parseVectorFile(raw []byte) (*vectorFile, error) {
	var file vectorFile
	if err := decodeStrictJSON(raw, &file); err != nil {
		return nil, err
	}
	if !vectorFormats[file.Schema] {
		return nil, errors.New("unsupported vector format " + file.Schema)
	}
	return &file, nil
}

// mlDSAParameters are the FIPS 204 parameter sets by their RFC 9964 names.
var mlDSAParameters = map[string]mldsa.Parameters{
	"ML-DSA-44": mldsa.MLDSA44(),
	"ML-DSA-65": mldsa.MLDSA65(),
	"ML-DSA-87": mldsa.MLDSA87(),
}

// jsonObject is a JSON object whose members are decoded on demand.
type jsonObject map[string]json.RawMessage

// str is the member's string value, and whether it is a string at all. A
// JSON null is no string: Go would decode it into "".
func (o jsonObject) str(member string) (string, bool) {
	raw, present := o[member]
	if !present || string(bytes.TrimSpace(raw)) == "null" {
		return "", false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false
	}
	return value, true
}

func (o jsonObject) has(member string) bool {
	_, present := o[member]
	return present
}

// compactJWS is a compact JWS split into what its signatures cover.
type compactJWS struct {
	header       jsonObject
	payload      jsonObject
	signingInput []byte
	signature    string
}

// parseCompactJWS splits a compact JWS. Its header is a JSON object; so is its
// payload when payloadIsJSON, as a JWT's is.
func parseCompactJWS(compact string, payloadIsJSON bool) (*compactJWS, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	token := &compactJWS{signingInput: []byte(parts[0] + "." + parts[1]), signature: parts[2]}
	objects := []*jsonObject{&token.header}
	if payloadIsJSON {
		objects = append(objects, &token.payload)
	}
	for i, into := range objects {
		raw, err := decodeBase64URL(parts[i])
		if err != nil {
			return nil, err
		}
		if err := decodeStrictJSON(raw, into); err != nil || *into == nil {
			return nil, errors.New("not a JSON object")
		}
	}
	return token, nil
}

// akpThumbprint is the RFC 7638 thumbprint of an AKP key over the members
// RFC 9964 §6 requires, in their lexicographic order.
func akpThumbprint(alg, pub string) string {
	canonical, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kty string `json:"kty"`
		Pub string `json:"pub"`
	}{alg, "AKP", pub})
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(canonical)
	return base64URL.EncodeToString(sum[:])
}

// readAKPJWK is the reader pqc/akp-jwk describes.
func readAKPJWK(input json.RawMessage) (vectorOutcome, error) {
	var in struct {
		JWK jsonObject `json:"jwk"`
	}
	if err := decodeStrictJSON(input, &in); err != nil {
		return vectorOutcome{}, err
	}
	jwk := in.JWK
	// (1) and (2).
	if kty, _ := jwk.str("kty"); kty != "AKP" {
		return refused("key-type"), nil
	}
	alg, _ := jwk.str("alg")
	params, known := mlDSAParameters[alg]
	if !known {
		return refused("algorithm"), nil
	}
	// (3)
	if jwk.has("priv") {
		return refused("private-key"), nil
	}
	// (4)
	pub, isString := jwk.str("pub")
	if !isString {
		return refused("public-key"), nil
	}
	raw, err := decodeBase64URL(pub)
	if err != nil || len(raw) != params.PublicKeySize() {
		return refused("public-key"), nil
	}
	if _, err := mldsa.NewPublicKey(params, raw); err != nil {
		return refused("public-key"), nil
	}
	return vectorOutcome{Valid: true, Thumbprint: akpThumbprint(alg, pub)}, nil
}

// The carrier versions pqc/parallel-hybrid-jws accepts: v1-rc.0, which the
// live check of hybrid.go reads too, and v1-rc.1, with the hash-based
// signature (#1247).
const (
	parallelHybridVersionRC0 = parallelHybridID
	parallelHybridVersionRC1 = "urn:qauth:jws:parallel-hybrid:v1-rc.1"
)

// The hash-based algorithm of the carrier, and its signature's length (FIPS
// 205, Table 2).
const (
	algSLHDSASHA2128f            = "SLH-DSA-SHA2-128f"
	slhDSASHA2128fSignatureBytes = 17088
)

// readParallelHybrid is the reader pqc/parallel-hybrid-jws describes.
func readParallelHybrid(input json.RawMessage) (vectorOutcome, error) {
	var in struct {
		Token        string  `json:"token"`
		PqcSignature *string `json:"pqc_signature"`
		PqcAlg       *string `json:"pqc_alg"`
		// The hash-based signature and its transport algorithm (#1247).
		PqcHbsSignature *string `json:"pqc_hbs_signature"`
		PqcHbsAlg       *string `json:"pqc_hbs_alg"`
		JWKS            struct {
			Keys []jsonObject `json:"keys"`
		} `json:"jwks"`
		Now           json.Number `json:"now"`
		RequirePqc    bool        `json:"require_pqc"`
		RequirePqcHbs bool        `json:"require_pqc_hbs"`
	}
	if err := decodeStrictJSON(input, &in); err != nil {
		return vectorOutcome{}, err
	}
	now, err := in.Now.Int64()
	if err != nil {
		return vectorOutcome{}, err
	}
	token, err := parseCompactJWS(in.Token, true)
	if err != nil {
		return refused("classical"), nil
	}
	// (1) An ordinary JWS and JWT, by the key the header kid names, of the
	// type the header alg needs.
	if !classicalVerifies(token, in.JWKS.Keys) {
		return refused("classical"), nil
	}
	exp, err := json.Number(token.payload["exp"]).Int64()
	if err != nil || now >= exp {
		return refused("classical"), nil
	}
	// (2) No PQC assertion.
	assertsHbs := token.header.has("pqc_hbs_alg") || token.header.has("pqc_hbs_kid")
	if !token.header.has("pqc_ver") && !token.header.has("pqc_alg") && !token.header.has("pqc_kid") && !assertsHbs {
		if in.RequirePqc || in.RequirePqcHbs {
			return refused("pqc-required"), nil
		}
		return vectorOutcome{Valid: true}, nil
	}
	// (3) to (6). A v1-rc.0 header asserts no hash-based signature.
	version, _ := token.header.str("pqc_ver")
	if version != parallelHybridVersionRC0 && version != parallelHybridVersionRC1 {
		return refused("version"), nil
	}
	if version == parallelHybridVersionRC0 && assertsHbs {
		return refused("version"), nil
	}
	pqcAlg, _ := token.header.str("pqc_alg")
	if pqcAlg != "ML-DSA-65" && pqcAlg != "ML-DSA-87" {
		return refused("algorithm"), nil
	}
	if in.PqcSignature == nil || *in.PqcSignature == "" {
		return refused("signature-missing"), nil
	}
	if in.PqcAlg != nil && *in.PqcAlg != pqcAlg {
		return refused("transport-alg"), nil
	}
	// (7) Exactly one key.
	pqcKid, kidIsString := token.header.str("pqc_kid")
	if token.header.has("pqc_kid") && !kidIsString {
		return refused("key"), nil
	}
	var candidates []jsonObject
	for _, key := range in.JWKS.Keys {
		kty, _ := key.str("kty")
		alg, _ := key.str("alg")
		kid, _ := key.str("kid")
		if kty == "AKP" && alg == pqcAlg && (!kidIsString || kid == pqcKid) {
			candidates = append(candidates, key)
		}
	}
	if len(candidates) != 1 {
		return refused("key"), nil
	}
	// (8) The parameter set pqc_alg names, pure, empty context, over the same
	// signing input.
	pub, _ := candidates[0].str("pub")
	rawKey, err := decodeBase64URL(pub)
	if err != nil {
		return refused("pqc-signature"), nil
	}
	key, err := mldsa.NewPublicKey(mlDSAParameters[pqcAlg], rawKey)
	if err != nil {
		return refused("pqc-signature"), nil
	}
	signature, err := decodeBase64URL(*in.PqcSignature)
	if err != nil || mldsa.Verify(key, token.signingInput, signature, nil) != nil {
		return refused("pqc-signature"), nil
	}

	// (9) No hash-based assertion.
	if !assertsHbs {
		if in.RequirePqcHbs {
			return refused("hbs-required"), nil
		}
		return vectorOutcome{Valid: true}, nil
	}
	return readHashBased(token, in.JWKS.Keys, in.PqcHbsSignature, in.PqcHbsAlg), nil
}

// readHashBased is checks (10) to (15) of pqc/parallel-hybrid-jws (#1247): the
// SLH-DSA signature of a header that asserts one, with CIRCL.
func readHashBased(token *compactJWS, keys []jsonObject, encoded, transportAlg *string) vectorOutcome {
	// (10) Both members, and the one algorithm the carrier names.
	hbsAlg, algIsString := token.header.str("pqc_hbs_alg")
	hbsKid, kidIsString := token.header.str("pqc_hbs_kid")
	if !algIsString || hbsAlg != algSLHDSASHA2128f || !kidIsString {
		return refused("hbs-algorithm")
	}
	// (11) and (12) Present, and the set's length.
	if encoded == nil || *encoded == "" {
		return refused("hbs-signature-missing")
	}
	signature, err := decodeBase64URL(*encoded)
	if err != nil || len(signature) != slhDSASHA2128fSignatureBytes {
		return refused("hbs-signature")
	}
	// (13) The transport's algorithm, when it reports one.
	if transportAlg != nil && *transportAlg != hbsAlg {
		return refused("hbs-transport-alg")
	}
	// (14) Exactly one key, whose pub is a public key of the set.
	var candidates []jsonObject
	for _, key := range keys {
		kty, _ := key.str("kty")
		alg, _ := key.str("alg")
		kid, isString := key.str("kid")
		if kty == "AKP" && alg == hbsAlg && isString && kid == hbsKid {
			candidates = append(candidates, key)
		}
	}
	if len(candidates) != 1 {
		return refused("hbs-key")
	}
	pub, _ := candidates[0].str("pub")
	rawKey, err := decodeBase64URL(pub)
	if err != nil {
		return refused("hbs-key")
	}
	key := slhdsa.PublicKey{ID: slhdsa.SHA2_128f}
	if key.UnmarshalBinary(rawKey) != nil {
		return refused("hbs-key")
	}
	// (15) Pure SLH-DSA (slh_verify, FIPS 205 Algorithm 24), the empty context,
	// over the same signing input.
	if !slhdsa.Verify(&key, slhdsa.NewMessage(token.signingInput), signature, nil) {
		return refused("hbs-signature")
	}
	return vectorOutcome{Valid: true}
}

// classicalVerifies checks the JWS signature with the key of the set the
// header kid names: Ed25519 for EdDSA, ECDSA P-384 with SHA-384 for ES384,
// whose signature is R || S (RFC 7518 §3.4).
func classicalVerifies(token *compactJWS, keys []jsonObject) bool {
	alg, _ := token.header.str("alg")
	kid, kidIsString := token.header.str("kid")
	if !kidIsString {
		return false
	}
	signature, err := decodeBase64URL(token.signature)
	if err != nil {
		return false
	}
	for _, key := range keys {
		keyKid, _ := key.str("kid")
		kty, _ := key.str("kty")
		crv, _ := key.str("crv")
		if keyKid != kid {
			continue
		}
		switch {
		case alg == "EdDSA" && kty == "OKP" && crv == "Ed25519":
			x, _ := key.str("x")
			raw, err := decodeBase64URL(x)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				return false
			}
			return ed25519.Verify(ed25519.PublicKey(raw), token.signingInput, signature)
		case alg == "ES384" && kty == "EC" && crv == "P-384":
			x, _ := key.str("x")
			y, _ := key.str("y")
			rawX, errX := decodeBase64URL(x)
			rawY, errY := decodeBase64URL(y)
			if errX != nil || errY != nil || len(rawX) != 48 || len(rawY) != 48 || len(signature) != 96 {
				return false
			}
			point := append(append([]byte{0x04}, rawX...), rawY...)
			public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), point)
			if err != nil {
				return false
			}
			digest := sha512.Sum384(token.signingInput)
			r := new(big.Int).SetBytes(signature[:48])
			s := new(big.Int).SetBytes(signature[48:])
			return ecdsa.Verify(public, digest[:], r, s)
		}
	}
	return false
}

// compositeAlgorithm is one JOSE algorithm of
// draft-ietf-jose-pq-composite-sigs-07, Table 4, with its label (Table 6).
type compositeAlgorithm struct {
	mlDSA mldsa.Parameters
	// traditional is "P-256", "P-384" or "Ed25519".
	traditional string
	// preHash is PH: SHA-256 or SHA-512.
	preHash func([]byte) []byte
	label   string
}

func sha256Of(message []byte) []byte { sum := sha256.Sum256(message); return sum[:] }
func sha384Of(message []byte) []byte { sum := sha512.Sum384(message); return sum[:] }
func sha512Of(message []byte) []byte { sum := sha512.Sum512(message); return sum[:] }

var compositeAlgorithms = map[string]compositeAlgorithm{
	"ML-DSA-44-ES256":   {mldsa.MLDSA44(), "P-256", sha256Of, "COMPSIG-MLDSA44-ECDSA-P256-SHA256"},
	"ML-DSA-65-ES256":   {mldsa.MLDSA65(), "P-256", sha512Of, "COMPSIG-MLDSA65-ECDSA-P256-SHA512"},
	"ML-DSA-65-ES384":   {mldsa.MLDSA65(), "P-384", sha512Of, "COMPSIG-MLDSA65-ECDSA-P384-SHA512"},
	"ML-DSA-87-ES384":   {mldsa.MLDSA87(), "P-384", sha512Of, "COMPSIG-MLDSA87-ECDSA-P384-SHA512"},
	"ML-DSA-44-Ed25519": {mldsa.MLDSA44(), "Ed25519", sha512Of, "COMPSIG-MLDSA44-Ed25519-SHA512"},
}

// compositePrefix is the prefix of every message representative (RFC 10073 §2.2).
const compositePrefix = "CompositeAlgorithmSignatures2025"

// readComposite is the reader pqc/composite-jws describes.
func readComposite(input json.RawMessage) (vectorOutcome, error) {
	var in struct {
		JWS string     `json:"jws"`
		JWK jsonObject `json:"jwk"`
	}
	if err := decodeStrictJSON(input, &in); err != nil {
		return vectorOutcome{}, err
	}
	token, err := parseCompactJWS(in.JWS, false)
	if err != nil {
		return refused("algorithm"), nil
	}
	// (1)
	name, _ := token.header.str("alg")
	alg, known := compositeAlgorithms[name]
	if !known {
		return refused("algorithm"), nil
	}
	// (2)
	kty, _ := in.JWK.str("kty")
	keyAlg, _ := in.JWK.str("alg")
	pub, pubIsString := in.JWK.str("pub")
	if kty != "AKP" || keyAlg != name || in.JWK.has("priv") || !pubIsString {
		return refused("key"), nil
	}
	rawKey, err := decodeBase64URL(pub)
	if err != nil {
		return refused("key"), nil
	}
	mlDSASize := alg.mlDSA.PublicKeySize()
	traditionalSize := map[string]int{"P-256": 65, "P-384": 97, "Ed25519": ed25519.PublicKeySize}[alg.traditional]
	if len(rawKey) != mlDSASize+traditionalSize {
		return refused("key"), nil
	}
	mlDSAKey, err := mldsa.NewPublicKey(alg.mlDSA, rawKey[:mlDSASize])
	if err != nil {
		return refused("key"), nil
	}
	traditionalKey := rawKey[mlDSASize:]
	var ecdsaKey *ecdsa.PublicKey
	switch alg.traditional {
	case "P-256":
		ecdsaKey, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), traditionalKey)
	case "P-384":
		ecdsaKey, err = ecdsa.ParseUncompressedPublicKey(elliptic.P384(), traditionalKey)
	}
	if err != nil {
		return refused("key"), nil
	}
	// (3) M' = Prefix || Label || len(ctx) || ctx || PH(M), ctx empty.
	signature, err := decodeBase64URL(token.signature)
	if err != nil || len(signature) <= alg.mlDSA.SignatureSize() {
		return refused("signature"), nil
	}
	representative := []byte(compositePrefix + alg.label + "\x00")
	representative = append(representative, alg.preHash(token.signingInput)...)
	mlDSASignature := signature[:alg.mlDSA.SignatureSize()]
	traditionalSignature := signature[alg.mlDSA.SignatureSize():]
	if mldsa.Verify(mlDSAKey, representative, mlDSASignature, &mldsa.Options{Context: alg.label}) != nil {
		return refused("signature"), nil
	}
	var traditionalValid bool
	switch alg.traditional {
	case "P-256":
		traditionalValid = ecdsa.VerifyASN1(ecdsaKey, sha256Of(representative), traditionalSignature)
	case "P-384":
		traditionalValid = ecdsa.VerifyASN1(ecdsaKey, sha384Of(representative), traditionalSignature)
	case "Ed25519":
		traditionalValid = len(traditionalSignature) == ed25519.SignatureSize &&
			ed25519.Verify(ed25519.PublicKey(traditionalKey), representative, traditionalSignature)
	}
	if !traditionalValid {
		return refused("signature"), nil
	}
	return vectorOutcome{Valid: true}, nil
}

// vectorReaders are the readers by vector file id.
var vectorReaders = map[string]func(json.RawMessage) (vectorOutcome, error){
	"pqc/akp-jwk":             readAKPJWK,
	"pqc/composite-jws":       readComposite,
	"pqc/parallel-hybrid-jws": readParallelHybrid,
}

package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// vectorDir is test-vectors/pqc, from this package's directory.
var vectorDir = filepath.Join("..", "..", "test-vectors", "pqc")

func loadVectorFile(t *testing.T, id string) *vectorFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorDir, strings.TrimPrefix(id, "pqc/")+".json"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := parseVectorFile(raw)
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	if file.ID != id {
		t.Fatalf("%s: the file's id is %q", id, file.ID)
	}
	return file
}

func expectedOutcome(t *testing.T, raw json.RawMessage) vectorOutcome {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var want vectorOutcome
	if err := decoder.Decode(&want); err != nil {
		t.Fatalf("expected: %v", err)
	}
	return want
}

// TestPostQuantumVectors runs every case of every file under
// test-vectors/pqc/ (#1200) through the reader its description defines, and
// requires each file's record of its cross-checks to name this one.
func TestPostQuantumVectors(t *testing.T) {
	entries, err := os.ReadDir(vectorDir)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, entry := range entries {
		id := "pqc/" + strings.TrimSuffix(entry.Name(), ".json")
		read, known := vectorReaders[id]
		if !known {
			t.Errorf("%s: no reader here; the independent cross-check covers every post-quantum file", id)
			continue
		}
		seen++
		file := loadVectorFile(t, id)
		if !strings.Contains(file.Source, "Cross-checked, every case:") ||
			!strings.Contains(file.Source, "Go standard library") ||
			!strings.Contains(file.Source, "tools/pqc-interop") {
			t.Errorf("%s: its source does not record this cross-check of every case", id)
		}
		for _, c := range file.Cases {
			t.Run(id+"/"+c.ID, func(t *testing.T) {
				got, err := read(c.Input)
				if err != nil {
					t.Fatalf("input: %v", err)
				}
				if want := expectedOutcome(t, c.Expected); got != want {
					t.Fatalf("got %+v, expected %+v", got, want)
				}
			})
		}
	}
	if seen != len(vectorReaders) {
		t.Fatalf("%d of the %d post-quantum files found", seen, len(vectorReaders))
	}
}

// caseInput is the input of the case id of the file, decoded.
func caseInput(t *testing.T, fileID, id string) map[string]any {
	t.Helper()
	for _, c := range loadVectorFile(t, fileID).Cases {
		if c.ID == id {
			var input map[string]any
			if err := json.Unmarshal(c.Input, &input); err != nil {
				t.Fatal(err)
			}
			return input
		}
	}
	t.Fatalf("%s: no case %s", fileID, id)
	return nil
}

func reencode(t *testing.T, input map[string]any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// flipFirstBit flips the first bit of base64url-encoded bytes.
func flipFirstBit(t *testing.T, encoded string) string {
	t.Helper()
	raw, err := decodeBase64URL(encoded)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0x80
	return base64URL.EncodeToString(raw)
}

// The readers really run the signatures: a valid case with one bit of a
// signature flipped is refused.
func TestVectorReadersVerifySignatures(t *testing.T) {
	hybrid := caseInput(t, "pqc/parallel-hybrid-jws", "hybrid-ml-dsa-87")
	hybrid["pqc_signature"] = flipFirstBit(t, hybrid["pqc_signature"].(string))
	if got, _ := readParallelHybrid(reencode(t, hybrid)); got != refused("pqc-signature") {
		t.Fatalf("parallel hybrid, ML-DSA-87 bit flipped: %+v", got)
	}

	// The hash-based signature of a v1-rc.1 token (#1247), with CIRCL.
	hbs := caseInput(t, "pqc/parallel-hybrid-jws", "hbs-es384-ml-dsa-87")
	if got, _ := readParallelHybrid(reencode(t, hbs)); got != (vectorOutcome{Valid: true}) {
		t.Fatalf("parallel hybrid with SLH-DSA: %+v", got)
	}
	hbs["pqc_hbs_signature"] = flipFirstBit(t, hbs["pqc_hbs_signature"].(string))
	if got, _ := readParallelHybrid(reencode(t, hbs)); got != refused("hbs-signature") {
		t.Fatalf("parallel hybrid, SLH-DSA bit flipped: %+v", got)
	}

	for _, id := range []string{"draft-07-example-ml-dsa-44-ed25519", "draft-07-example-ml-dsa-65-es384"} {
		composite := caseInput(t, "pqc/composite-jws", id)
		parts := strings.Split(composite["jws"].(string), ".")
		composite["jws"] = parts[0] + "." + parts[1] + "." + flipFirstBit(t, parts[2])
		if got, _ := readComposite(reencode(t, composite)); got != refused("signature") {
			t.Fatalf("%s, ML-DSA bit flipped: %+v", id, got)
		}
	}
}

// The rfc9964-example keys are the ones Go derives from the all-zero seed, and
// their thumbprints are the kids RFC 9964 Appendix A printed.
func TestRFC9964ExampleKeys(t *testing.T) {
	kids := map[string]string{
		"ML-DSA-44": "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o",
		"ML-DSA-65": "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM",
		"ML-DSA-87": "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU",
	}
	for alg, kid := range kids {
		key, err := mldsa.NewPrivateKey(mlDSAParameters[alg], make([]byte, mldsa.PrivateKeySize))
		if err != nil {
			t.Fatal(err)
		}
		pub := base64URL.EncodeToString(key.PublicKey().Bytes())
		if got := akpThumbprint(alg, pub); got != kid {
			t.Errorf("%s: thumbprint %s, RFC 9964 printed %s", alg, got, kid)
		}
		jwk := caseInput(t, "pqc/akp-jwk", "rfc9964-example-"+strings.ToLower(alg))["jwk"].(map[string]any)
		if jwk["pub"] != pub {
			t.Errorf("%s: the case's pub is not the all-zero-seed key", alg)
		}
	}
}

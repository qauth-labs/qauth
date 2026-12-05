// Command pqc-interop checks the ML-DSA-65 keys a QAuth server publishes and
// the hybrid tokens it issues with an implementation that shares no code with
// either of QAuth's ML-DSA-65 backends: Go's standard library (crypto/mldsa
// for FIPS 204, crypto/ed25519 for the classical half), with its own key and
// JSON decoding. QAuth's backends are @noble/post-quantum (TypeScript) and
// its native binding (Rust over a C library); this is neither.
//
// Two subcommands:
//
//	pqc-interop verify -jwks FILE -token FILE -introspection FILE
//
// checks one token against a saved JWKS and the RFC 7662 introspection
// response that carries its detached ML-DSA-65 signature.
//
//	pqc-interop live -issuer URL -client-id ID -client-secret-file FILE -ed25519-key FILE
//
// runs the whole check against a running server: it reads the server's
// metadata and JWKS, issues two client_credentials tokens, introspects them,
// requires both to verify, and requires the negative cases and the JWKS shape
// changes to be refused. The Ed25519 key is the server's own signing key,
// which the negative cases sign with so that only the ML-DSA-65 half can
// refuse them; use it only against a server whose key you generated.
//
// Exit status: 0 when everything holds, 1 when a check fails, 2 when the
// arguments or the inputs cannot be used.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

const usage = `usage:
  pqc-interop verify -jwks FILE -token FILE -introspection FILE
  pqc-interop live -issuer URL -client-id ID -client-secret-file FILE -ed25519-key FILE [-scope SCOPE]
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "live":
		return runLive(args[1:], stdout, stderr)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "pqc-interop: unknown subcommand %q\n%s", args[0], usage)
		return exitUsage
	}
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	jwksPath := flags.String("jwks", "", "the server's JWKS, as /.well-known/jwks.json serves it")
	tokenPath := flags.String("token", "", "the access token (a compact JWS)")
	introspectionPath := flags.String("introspection", "", "the token's RFC 7662 introspection response")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if *jwksPath == "" || *tokenPath == "" || *introspectionPath == "" || flags.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}

	jwks, err := os.ReadFile(*jwksPath)
	if err != nil {
		fmt.Fprintf(stderr, "pqc-interop: %v\n", err)
		return exitUsage
	}
	compact, err := os.ReadFile(*tokenPath)
	if err != nil {
		fmt.Fprintf(stderr, "pqc-interop: %v\n", err)
		return exitUsage
	}
	introspection, err := os.ReadFile(*introspectionPath)
	if err != nil {
		fmt.Fprintf(stderr, "pqc-interop: %v\n", err)
		return exitUsage
	}

	keys, err := ParseKeySet(jwks)
	if err != nil {
		fmt.Fprintf(stdout, "refused: %v\n", err)
		return exitFailed
	}
	token, err := ParseToken(strings.TrimSpace(string(compact)))
	if err != nil {
		fmt.Fprintf(stdout, "refused: %v\n", err)
		return exitFailed
	}
	response, err := ParseIntrospection(introspection)
	if err != nil {
		fmt.Fprintf(stdout, "refused: %v\n", err)
		return exitFailed
	}
	outcome := Verify(keys, token, response.PqcSignature)
	fmt.Fprintf(stdout, "Ed25519:   %s\n", describe(outcome.Ed25519))
	fmt.Fprintf(stdout, "ML-DSA-65: %s\n", describe(outcome.MLDSA))
	if !outcome.Accepted() {
		fmt.Fprintln(stdout, "refused")
		return exitFailed
	}
	fmt.Fprintln(stdout, "accepted")
	return exitOK
}

func describe(err error) string {
	if err == nil {
		return "verifies"
	}
	return "refused: " + err.Error()
}

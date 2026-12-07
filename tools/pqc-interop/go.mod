module pqc-interop

// crypto/mldsa (FIPS 204) is in the standard library from Go 1.27, which has
// no SLH-DSA (FIPS 205). The hash-based signature of the shared vectors
// (#1247) is checked with CIRCL's sign/slhdsa, the module's one dependency,
// an implementation independent of OpenSSL and of @noble/post-quantum.
go 1.27

require github.com/cloudflare/circl v1.6.5

require (
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

module pqc-interop

// crypto/mldsa (FIPS 204) is in the standard library from Go 1.27. The
// module has no dependency: every check runs on the standard library alone.
go 1.27

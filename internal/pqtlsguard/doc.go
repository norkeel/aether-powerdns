// Package pqtlsguard holds only tests. They fail CI when this module turns
// off Go's default post-quantum TLS key exchange (X25519MLKEM768, on by
// default since Go 1.24), which protects today's traffic against "record
// now, decrypt later" quantum attacks. The same files live in every Norkeel
// Go repo; change them everywhere together.
package pqtlsguard

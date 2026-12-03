// Package syncfeed is the contract of sync-feed/v1: how an external
// attack-surface source (an edge sensor on the internet, later a hosted
// OpenCTEM) hands its results to a platform on an internal network, and how
// that platform hands the edge the public scope it may work on, through a
// mailbox that neither side listens on.
//
// # Model
//
// The mailbox is an object store the customer owns (an S3-compatible
// bucket) or a plain directory (an air-gapped site carries it on a disk).
// The edge writes result pages and reads scope documents. A relay sensor
// inside the customer network reads the pages and writes the scope
// documents for the platform. Every connection is outbound from its
// writer or reader; nothing listens.
//
// Every object is signed by its writer's Ed25519 key and sealed with HPKE
// (RFC 9180) to its reader's encryption key, both pinned at pairing. The
// relay and the mailbox provider see ciphertext and object names that hold
// only a link token and a sequence number. They can delay, drop or reorder
// objects; they cannot read, change, forge, replay or roll them back
// unnoticed:
//
//   - the signature covers the header, the link and the sequence number;
//   - the HPKE info binds the same values, so an object renamed to another
//     sequence or link does not open;
//   - each object names the digest of the one before it (a hash chain), and
//     the reader accepts only the next sequence number (Cursor.Advance).
//
// # Wire format, version 1
//
//	header  24 bytes  "OCSF" | version 0x01 | kind | suite (u16, 0x0001) |
//	                  recipient key id (16 bytes: SHA-256 of the public key)
//	sealed  HPKE base mode, single shot: encapsulated key || ciphertext
//
//	suite 0x0001: KEM ML-KEM-768+X25519, KDF HKDF-SHA256, AEAD
//	ChaCha20-Poly1305 (Go standard library crypto/hpke)
//
//	info      = "openctem-syncfeed/v1" 0x00 || header || link id (16) ||
//	            seq (u64, big endian)
//	plaintext = u32 len || meta JSON || body || Ed25519 signature (64)
//	signature over "openctem-syncfeed-sig/v1" 0x00 || header || link id ||
//	            seq || u32 len || meta JSON || body
//
// The meta JSON (Meta) repeats the kind, link and sequence number and adds
// the issue time, the signer key id and the previous object's digest. The
// body of a page is a gzip-compressed JSON Page; the body of a scope
// document is a gzip-compressed JSON Scope.
//
// # Trust
//
// A page is evidence, never authority. The receiver validates every report
// it carries as hostile input, drops internal addresses and names, and
// never lets it widen scope, authorize a scan, override a person's decision
// or close a finding another source saw. A scope document holds only
// public names and public address ranges: BuildScope leaves out internal
// entries and says which, and Scope.Validate refuses a document that holds
// one, so a platform bug cannot send internal names out.
//
// This module depends only on the Go standard library and the root contract
// module (addrscope).
package syncfeed

package syncfeed

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// SuiteHybridV1 is the only suite of version 1: KEM ML-KEM-768+X25519, KDF
// HKDF-SHA256, AEAD ChaCha20-Poly1305.
const SuiteHybridV1 uint16 = 0x0001

const keyIDLen = 16

func kem() hpke.KEM { return hpke.MLKEM768X25519() }

func suite() (hpke.KDF, hpke.AEAD) { return hpke.HKDFSHA256(), hpke.ChaCha20Poly1305() }

func keyID(pub []byte) [keyIDLen]byte {
	sum := sha256.Sum256(pub)
	var id [keyIDLen]byte
	copy(id[:], sum[:keyIDLen])
	return id
}

// KeyID is the hex id of a public key (signing or encryption): the first 16
// bytes of its SHA-256.
func KeyID(pub []byte) string {
	id := keyID(pub)
	return hex.EncodeToString(id[:])
}

// DecryptionKey is a party's encryption key pair. Keep its Bytes sealed at
// rest (file mode 0600 or the platform's secret store) and never log them.
type DecryptionKey struct {
	k  hpke.PrivateKey
	id [keyIDLen]byte
}

// EncryptionKey is the public half a writer seals to.
type EncryptionKey struct {
	k  hpke.PublicKey
	id [keyIDLen]byte
}

// GenerateDecryptionKey makes a new encryption key pair.
func GenerateDecryptionKey() (*DecryptionKey, error) {
	k, err := kem().GenerateKey()
	if err != nil {
		return nil, err
	}
	return &DecryptionKey{k: k, id: keyID(k.PublicKey().Bytes())}, nil
}

// ParseDecryptionKey reads a key pair from Bytes.
func ParseDecryptionKey(b []byte) (*DecryptionKey, error) {
	k, err := kem().NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("syncfeed: decryption key: %w", err)
	}
	return &DecryptionKey{k: k, id: keyID(k.PublicKey().Bytes())}, nil
}

// Bytes serializes the private key.
func (k *DecryptionKey) Bytes() ([]byte, error) { return k.k.Bytes() }

// Public returns the public half.
func (k *DecryptionKey) Public() *EncryptionKey {
	return &EncryptionKey{k: k.k.PublicKey(), id: k.id}
}

// ID is the hex key id.
func (k *DecryptionKey) ID() string { return hex.EncodeToString(k.id[:]) }

// ParseEncryptionKey reads a public key from Bytes.
func ParseEncryptionKey(b []byte) (*EncryptionKey, error) {
	p, err := kem().NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("syncfeed: encryption key: %w", err)
	}
	return &EncryptionKey{k: p, id: keyID(p.Bytes())}, nil
}

// Bytes serializes the public key.
func (p *EncryptionKey) Bytes() []byte { return p.k.Bytes() }

// ID is the hex key id.
func (p *EncryptionKey) ID() string { return hex.EncodeToString(p.id[:]) }

// Signer is a party's Ed25519 signing key.
type Signer struct {
	key ed25519.PrivateKey
	id  string
}

// GenerateSigner makes a new signing key.
func GenerateSigner() (*Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return NewSigner(priv)
}

// NewSigner wraps an Ed25519 private key.
func NewSigner(priv ed25519.PrivateKey) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("syncfeed: signing key has the wrong size")
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	return &Signer{key: priv, id: KeyID(pub)}, nil
}

// Public returns the verification key.
func (s *Signer) Public() ed25519.PublicKey {
	pub, _ := s.key.Public().(ed25519.PublicKey)
	return pub
}

// ID is the hex key id of the verification key.
func (s *Signer) ID() string { return s.id }

// Seed returns the private seed for storage (keep it sealed at rest).
func (s *Signer) Seed() []byte { return s.key.Seed() }

// Peer is what a reader pins about a writer: its verification keys by key
// id. Two keys are pinned while a rotation overlaps.
type Peer struct {
	keys map[string]ed25519.PublicKey
}

// MaxPeerKeys bounds the keys pinned for one writer.
const MaxPeerKeys = 4

// NewPeer pins verification keys.
func NewPeer(pubs ...ed25519.PublicKey) (*Peer, error) {
	if len(pubs) == 0 || len(pubs) > MaxPeerKeys {
		return nil, fmt.Errorf("syncfeed: pin 1 to %d keys", MaxPeerKeys)
	}
	p := &Peer{keys: make(map[string]ed25519.PublicKey, len(pubs))}
	for _, k := range pubs {
		if len(k) != ed25519.PublicKeySize {
			return nil, errors.New("syncfeed: verification key has the wrong size")
		}
		p.keys[KeyID(k)] = append(ed25519.PublicKey(nil), k...)
	}
	return p, nil
}

func (p *Peer) lookup(id string) (ed25519.PublicKey, bool) {
	if p == nil {
		return nil, false
	}
	k, ok := p.keys[id]
	return k, ok
}

// LinkID is the random 16-byte id of one pairing between a platform
// organization and one edge. It is not any internal id of either side.
type LinkID [16]byte

// NewLinkID makes a random link id.
func NewLinkID() (LinkID, error) {
	var l LinkID
	_, err := rand.Read(l[:])
	return l, err
}

// ParseLinkID reads the hex form.
func ParseLinkID(s string) (LinkID, error) {
	var l LinkID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(l) {
		return l, errors.New("syncfeed: link id must be 32 hex characters")
	}
	copy(l[:], b)
	return l, nil
}

// String is the hex form.
func (l LinkID) String() string { return hex.EncodeToString(l[:]) }

// IsZero reports an unset id.
func (l LinkID) IsZero() bool { return l == LinkID{} }

// PairingCheck is the short code both sides show at pairing, from the link
// and the four public keys. The person approving the edge compares the code
// the edge printed with the one the console shows; a mailbox or relay that
// swapped a key in between makes them differ.
func PairingCheck(link LinkID, platformSign ed25519.PublicKey, platformEnc *EncryptionKey, edgeSign ed25519.PublicKey, edgeEnc *EncryptionKey) string {
	h := sha256.New()
	h.Write([]byte("openctem-syncfeed-check/v1\x00"))
	h.Write(link[:])
	for _, b := range [][]byte{platformSign, platformEnc.Bytes(), edgeSign, edgeEnc.Bytes()} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	sum := h.Sum(nil)
	// 12 decimal digits (about 40 bits) in three groups.
	v := binary.BigEndian.Uint64(sum[:8]) % 1_000_000_000_000
	s := fmt.Sprintf("%012d", v)
	return strings.Join([]string{s[0:4], s[4:8], s[8:12]}, "-")
}

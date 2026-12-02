package syncfeed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Kind is what an object carries.
type Kind byte

// Kinds of version 1.
const (
	// KindPage is a page of results, written by the edge for the platform.
	KindPage Kind = 0x01
	// KindScope is a scope document, written by the platform for the edge.
	KindScope Kind = 0x02
	// KindHello is the edge's answer to a pairing offer: its public keys,
	// sealed to the platform. Its sequence number is always 1.
	KindHello Kind = 0x03
	// KindIndex is the writer's index of its pages: the first page it still
	// holds and the last it wrote. It is the one object a writer replaces;
	// its sequence number is always 1 (IndexName).
	KindIndex Kind = 0x04
)

func (k Kind) String() string {
	switch k {
	case KindPage:
		return "page"
	case KindScope:
		return "scope"
	case KindHello:
		return "hello"
	case KindIndex:
		return "index"
	}
	return fmt.Sprintf("kind(%d)", byte(k))
}

func (k Kind) valid() bool { return k >= KindPage && k <= KindIndex }

// Limits.
const (
	// MaxBody bounds the (compressed) body of one object.
	MaxBody = 8 << 20
	// MaxMeta bounds the meta JSON.
	MaxMeta = 4 << 10
	// MaxObject bounds one object as stored in the mailbox.
	MaxObject = MaxBody + MaxMeta + 4<<10
	// MaxSkew is how far ahead of the reader's clock an issue time may be.
	MaxSkew = 10 * time.Minute

	headerLen = 4 + 1 + 1 + 2 + keyIDLen
	magic     = "OCSF"
	version   = 1
	infoLabel = "openctem-syncfeed/v1"
	sigLabel  = "openctem-syncfeed-sig/v1"
)

// Errors. Every one means "do not use this object"; none says why beyond
// its class, so a reader never echoes attacker-chosen detail.
var (
	ErrMalformed  = errors.New("syncfeed: malformed object")
	ErrUnknownKey = errors.New("syncfeed: object for a key this reader does not hold")
	ErrOpen       = errors.New("syncfeed: object does not open for this link and sequence")
	ErrSignature  = errors.New("syncfeed: signature not valid for a pinned key")
	ErrBinding    = errors.New("syncfeed: object names another kind, link or sequence")
)

// Meta is the signed header of an object.
type Meta struct {
	V        int       `json:"v"`
	Kind     string    `json:"kind"`
	Link     string    `json:"link"`
	Seq      uint64    `json:"seq"`
	IssuedAt time.Time `json:"issued_at"`
	// Signer is the key id of the signing key.
	Signer string `json:"signer"`
	// Prev is the hex digest of the previous object of the same kind and
	// link ("" for sequence 1).
	Prev string `json:"prev,omitempty"`
}

// Address is where an object belongs: its kind, link and sequence number.
// The reader takes it from the object's name and its own state, never from
// the object, and the object opens only for that address.
type Address struct {
	Kind Kind
	Link LinkID
	Seq  uint64
}

func (a Address) valid() bool { return a.Kind.valid() && !a.Link.IsZero() && a.Seq > 0 }

func header(kind Kind, id [keyIDLen]byte) []byte {
	h := make([]byte, 0, headerLen)
	h = append(h, magic...)
	h = append(h, version, byte(kind))
	h = binary.BigEndian.AppendUint16(h, SuiteHybridV1)
	return append(h, id[:]...)
}

func bind(label string, hdr []byte, a Address) []byte {
	out := make([]byte, 0, len(label)+1+len(hdr)+len(a.Link)+8)
	out = append(out, label...)
	out = append(out, 0)
	out = append(out, hdr...)
	out = append(out, a.Link[:]...)
	return binary.BigEndian.AppendUint64(out, a.Seq)
}

// SealInput is one object to write.
type SealInput struct {
	Addr     Address
	IssuedAt time.Time
	// Prev is the digest of the previous object of this kind and link (zero
	// for sequence 1).
	Prev [32]byte
	Body []byte
}

// Seal signs the object with the writer's key and seals it to the reader's
// encryption key.
func Seal(signer *Signer, to *EncryptionKey, in SealInput) ([]byte, error) {
	obj, _, err := SealChained(signer, to, in)
	return obj, err
}

// SealChained is Seal that also returns the object's digest, which the
// writer names as Prev in its next object.
func SealChained(signer *Signer, to *EncryptionKey, in SealInput) ([]byte, [32]byte, error) {
	var none [32]byte
	if signer == nil || to == nil || !in.Addr.valid() {
		return nil, none, fmt.Errorf("%w: address or keys", ErrMalformed)
	}
	if len(in.Body) > MaxBody {
		return nil, none, fmt.Errorf("%w: body over %d bytes", ErrMalformed, MaxBody)
	}
	if in.Addr.Seq == 1 && in.Prev != ([32]byte{}) {
		return nil, none, fmt.Errorf("%w: sequence 1 has no previous object", ErrMalformed)
	}
	m := Meta{
		V: version, Kind: in.Addr.Kind.String(), Link: in.Addr.Link.String(), Seq: in.Addr.Seq,
		IssuedAt: in.IssuedAt.UTC().Truncate(time.Millisecond), Signer: signer.ID(),
	}
	if in.Addr.Seq > 1 {
		m.Prev = hex.EncodeToString(in.Prev[:])
	}
	mb, err := json.Marshal(m)
	if err != nil {
		return nil, none, err
	}
	if len(mb) > MaxMeta {
		return nil, none, fmt.Errorf("%w: meta too large", ErrMalformed)
	}
	hdr := header(in.Addr.Kind, to.id)
	signed := binary.BigEndian.AppendUint32(nil, uint32(len(mb)))
	signed = append(signed, mb...)
	signed = append(signed, in.Body...)
	sig := ed25519.Sign(signer.key, append(bind(sigLabel, hdr, in.Addr), signed...))
	kdf, aead := suite()
	ct, err := hpke.Seal(to.k, kdf, aead, bind(infoLabel, hdr, in.Addr), append(signed, sig...))
	if err != nil {
		return nil, none, err
	}
	return append(hdr, ct...), digest(hdr, in.Addr, signed), nil
}

// Opened is a verified object.
type Opened struct {
	Meta Meta
	Body []byte
	// Digest is this object's digest; the next object of the same kind and
	// link names it as Prev.
	Digest [32]byte
	// PrevDigest is the decoded Meta.Prev.
	PrevDigest [32]byte
}

// Open opens an object at addr with one of the reader's keys and checks its
// signature against the writer's pinned keys. It checks the binding of the
// object to addr; continuity and time are Cursor.Advance's job.
func Open(keys []*DecryptionKey, writer *Peer, addr Address, obj []byte) (*Opened, error) {
	if !addr.valid() {
		return nil, fmt.Errorf("%w: address", ErrMalformed)
	}
	op, signed, sig, hdr, err := openRaw(keys, addr, obj)
	if err != nil {
		return nil, err
	}
	pub, ok := writer.lookup(op.Meta.Signer)
	if !ok || !ed25519.Verify(pub, append(bind(sigLabel, hdr, addr), signed...), sig) {
		return nil, ErrSignature
	}
	return op, nil
}

// openRaw decrypts and parses an object without checking its signature
// (OpenHello checks it against the key the hello carries).
func openRaw(keys []*DecryptionKey, addr Address, obj []byte) (*Opened, []byte, []byte, []byte, error) {
	if len(obj) < headerLen || len(obj) > MaxObject {
		return nil, nil, nil, nil, ErrMalformed
	}
	hdr := obj[:headerLen]
	if string(hdr[:4]) != magic || hdr[4] != version || binary.BigEndian.Uint16(hdr[6:8]) != SuiteHybridV1 {
		return nil, nil, nil, nil, ErrMalformed
	}
	if Kind(hdr[5]) != addr.Kind {
		return nil, nil, nil, nil, ErrBinding
	}
	var key *DecryptionKey
	for _, k := range keys {
		if k != nil && subtle.ConstantTimeCompare(k.id[:], hdr[8:headerLen]) == 1 {
			key = k
			break
		}
	}
	if key == nil {
		return nil, nil, nil, nil, ErrUnknownKey
	}
	kdf, aead := suite()
	pt, err := hpke.Open(key.k, kdf, aead, bind(infoLabel, hdr, addr), obj[headerLen:])
	if err != nil {
		return nil, nil, nil, nil, ErrOpen
	}
	if len(pt) < 4+ed25519.SignatureSize {
		return nil, nil, nil, nil, ErrMalformed
	}
	signed, sig := pt[:len(pt)-ed25519.SignatureSize], pt[len(pt)-ed25519.SignatureSize:]
	ml := binary.BigEndian.Uint32(signed[:4])
	if ml == 0 || ml > MaxMeta || int(ml) > len(signed)-4 {
		return nil, nil, nil, nil, ErrMalformed
	}
	mb, body := signed[4:4+ml], signed[4+ml:]
	var m Meta
	dec := json.NewDecoder(bytes.NewReader(mb))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, nil, nil, nil, ErrMalformed
	}
	if m.V != version || m.Kind != addr.Kind.String() || m.Link != addr.Link.String() || m.Seq != addr.Seq {
		return nil, nil, nil, nil, ErrBinding
	}
	op := &Opened{Meta: m, Body: body, Digest: digest(hdr, addr, signed)}
	switch {
	case addr.Seq == 1 && m.Prev != "":
		return nil, nil, nil, nil, ErrMalformed
	case addr.Seq > 1:
		b, err := hex.DecodeString(m.Prev)
		if err != nil || len(b) != 32 {
			return nil, nil, nil, nil, ErrMalformed
		}
		copy(op.PrevDigest[:], b)
	}
	return op, signed, sig, hdr, nil
}

func digest(hdr []byte, a Address, signed []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("openctem-syncfeed-chain/v1\x00"))
	// The recipient key id is left out: re-sealing the same object to a
	// rotated key keeps its place in the chain.
	h.Write(hdr[:8])
	h.Write(a.Link[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], a.Seq)
	h.Write(n[:])
	h.Write(signed)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

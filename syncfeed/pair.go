package syncfeed

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Pairing, one code and one host:
//
//  1. The platform makes a link: a LinkID, its signing key and its
//     decryption key for that link, and a pairing code (NewPairingCode).
//     It seals an Offer under the code (SealOffer) and its relay writes it
//     to OfferName(code). The console shows the code and one install
//     command.
//  2. The edge host runs the install command with the code. The edge reads
//     the offer (OpenOffer), learns the link and the platform's public
//     keys, makes its own keys, writes a Hello sealed to the platform
//     (SealHello) and prints PairingCheck.
//  3. The relay brings the hello in; the platform opens it (OpenHello) and
//     the console shows the same PairingCheck. A person compares the two
//     and approves (step-up). Only then does the platform pin the edge's
//     keys and write the first scope document.
//
// The code never leaves the console and the edge host. A mailbox or relay
// that does not know it cannot read or forge the offer, and one that swaps
// a key later changes the check the person compares.

// PairingCodeTTL bounds an offer's life.
const PairingCodeTTL = 30 * time.Minute

const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32

// NewPairingCode makes a code of 80 random bits: XXXX-XXXX-XXXX-XXXX.
func NewPairingCode() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	var sb strings.Builder
	for i := range 16 {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(codeAlphabet[b[i]&31])
	}
	return sb.String(), nil
}

// NormalizePairingCode upper-cases a code, removes separators and spaces,
// maps the letters people mistype (O to 0, I and L to 1) and checks it.
func NormalizePairingCode(s string) (string, error) {
	var out []byte
	for _, c := range strings.ToUpper(s) {
		switch c {
		case '-', ' ':
			continue
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if !strings.ContainsRune(codeAlphabet, c) {
			return "", errors.New("syncfeed: pairing code has a character that is not in the alphabet")
		}
		out = append(out, byte(c))
	}
	if len(out) != 16 {
		return "", errors.New("syncfeed: pairing code must have 16 characters")
	}
	return string(out), nil
}

func codeKey(code, purpose string) ([]byte, error) {
	n, err := NormalizePairingCode(code)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, []byte(n), []byte("openctem-syncfeed-offer/v1"), purpose, 32)
}

// OfferName is the mailbox name of the offer for a code.
func OfferName(code string) (string, error) {
	k, err := codeKey(code, "name")
	if err != nil {
		return "", err
	}
	return "p/" + hex.EncodeToString(k[:16]), nil
}

// Offer is what the platform tells a new edge: the link and its public
// keys.
type Offer struct {
	V           int       `json:"v"`
	Link        string    `json:"link"`
	SignKey     []byte    `json:"sign_key"`
	EncKey      []byte    `json:"enc_key"`
	ExpiresAt   time.Time `json:"expires_at"`
	Description string    `json:"description,omitempty"`
}

const offerMagic = "OCSO\x01"

// SealOffer seals an offer under the pairing code (AES-256-GCM with a key
// derived from the code) and signs it with the platform's link key.
func SealOffer(code string, signer *Signer, o Offer) ([]byte, error) {
	key, err := codeKey(code, "key")
	if err != nil {
		return nil, err
	}
	o.V = 1
	if len(o.Description) > 200 {
		return nil, errors.New("syncfeed: offer description too long")
	}
	pt, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	pt = append(pt, ed25519.Sign(signer.key, append([]byte("openctem-syncfeed-offer-sig/v1\x00"), pt...))...)
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(offerMagic), nonce...)
	return gcm.Seal(out, nonce, pt, []byte(offerMagic)), nil
}

// OpenedOffer is a verified offer.
type OpenedOffer struct {
	Link    LinkID
	SignKey ed25519.PublicKey
	EncKey  *EncryptionKey
	Offer   Offer
}

// OpenOffer opens an offer with the pairing code and checks it.
func OpenOffer(code string, obj []byte, now time.Time) (*OpenedOffer, error) {
	key, err := codeKey(code, "key")
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	if len(obj) < len(offerMagic)+gcm.NonceSize()+gcm.Overhead() || len(obj) > 64<<10 || !bytes.HasPrefix(obj, []byte(offerMagic)) {
		return nil, ErrMalformed
	}
	nonce := obj[len(offerMagic) : len(offerMagic)+gcm.NonceSize()]
	pt, err := gcm.Open(nil, nonce, obj[len(offerMagic)+gcm.NonceSize():], []byte(offerMagic))
	if err != nil || len(pt) < ed25519.SignatureSize {
		return nil, ErrOpen
	}
	body, sig := pt[:len(pt)-ed25519.SignatureSize], pt[len(pt)-ed25519.SignatureSize:]
	var o Offer
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil || o.V != 1 || len(o.SignKey) != ed25519.PublicKeySize {
		return nil, ErrMalformed
	}
	if !ed25519.Verify(o.SignKey, append([]byte("openctem-syncfeed-offer-sig/v1\x00"), body...), sig) {
		return nil, ErrSignature
	}
	if !now.Before(o.ExpiresAt) || o.ExpiresAt.After(now.Add(PairingCodeTTL+MaxSkew)) {
		return nil, fmt.Errorf("%w: offer expired", ErrBinding)
	}
	link, err := ParseLinkID(o.Link)
	if err != nil {
		return nil, ErrMalformed
	}
	enc, err := ParseEncryptionKey(o.EncKey)
	if err != nil {
		return nil, ErrMalformed
	}
	return &OpenedOffer{Link: link, SignKey: ed25519.PublicKey(o.SignKey), EncKey: enc, Offer: o}, nil
}

// Hello is the edge's answer to an offer.
type Hello struct {
	SignKey []byte `json:"sign_key"`
	EncKey  []byte `json:"enc_key"`
	Version string `json:"version"`
}

// SealHello writes the edge's hello: sequence 1 of KindHello, signed with
// the edge's new key and sealed to the platform.
func SealHello(edge *Signer, edgeEnc *EncryptionKey, version string, off *OpenedOffer, now time.Time) ([]byte, error) {
	if !versionRe.MatchString(version) {
		return nil, errors.New("syncfeed: version")
	}
	body, err := json.Marshal(Hello{SignKey: edge.Public(), EncKey: edgeEnc.Bytes(), Version: version})
	if err != nil {
		return nil, err
	}
	return Seal(edge, off.EncKey, SealInput{Addr: Address{Kind: KindHello, Link: off.Link, Seq: 1}, IssuedAt: now, Body: body})
}

// OpenedHello is a hello whose signature matches the key it carries. It is
// not trusted until a person compares Check with the edge's output.
type OpenedHello struct {
	SignKey ed25519.PublicKey
	EncKey  *EncryptionKey
	Version string
	Check   string
}

// OpenHello opens a hello with the platform's link key.
func OpenHello(platform *Signer, keys []*DecryptionKey, link LinkID, obj []byte, now time.Time) (*OpenedHello, error) {
	addr := Address{Kind: KindHello, Link: link, Seq: 1}
	op, signed, sig, hdr, err := openRaw(keys, addr, obj)
	if err != nil {
		return nil, err
	}
	var h Hello
	dec := json.NewDecoder(bytes.NewReader(op.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil || len(h.SignKey) != ed25519.PublicKeySize || !versionRe.MatchString(h.Version) {
		return nil, ErrMalformed
	}
	pub := ed25519.PublicKey(h.SignKey)
	if op.Meta.Signer != KeyID(pub) || !ed25519.Verify(pub, append(bind(sigLabel, hdr, addr), signed...), sig) {
		return nil, ErrSignature
	}
	if op.Meta.IssuedAt.After(now.Add(MaxSkew)) || op.Meta.IssuedAt.Before(now.Add(-PairingCodeTTL-MaxSkew)) {
		return nil, fmt.Errorf("%w: hello out of the pairing window", ErrBinding)
	}
	enc, err := ParseEncryptionKey(h.EncKey)
	if err != nil {
		return nil, ErrMalformed
	}
	var platformEnc *EncryptionKey
	for _, k := range keys {
		if k != nil && k.id == [keyIDLen]byte(hdr[8:headerLen]) {
			platformEnc = k.Public()
		}
	}
	return &OpenedHello{
		SignKey: pub, EncKey: enc, Version: h.Version,
		Check: PairingCheck(link, platform.Public(), platformEnc, pub, enc),
	}, nil
}

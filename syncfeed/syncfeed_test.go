package syncfeed

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

type party struct {
	sign *Signer
	dec  *DecryptionKey
}

func newParty(t testing.TB) party {
	t.Helper()
	s, err := GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	d, err := GenerateDecryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	return party{s, d}
}

func pin(t testing.TB, p party) *Peer {
	t.Helper()
	peer, err := NewPeer(p.sign.Public())
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

func link(t testing.TB) LinkID {
	t.Helper()
	l, err := NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func seal(t testing.TB, from party, to party, a Address, prev [32]byte, body []byte, at time.Time) []byte {
	t.Helper()
	obj, err := Seal(from.sign, to.dec.Public(), SealInput{Addr: a, IssuedAt: at, Prev: prev, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

func TestSealOpenRoundTrip(t *testing.T) {
	edge, plat := newParty(t), newParty(t)
	l := link(t)
	a := Address{Kind: KindPage, Link: l, Seq: 1}
	obj := seal(t, edge, plat, a, [32]byte{}, []byte("hello"), t0)
	op, err := Open([]*DecryptionKey{plat.dec}, pin(t, edge), a, obj)
	if err != nil {
		t.Fatal(err)
	}
	if string(op.Body) != "hello" || op.Meta.Seq != 1 || op.Meta.Signer != edge.sign.ID() {
		t.Fatalf("got %+v", op.Meta)
	}
	if bytes.Contains(obj, []byte("hello")) || bytes.Contains(obj, []byte(l.String())) {
		t.Fatal("object carries plaintext")
	}
}

func TestOpenRefusals(t *testing.T) {
	edge, plat, other := newParty(t), newParty(t), newParty(t)
	l := link(t)
	a := Address{Kind: KindPage, Link: l, Seq: 7}
	obj := seal(t, edge, plat, a, [32]byte{1}, []byte("x"), t0)
	keys := []*DecryptionKey{plat.dec}

	cases := map[string]struct {
		keys []*DecryptionKey
		peer *Peer
		addr Address
		obj  []byte
		want error
	}{
		"other reader key":         {[]*DecryptionKey{other.dec}, pin(t, edge), a, obj, ErrUnknownKey},
		"signer not pinned":        {keys, pin(t, other), a, obj, ErrSignature},
		"renamed to another seq":   {keys, pin(t, edge), Address{KindPage, l, 8}, obj, ErrOpen},
		"moved to another link":    {keys, pin(t, edge), Address{KindPage, link(t), 7}, obj, ErrOpen},
		"read as another kind":     {keys, pin(t, edge), Address{KindScope, l, 7}, obj, ErrBinding},
		"truncated":                {keys, pin(t, edge), a, obj[:30], ErrOpen},
		"too short":                {keys, pin(t, edge), a, obj[:10], ErrMalformed},
		"flipped ciphertext byte":  {keys, pin(t, edge), a, flip(obj, len(obj)-3), ErrOpen},
		"flipped header (key id)":  {keys, pin(t, edge), a, flip(obj, 10), ErrUnknownKey},
		"flipped header (version)": {keys, pin(t, edge), a, flip(obj, 4), ErrMalformed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Open(c.keys, c.peer, c.addr, c.obj); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

// A writer that holds the reader's public key but not a pinned signing key
// (a mailbox provider, a relay, another edge) cannot produce an object the
// reader accepts.
func TestForgedByUnpinnedWriterRefused(t *testing.T) {
	edge, plat, attacker := newParty(t), newParty(t), newParty(t)
	a := Address{Kind: KindPage, Link: link(t), Seq: 1}
	forged := seal(t, attacker, plat, a, [32]byte{}, []byte("poison"), t0)
	if _, err := Open([]*DecryptionKey{plat.dec}, pin(t, edge), a, forged); !errors.Is(err, ErrSignature) {
		t.Fatalf("forged object: %v", err)
	}
}

func flip(b []byte, i int) []byte {
	c := append([]byte(nil), b...)
	c[i] ^= 0x01
	return c
}

func TestCursorReplayGapChainClock(t *testing.T) {
	edge, plat := newParty(t), newParty(t)
	l := link(t)
	keys, peer := []*DecryptionKey{plat.dec}, pin(t, edge)
	open := func(seq uint64, prev [32]byte, at time.Time) *Opened {
		a := Address{KindPage, l, seq}
		op, err := Open(keys, peer, a, seal(t, edge, plat, a, prev, []byte{byte(seq)}, at))
		if err != nil {
			t.Fatal(err)
		}
		return op
	}
	var c Cursor
	o1 := open(1, [32]byte{}, t0)
	c, err := c.Advance(o1, t0)
	if err != nil {
		t.Fatal(err)
	}
	o2 := open(2, o1.Digest, t0.Add(time.Minute))
	c2, err := c.Advance(o2, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Advance(o2, t0); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
	if _, err := c2.Advance(o1, t0); !errors.Is(err, ErrReplay) {
		t.Fatalf("rollback: %v", err)
	}
	if _, err := c2.Advance(open(4, o2.Digest, t0), t0); !errors.Is(err, ErrGap) {
		t.Fatalf("gap: %v", err)
	}
	if _, err := c2.Advance(open(3, o1.Digest, t0.Add(2*time.Minute)), t0.Add(2*time.Minute)); !errors.Is(err, ErrChain) {
		t.Fatalf("fork: %v", err)
	}
	if _, err := c2.Advance(open(3, o2.Digest, t0.Add(time.Hour)), t0); !errors.Is(err, ErrClock) {
		t.Fatalf("future: %v", err)
	}
	if _, err := c2.Advance(open(3, o2.Digest, t0.Add(-time.Hour)), t0); !errors.Is(err, ErrClock) {
		t.Fatalf("backwards: %v", err)
	}
	// An old page is fine: an edge may have waited weeks for its relay.
	if _, err := c2.Advance(open(3, o2.Digest, t0.Add(2*time.Minute)), t0.Add(60*24*time.Hour)); err != nil {
		t.Fatalf("late page: %v", err)
	}
}

func validInput() ScopeInput {
	return ScopeInput{
		Roots:     []string{"Example.com.", "shop.example.net"},
		Ranges:    []string{"203.0.113.0/24", "2001:db8::/48"},
		Active:    []string{"example.com"},
		Plan:      Plan{PassiveEveryS: 86400, ActiveEveryS: 7 * 86400, MaxRate: 50},
		ExpiresAt: t0.Add(30 * 24 * time.Hour),
	}
}

// Nothing internal may leave in a scope document: BuildScope leaves out
// every internal address, range and name and says why.
func TestBuildScopeLeavesOutInternal(t *testing.T) {
	in := validInput()
	in.Roots = append(in.Roots, "intranet.corp", "db.internal", "printer.local", "router.home.arpa", "localhost", "fileserver", "1.2.3.4")
	in.Ranges = append(in.Ranges, "10.0.0.0/8", "192.168.1.0/24", "172.16.5.4", "100.64.0.0/10", "169.254.169.254/32",
		"fd00::/8", "fe80::1", "::ffff:10.0.0.1", "2002:a00:1::/48", "64:ff9b::a00:1", "203.0.0.0/7", "8.0.0.0/7", "0.0.0.0/0")
	in.Exclusions = []string{"192.168.0.0/16", "vpn.example.com"}
	s, dropped, err := BuildScope(in, t0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.Roots, ",") != "example.com,shop.example.net" {
		t.Fatalf("roots %v", s.Roots)
	}
	if strings.Join(s.Ranges, ",") != "2001:db8::/48,203.0.113.0/24" {
		t.Fatalf("ranges %v", s.Ranges)
	}
	if strings.Join(s.Exclusions, ",") != "vpn.example.com" {
		t.Fatalf("exclusions %v", s.Exclusions)
	}
	if len(dropped) != 21 {
		t.Fatalf("dropped %d: %+v", len(dropped), dropped)
	}
	raw, _ := json.Marshal(s)
	for _, bad := range []string{"10.", "192.168", "172.16", "100.64", "169.254", "fd00", "fe80", "corp", "internal", "local", "arpa", "fileserver", "ffff", "2002:", "64:ff9b"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("scope document carries %q: %s", bad, raw)
		}
	}
}

// The edge refuses a document that holds an internal entry, so a platform
// bug that skips BuildScope still sends nothing internal into use.
func TestScopeValidateRefusesInternal(t *testing.T) {
	s, _, err := BuildScope(validInput(), t0)
	if err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Scope){
		"private range":       func(s *Scope) { s.Ranges = append(s.Ranges, "10.1.0.0/16") },
		"range over private":  func(s *Scope) { s.Ranges = append(s.Ranges, "8.0.0.0/6") },
		"ula":                 func(s *Scope) { s.Ranges = append(s.Ranges, "fd12::/48") },
		"internal name":       func(s *Scope) { s.Roots = append(s.Roots, "ad.corp") },
		"single label":        func(s *Scope) { s.Roots = append(s.Roots, "intranet") },
		"not canonical":       func(s *Scope) { s.Roots = append(s.Roots, "Example.ORG") },
		"active not in scope": func(s *Scope) { s.Active = append(s.Active, "other.example") },
		"expired":             func(s *Scope) { s.ExpiresAt = t0 },
		"too long":            func(s *Scope) { s.ExpiresAt = t0.Add(200 * 24 * time.Hour) },
		"rate":                func(s *Scope) { s.Plan.MaxRate = 100000 },
		"fast active":         func(s *Scope) { s.Plan.ActiveEveryS = 60 },
		"empty":               func(s *Scope) { s.Roots, s.Ranges, s.Active = nil, nil, nil },
		"excluded private":    func(s *Scope) { s.Exclusions = append(s.Exclusions, "192.168.0.0/16") },
	} {
		t.Run(name, func(t *testing.T) {
			c := s
			c.Roots = append([]string(nil), s.Roots...)
			c.Ranges = append([]string(nil), s.Ranges...)
			c.Active = append([]string(nil), s.Active...)
			c.Exclusions = append([]string(nil), s.Exclusions...)
			mut(&c)
			if err := c.Validate(t0); !errors.Is(err, ErrScope) {
				t.Fatalf("accepted: %v", err)
			}
			if _, err := EncodeScope(&c, t0); err == nil {
				t.Fatal("encoded")
			}
		})
	}
}

func TestScopeQueries(t *testing.T) {
	in := validInput()
	in.Exclusions = []string{"dev.example.com", "203.0.113.128/25"}
	s, _, err := BuildScope(in, t0)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"www.example.com": true, "example.com": true, "EXAMPLE.com.": true, "a.dev.example.com": false,
		"dev.example.com": false, "badexample.com": false, "x.shop.example.net": true, "example.net": false,
	} {
		if got := s.InScope(name); got != want {
			t.Errorf("InScope(%s) = %v", name, got)
		}
	}
	if !s.ActiveAllowed("www.example.com", netip.Addr{}) || s.ActiveAllowed("x.shop.example.net", netip.Addr{}) || s.ActiveAllowed("dev.example.com", netip.Addr{}) {
		t.Error("active by name")
	}
	if !s.AddrInScope(netip.MustParseAddr("203.0.113.5")) || s.AddrInScope(netip.MustParseAddr("203.0.113.200")) || s.AddrInScope(netip.MustParseAddr("10.0.0.1")) {
		t.Error("addr in scope")
	}
	if s.ActiveAllowed("", netip.MustParseAddr("203.0.113.5")) {
		t.Error("range not in active list allowed active checks")
	}
}

func TestScopeRoundTripAndRevoke(t *testing.T) {
	s, _, _ := BuildScope(validInput(), t0)
	b, err := EncodeScope(&s, t0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeScope(b, t0)
	if err != nil || got.Roots[0] != "example.com" {
		t.Fatalf("%v %+v", err, got)
	}
	rev := Scope{Rev: 1, Revoked: true}
	if _, err := EncodeScope(&rev, t0); err != nil {
		t.Fatal(err)
	}
}

func gz(t testing.TB, raw []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write(raw)
	_ = w.Close()
	return b.Bytes()
}

func TestPageBodyLimits(t *testing.T) {
	p := &Page{Rev: 1, Mode: "delta", ScopeSeq: 3, Reports: []json.RawMessage{json.RawMessage(`{"version":"2.0"}`)},
		Gone: []Gone{{Kind: "asset", Key: "old.example.com", Reason: "not_seen", At: t0}}, Source: SourceInfo{ID: "openctem.sensor", Version: "1.2.3"}}
	b, err := EncodePage(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodePage(b); err != nil || len(got.Reports) != 1 {
		t.Fatalf("%v %+v", err, got)
	}
	bomb := gz(t, append(append([]byte(`{"rev":1,"mode":"delta","reports":[],"edge":{"version":"`), bytes.Repeat([]byte("a"), MaxDecoded+10)...), []byte(`"}}`)...))
	deep := gz(t, []byte(`{"rev":1,"mode":"delta","reports":[`+strings.Repeat("[", 100)+strings.Repeat("]", 100)+`],"source":{"id":"x"}}`))
	for name, body := range map[string][]byte{
		"decompression bomb": bomb,
		"not gzip":           []byte(`{"rev":1}`),
		"unknown member":     gz(t, []byte(`{"rev":1,"mode":"delta","reports":[],"source":{"id":"x"},"exec":"rm -rf /"}`)),
		"too deep":           deep,
		"trailing data":      gz(t, []byte(`{"rev":1,"mode":"delta","reports":[],"source":{"id":"x"}} {}`)),
		"wrong mode":         gz(t, []byte(`{"rev":1,"mode":"replace","reports":[],"source":{"id":"x"}}`)),
		"report not object":  gz(t, []byte(`{"rev":1,"mode":"delta","reports":["x"],"source":{"id":"x"}}`)),
		"bad gone":           gz(t, []byte(`{"rev":1,"mode":"delta","reports":[],"gone":[{"kind":"asset","key":"a","reason":"fixed","at":"2026-01-01T00:00:00Z"}],"source":{"id":"x"}}`)),
		"snapshot no part":   gz(t, []byte(`{"rev":1,"mode":"snapshot","reports":[],"source":{"id":"x"}}`)),
		"too many reports":   gz(t, []byte(`{"rev":1,"mode":"delta","reports":[`+strings.TrimSuffix(strings.Repeat(`{},`, MaxReports+1), ",")+`],"source":{"id":"x"}}`)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodePage(body); !errors.Is(err, ErrBody) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}

func TestPairing(t *testing.T) {
	plat, edge := newParty(t), newParty(t)
	l := link(t)
	code, err := NewPairingCode()
	if err != nil {
		t.Fatal(err)
	}
	offer, err := SealOffer(code, plat.sign, Offer{Link: l.String(), SignKey: plat.sign.Public(), EncKey: plat.dec.Public().Bytes(), ExpiresAt: t0.Add(PairingCodeTTL)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOffer(strings.Replace(code, code[:1], string(codeAlphabet[(strings.IndexByte(codeAlphabet, code[0])+1)%32]), 1), offer, t0); !errors.Is(err, ErrOpen) {
		t.Fatalf("wrong code: %v", err)
	}
	if _, err := OpenOffer(code, offer, t0.Add(time.Hour)); !errors.Is(err, ErrBinding) {
		t.Fatalf("expired: %v", err)
	}
	off, err := OpenOffer(strings.ToLower(code), offer, t0)
	if err != nil || off.Link != l {
		t.Fatal(err)
	}
	n1, _ := OfferName(code)
	n2, _ := OfferName(strings.ReplaceAll(strings.ToLower(code), "-", " "))
	if n1 != n2 || !ValidName(n1) {
		t.Fatalf("offer name %q %q", n1, n2)
	}
	hello, err := SealHello(edge.sign, edge.dec.Public(), "0.1.0", off, t0)
	if err != nil {
		t.Fatal(err)
	}
	h, err := OpenHello(plat.sign, []*DecryptionKey{plat.dec}, l, hello, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	edgeCheck := PairingCheck(off.Link, off.SignKey, off.EncKey, edge.sign.Public(), edge.dec.Public())
	if h.Check != edgeCheck || len(h.Check) != 14 {
		t.Fatalf("checks differ: %s vs %s", h.Check, edgeCheck)
	}
	// A hello written by someone else for the same link shows another check.
	mitm := newParty(t)
	forged, _ := SealHello(mitm.sign, mitm.dec.Public(), "0.1.0", off, t0)
	h2, err := OpenHello(plat.sign, []*DecryptionKey{plat.dec}, l, forged, t0)
	if err != nil || h2.Check == edgeCheck {
		t.Fatalf("substituted hello not visible: %v", err)
	}
	if _, err := OpenHello(plat.sign, []*DecryptionKey{plat.dec}, l, hello, t0.Add(2*time.Hour)); !errors.Is(err, ErrBinding) {
		t.Fatalf("late hello: %v", err)
	}
}

func TestNames(t *testing.T) {
	l := link(t)
	a := Address{KindPage, l, 42}
	n := ObjectName(a)
	if !ValidName(n) || strings.Contains(n, l.String()) {
		t.Fatalf("name %q", n)
	}
	if s, err := ParseObjectName(l, KindPage, n); err != nil || s != 42 {
		t.Fatalf("%d %v", s, err)
	}
	if _, err := ParseObjectName(l, KindScope, n); err == nil {
		t.Fatal("kind")
	}
	for _, bad := range []string{"", "../etc/passwd", "l/../../x", "/l/" + LinkToken(l) + "/r/00000000000000000001", "l/" + LinkToken(l) + "/x/00000000000000000001",
		"l/" + LinkToken(l) + "/r/0000000000000000000a", "p/" + strings.Repeat("A", 32)} {
		if ValidName(bad) {
			t.Errorf("valid: %q", bad)
		}
	}
}

func TestPairingCodeNormalize(t *testing.T) {
	if _, err := NormalizePairingCode("ABCD-EFGH-JKMN-PQRU"); err == nil {
		t.Fatal("U is not in the alphabet")
	}
	n, err := NormalizePairingCode("abcd efgh jkmn pqo1")
	if err != nil || n != "ABCDEFGHJKMNPQ01" {
		t.Fatalf("%q %v", n, err)
	}
}

func TestPageSourceID(t *testing.T) {
	for _, id := range []string{"", "Vendor", "../x", "a b", strings.Repeat("a", 65)} {
		p := &Page{Rev: 1, Mode: "delta", Source: SourceInfo{ID: id}}
		if err := p.Validate(); !errors.Is(err, ErrBody) {
			t.Errorf("source id %q accepted", id)
		}
	}
}

func TestIndex(t *testing.T) {
	edge, plat := newParty(t), newParty(t)
	l := link(t)
	n := IndexName(l)
	if !IsIndexName(n) || IsIndexName(ObjectName(Address{KindPage, l, 1})) || !ValidName(n) {
		t.Fatalf("index name %q", n)
	}
	obj, err := SealIndex(edge.sign, plat.dec.Public(), l, Index{First: 3, Last: 9}, t0)
	if err != nil {
		t.Fatal(err)
	}
	keys, peer := []*DecryptionKey{plat.dec}, pin(t, edge)
	idx, at, err := OpenIndex(keys, peer, l, obj, time.Time{}, t0)
	if err != nil || idx.First != 3 || idx.Last != 9 || !at.Equal(t0) {
		t.Fatalf("%+v %v", idx, err)
	}
	if _, _, err := OpenIndex(keys, peer, l, obj, t0.Add(time.Second), t0); !errors.Is(err, ErrClock) {
		t.Fatalf("older index accepted: %v", err)
	}
	if _, _, err := OpenIndex(keys, pin(t, newParty(t)), l, obj, time.Time{}, t0); !errors.Is(err, ErrSignature) {
		t.Fatalf("index from another writer: %v", err)
	}
	if _, err := SealIndex(edge.sign, plat.dec.Public(), l, Index{First: 5, Last: 2}, t0); err == nil {
		t.Fatal("first after last")
	}
}

func TestWriterOf(t *testing.T) {
	l := link(t)
	off, _ := OfferName("0123-4567-89AB-CDEF")
	for name, want := range map[string]Writer{
		ObjectName(Address{KindPage, l, 1}):  WriterEdge,
		ObjectName(Address{KindHello, l, 1}): WriterEdge,
		IndexName(l):                         WriterEdge,
		ObjectName(Address{KindScope, l, 1}): WriterPlatform,
		off:                                  WriterPlatform,
		"../x":                               WriterNone,
	} {
		if got := WriterOf(name); got != want {
			t.Errorf("WriterOf(%s) = %d", name, got)
		}
	}
}

func TestSealChainedDigestMatchesOpen(t *testing.T) {
	edge, plat := newParty(t), newParty(t)
	a := Address{Kind: KindPage, Link: link(t), Seq: 1}
	obj, d, err := SealChained(edge.sign, plat.dec.Public(), SealInput{Addr: a, IssuedAt: t0, Body: []byte("b")})
	if err != nil {
		t.Fatal(err)
	}
	op, err := Open([]*DecryptionKey{plat.dec}, pin(t, edge), a, obj)
	if err != nil || op.Digest != d {
		t.Fatalf("digest differs: %v", err)
	}
}

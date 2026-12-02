package syncfeed

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/contract/addrscope"
)

// Scope is the scope document: the only thing that leaves the platform for
// the edge. It holds public names and public address ranges the
// organization decided on, the subset it allows active checks on, and the
// pace. Nothing else: no internal id, no person, no finding.
type Scope struct {
	// Rev is the page revision the platform reads; the edge writes no
	// member newer than it (ReaderRev).
	Rev int `json:"rev"`
	// Roots are public DNS names in scope; their subdomains are too.
	Roots []string `json:"roots"`
	// Ranges are public address ranges in scope (CIDR).
	Ranges []string `json:"ranges"`
	// Exclusions are names (and their subdomains) or ranges the edge must
	// never touch, even passively resolved results are not reported.
	Exclusions []string `json:"exclusions"`
	// Active lists the Roots and Ranges the organization allows active
	// checks on (verified domains or confirmed scope). Anything else is
	// passive only.
	Active []string `json:"active"`
	// Plan is the pace.
	Plan Plan `json:"plan"`
	// AckSeq is the last page the platform applied; the edge may delete its
	// local copy of pages up to it.
	AckSeq uint64 `json:"ack_seq"`
	// Resync asks the edge for a full snapshot (the platform lost its place
	// or found a gap).
	Resync bool `json:"resync,omitempty"`
	// ExpiresAt bounds the document: after it the edge stops active checks
	// until a newer document arrives.
	ExpiresAt time.Time `json:"expires_at"`
	// Revoked ends the link: the edge stops, deletes its keys and results.
	Revoked bool `json:"revoked,omitempty"`
}

// Plan is the pace of the edge's work.
type Plan struct {
	// PassiveEveryS is the interval of passive discovery, in seconds.
	PassiveEveryS int64 `json:"passive_every_s"`
	// ActiveEveryS is the interval of active checks, in seconds (0: none).
	ActiveEveryS int64 `json:"active_every_s"`
	// MaxRate is the request rate cap per second across all hosts.
	MaxRate int `json:"max_rate"`
}

// ReaderRev is the page revision of this package.
const ReaderRev = 1

// Scope bounds.
const (
	MaxScopeEntries = 10000
	MaxScopeTTL     = 90 * 24 * time.Hour
	MinPassiveEvery = int64(time.Hour / time.Second)
	MinActiveEvery  = int64(6 * time.Hour / time.Second)
	MaxRateCap      = 1000
	// MinRangeBitsV4 / V6 bound the size of one range (a /8 is 16M
	// addresses; anything wider is a mistake, not a scope).
	MinRangeBitsV4 = 8
	MinRangeBitsV6 = 32
)

// ErrScope is wrapped by every scope refusal.
var ErrScope = errors.New("syncfeed: scope document refused")

// Dropped is an entry BuildScope left out, with the reason.
type Dropped struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// Reasons an entry is left out.
const (
	DropInternalAddress = "internal_address"
	DropInternalName    = "internal_name"
	DropInvalid         = "invalid"
	DropTooWide         = "too_wide"
	DropNotInScope      = "active_not_in_scope"
)

// ScopeInput is what the platform builds a scope document from.
type ScopeInput struct {
	Roots, Ranges, Exclusions, Active []string
	Plan                              Plan
	AckSeq                            uint64
	Resync                            bool
	ExpiresAt                         time.Time
}

// BuildScope canonicalizes the input and leaves out every entry that is not
// a public name or a public range, reporting each. The result passes
// Validate.
func BuildScope(in ScopeInput, now time.Time) (Scope, []Dropped, error) {
	var dropped []Dropped
	s := Scope{Rev: ReaderRev, Plan: in.Plan, AckSeq: in.AckSeq, Resync: in.Resync, ExpiresAt: in.ExpiresAt.UTC()}
	keep := func(list []string, allowName, allowRange bool) []string {
		var out []string
		for _, e := range list {
			c, why := canonicalEntry(e, allowName, allowRange)
			if why != "" {
				dropped = append(dropped, Dropped{Entry: e, Reason: why})
				continue
			}
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
		slices.Sort(out)
		return out
	}
	s.Roots = keep(in.Roots, true, false)
	s.Ranges = keep(in.Ranges, false, true)
	s.Exclusions = keep(in.Exclusions, true, true)
	for _, a := range keep(in.Active, true, true) {
		if slices.Contains(s.Roots, a) || slices.Contains(s.Ranges, a) {
			s.Active = append(s.Active, a)
		} else {
			dropped = append(dropped, Dropped{Entry: a, Reason: DropNotInScope})
		}
	}
	if err := s.Validate(now); err != nil {
		return Scope{}, dropped, err
	}
	return s, dropped, nil
}

// Validate refuses a document that holds anything but public names and
// public ranges, or is out of bounds. The edge runs it on every document it
// opens; the platform runs it before sealing one.
func (s *Scope) Validate(now time.Time) error {
	if s.Rev < 1 {
		return fmt.Errorf("%w: rev", ErrScope)
	}
	if s.Revoked {
		return nil
	}
	if len(s.Roots)+len(s.Ranges) == 0 {
		return fmt.Errorf("%w: no roots or ranges", ErrScope)
	}
	for _, l := range [][]string{s.Roots, s.Ranges, s.Exclusions, s.Active} {
		if len(l) > MaxScopeEntries {
			return fmt.Errorf("%w: more than %d entries", ErrScope, MaxScopeEntries)
		}
	}
	check := func(list []string, allowName, allowRange bool) error {
		for _, e := range list {
			c, why := canonicalEntry(e, allowName, allowRange)
			if why != "" || c != e {
				return fmt.Errorf("%w: entry %q: %s", ErrScope, e, orNonCanonical(why))
			}
		}
		return nil
	}
	if err := check(s.Roots, true, false); err != nil {
		return err
	}
	if err := check(s.Ranges, false, true); err != nil {
		return err
	}
	if err := check(s.Exclusions, true, true); err != nil {
		return err
	}
	for _, a := range s.Active {
		if !slices.Contains(s.Roots, a) && !slices.Contains(s.Ranges, a) {
			return fmt.Errorf("%w: active entry %q is not in scope", ErrScope, a)
		}
	}
	p := s.Plan
	if p.PassiveEveryS < MinPassiveEvery || (p.ActiveEveryS != 0 && p.ActiveEveryS < MinActiveEvery) || p.MaxRate < 1 || p.MaxRate > MaxRateCap {
		return fmt.Errorf("%w: plan out of bounds", ErrScope)
	}
	if !s.ExpiresAt.After(now) || s.ExpiresAt.After(now.Add(MaxScopeTTL+MaxSkew)) {
		return fmt.Errorf("%w: expiry out of bounds", ErrScope)
	}
	return nil
}

func orNonCanonical(why string) string {
	if why == "" {
		return "not canonical"
	}
	return why
}

// InScope reports whether a host name is under a root and not excluded.
func (s *Scope) InScope(name string) bool {
	n, why := canonicalName(name)
	if why != "" {
		return false
	}
	if underAny(n, s.Exclusions) {
		return false
	}
	return underAny(n, s.Roots)
}

// AddrInScope reports whether a public address is in a range and not
// excluded. Internal addresses are never in scope.
func (s *Scope) AddrInScope(a netip.Addr) bool {
	if addrscope.IsInternal(a) {
		return false
	}
	a = a.Unmap()
	if inRanges(a, s.Exclusions) {
		return false
	}
	return inRanges(a, s.Ranges)
}

// ActiveAllowed reports whether active checks may touch the name (or, when
// addr is valid, the address). Exclusions win.
func (s *Scope) ActiveAllowed(name string, addr netip.Addr) bool {
	if name != "" {
		n, why := canonicalName(name)
		return why == "" && !underAny(n, s.Exclusions) && underAny(n, s.Roots) && underAny(n, s.Active)
	}
	return s.AddrInScope(addr) && inRanges(addr.Unmap(), s.Active)
}

func underAny(name string, list []string) bool {
	for _, r := range list {
		if strings.Contains(r, "/") {
			continue
		}
		if name == r || strings.HasSuffix(name, "."+r) {
			return true
		}
	}
	return false
}

func inRanges(a netip.Addr, list []string) bool {
	for _, r := range list {
		if p, err := netip.ParsePrefix(r); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// internalSuffixes are DNS names that never belong on the internet: special
// use names (RFC 6761, RFC 6762, RFC 8375, RFC 9476) and suffixes commonly
// used for internal zones.
var internalSuffixes = []string{
	"localhost", "local", "internal", "intranet", "lan", "home", "corp", "private",
	"localdomain", "home.arpa", "arpa", "test", "invalid", "onion", "alt",
}

func canonicalEntry(e string, allowName, allowRange bool) (string, string) {
	e = strings.TrimSpace(e)
	if strings.Contains(e, "/") || isAddrLiteral(e) {
		if !allowRange {
			return "", DropInvalid
		}
		return canonicalRange(e)
	}
	if !allowName {
		return "", DropInvalid
	}
	return canonicalName(e)
}

func isAddrLiteral(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func canonicalRange(e string) (string, string) {
	var p netip.Prefix
	if a, err := netip.ParseAddr(e); err == nil {
		a = a.WithZone("")
		p = netip.PrefixFrom(a, a.BitLen())
	} else if q, err := netip.ParsePrefix(e); err == nil {
		p = q
	} else {
		return "", DropInvalid
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapShift(p)).Masked()
	if !p.IsValid() {
		return "", DropInvalid
	}
	if (p.Addr().Is4() && p.Bits() < MinRangeBitsV4) || (p.Addr().Is6() && p.Bits() < MinRangeBitsV6) {
		return "", DropTooWide
	}
	if overlapsInternal(p) {
		return "", DropInternalAddress
	}
	return p.String(), ""
}

func unmapShift(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		return 96
	}
	return 0
}

// overlapsInternal reports whether any address of p is internal by
// addrscope. A range is public only when its first and last addresses are
// public and it holds none of the internal blocks.
func overlapsInternal(p netip.Prefix) bool {
	first := p.Addr()
	last := lastAddr(p)
	if addrscope.IsInternal(first) || addrscope.IsInternal(last) {
		return true
	}
	for _, b := range internalBlocks {
		if b.Addr().BitLen() != first.BitLen() {
			continue
		}
		if p.Overlaps(b) {
			return true
		}
	}
	return false
}

// internalBlocks are the blocks addrscope treats as internal, or that carry
// an embedded IPv4 address addrscope judges by that address. A range that
// overlaps one could hold an internal address.
var internalBlocks = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32",
		"fe80::/10", "fec0::/10", "fc00::/7", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// canonicalName lower-cases a DNS name, removes one trailing dot, and
// refuses anything that is not a public multi-label host name.
func canonicalName(s string) (string, string) {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if n == "" || len(n) > 253 {
		return "", DropInvalid
	}
	labels := strings.Split(n, ".")
	if len(labels) < 2 {
		return "", DropInternalName
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", DropInvalid
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && (c != '_' || i != 0) {
				return "", DropInvalid
			}
		}
	}
	tld := labels[len(labels)-1]
	if tld[0] >= '0' && tld[0] <= '9' {
		return "", DropInvalid
	}
	for _, suf := range internalSuffixes {
		if n == suf || strings.HasSuffix(n, "."+suf) {
			return "", DropInternalName
		}
	}
	return n, ""
}

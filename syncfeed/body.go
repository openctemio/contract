package syncfeed

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
)

// Page is the body of a page object: results the edge observed.
type Page struct {
	// Rev is the page revision (1).
	Rev int `json:"rev"`
	// Mode is "delta" (changes since the previous page) or "snapshot" (part
	// of a full picture; Snapshot says which).
	Mode string `json:"mode"`
	// Snapshot names the snapshot a snapshot page belongs to.
	Snapshot *SnapshotPart `json:"snapshot,omitempty"`
	// ScopeSeq is the scope document the edge worked under.
	ScopeSeq uint64 `json:"scope_seq"`
	// Reports are CTIS documents. This package bounds them; the reader
	// decodes and validates each with its CTIS decoder as hostile input.
	Reports []json.RawMessage `json:"reports"`
	// Gone lists items the edge no longer sees. Gone means "not seen by
	// this edge", never "fixed".
	Gone []Gone `json:"gone,omitempty"`
	// Source names the adapter that produced the reports: the edge's own
	// tools, or an adapter that maps another attack-surface product. The
	// receiver labels every record with it; it never changes how much the
	// receiver trusts the records.
	Source SourceInfo `json:"source"`
}

// SnapshotPart places a page in a snapshot.
type SnapshotPart struct {
	ID   string `json:"id"`
	Part int    `json:"part"`
	Last bool   `json:"last"`
}

// Gone is an item the edge stopped seeing.
type Gone struct {
	// Kind is "asset" or "finding".
	Kind string `json:"kind"`
	// Key is the natural key: a host name, an address, host:port/proto, a
	// URL, a certificate SHA-256, or a CTIS finding fingerprint.
	Key string `json:"key"`
	// Reason is "not_seen" or "out_of_scope".
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// SourceInfo names the producer of a page.
type SourceInfo struct {
	// ID is the adapter id: lower-case letters, digits, '.', '_' and '-',
	// at most 64 characters (for example "openctem.sensor").
	ID string `json:"id"`
	// Version is the adapter version.
	Version string `json:"version"`
}

// Body bounds.
const (
	// MaxDecoded bounds a decompressed body.
	MaxDecoded = 64 << 20
	// MaxReports bounds the reports of one page.
	MaxReports = 500
	// MaxGone bounds the gone list of one page.
	MaxGone = 20000
	// MaxKey bounds one natural key.
	MaxKey = 2048
	// MaxDepth bounds JSON nesting of a body (reports included).
	MaxDepth = 64
)

// ErrBody is wrapped by every body refusal.
var ErrBody = errors.New("syncfeed: body refused")

var (
	snapshotID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	versionRe  = regexp.MustCompile(`^[0-9A-Za-z.+_-]{0,64}$`)
	sourceIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// Validate checks a page's members and bounds.
func (p *Page) Validate() error {
	if p.Rev != 1 {
		return fmt.Errorf("%w: rev", ErrBody)
	}
	switch p.Mode {
	case "delta":
		if p.Snapshot != nil {
			return fmt.Errorf("%w: delta page names a snapshot", ErrBody)
		}
	case "snapshot":
		if p.Snapshot == nil || !snapshotID.MatchString(p.Snapshot.ID) || p.Snapshot.Part < 1 {
			return fmt.Errorf("%w: snapshot part", ErrBody)
		}
	default:
		return fmt.Errorf("%w: mode", ErrBody)
	}
	if len(p.Reports) > MaxReports || len(p.Gone) > MaxGone {
		return fmt.Errorf("%w: too many records", ErrBody)
	}
	for _, r := range p.Reports {
		if len(r) == 0 || r[0] != '{' {
			return fmt.Errorf("%w: a report is not an object", ErrBody)
		}
	}
	for _, g := range p.Gone {
		if (g.Kind != "asset" && g.Kind != "finding") || (g.Reason != "not_seen" && g.Reason != "out_of_scope") ||
			g.Key == "" || len(g.Key) > MaxKey || g.At.IsZero() {
			return fmt.Errorf("%w: gone entry", ErrBody)
		}
	}
	if !sourceIDRe.MatchString(p.Source.ID) || !versionRe.MatchString(p.Source.Version) {
		return fmt.Errorf("%w: source", ErrBody)
	}
	return nil
}

// EncodePage validates and compresses a page body.
func EncodePage(p *Page) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return encode(p)
}

// DecodePage decompresses and decodes a page body under the bounds, and
// validates it. It refuses unknown members (a writer never sends a member
// newer than the reader's Scope.Rev).
func DecodePage(body []byte) (*Page, error) {
	var p Page
	if err := decode(body, &p); err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// EncodeScope validates and compresses a scope document.
func EncodeScope(s *Scope, now time.Time) ([]byte, error) {
	if err := s.Validate(now); err != nil {
		return nil, err
	}
	return encode(s)
}

// DecodeScope decompresses, decodes and validates a scope document.
func DecodeScope(body []byte, now time.Time) (*Scope, error) {
	var s Scope
	if err := decode(body, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(now); err != nil {
		return nil, err
	}
	return &s, nil
}

func encode(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxDecoded {
		return nil, fmt.Errorf("%w: over %d bytes", ErrBody, MaxDecoded)
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > MaxBody {
		return nil, fmt.Errorf("%w: compressed body over %d bytes", ErrBody, MaxBody)
	}
	return buf.Bytes(), nil
}

func decode(body []byte, v any) error {
	if len(body) > MaxBody {
		return fmt.Errorf("%w: compressed body too large", ErrBody)
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: not gzip", ErrBody)
	}
	zr.Multistream(false)
	raw, err := io.ReadAll(io.LimitReader(zr, MaxDecoded+1))
	if err != nil {
		return fmt.Errorf("%w: gzip", ErrBody)
	}
	if len(raw) > MaxDecoded {
		return fmt.Errorf("%w: decompressed body too large", ErrBody)
	}
	if !json.Valid(raw) || depth(raw) > MaxDepth {
		return fmt.Errorf("%w: not bounded JSON", ErrBody)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrBody, errClass(err))
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data", ErrBody)
	}
	return nil
}

func errClass(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		return "syntax"
	case errors.As(err, &te):
		return "type of " + te.Field
	}
	return "unknown or invalid member"
}

// depth returns the deepest nesting of objects and arrays in valid JSON.
func depth(raw []byte) int {
	d, maxD, inStr, esc := 0, 0, false, false
	for _, c := range raw {
		switch {
		case inStr:
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '{' || c == '[':
			d++
			if d > maxD {
				maxD = d
			}
		case c == '}' || c == ']':
			d--
		}
	}
	return maxD
}

package syncfeed

import (
	"errors"
	"time"
)

// Cursor is a reader's place in one link's stream of one kind: the last
// object it accepted. The reader stores it durably and only after the
// object's content is applied.
type Cursor struct {
	Seq      uint64    `json:"seq"`
	Digest   [32]byte  `json:"digest"`
	IssuedAt time.Time `json:"issued_at"`
}

// Continuity errors.
var (
	// ErrReplay: the object is at or before the cursor (a replay or a
	// rollback). Refuse it.
	ErrReplay = errors.New("syncfeed: object at or before the cursor (replay or rollback)")
	// ErrGap: the object is past the next sequence number. The reader asks
	// for a snapshot (Scope.Resync).
	ErrGap = errors.New("syncfeed: object past the next sequence number (gap)")
	// ErrChain: the object does not name the accepted object before it.
	ErrChain = errors.New("syncfeed: object does not follow the accepted one")
	// ErrClock: the issue time is too far ahead of the reader's clock, or
	// before the accepted object's issue time.
	ErrClock = errors.New("syncfeed: issue time out of order or ahead of the clock")
)

// Advance returns the cursor after o, or an error that says why o does not
// follow. Pages may be old (an edge that waited weeks for its relay is
// still right), so there is no maximum age; order, chain and a bound on the
// future replace it.
func (c Cursor) Advance(o *Opened, now time.Time) (Cursor, error) {
	switch {
	case o.Meta.Seq <= c.Seq:
		return c, ErrReplay
	case o.Meta.Seq > c.Seq+1:
		return c, ErrGap
	case c.Seq > 0 && o.PrevDigest != c.Digest:
		return c, ErrChain
	case o.Meta.IssuedAt.After(now.Add(MaxSkew)):
		return c, ErrClock
	case c.Seq > 0 && o.Meta.IssuedAt.Before(c.IssuedAt.Add(-MaxSkew)):
		return c, ErrClock
	}
	return Cursor{Seq: o.Meta.Seq, Digest: o.Digest, IssuedAt: o.Meta.IssuedAt}, nil
}

// Next is the address of the object the cursor expects next.
func (c Cursor) Next(kind Kind, link LinkID) Address {
	return Address{Kind: kind, Link: link, Seq: c.Seq + 1}
}

package syncfeed

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Index tells a reader which pages exist without listing the mailbox: the
// first page the writer still holds and the last one it wrote. A reader
// whose next page is below First has a gap and asks for a snapshot; one at
// Last+1 is up to date.
type Index struct {
	First uint64 `json:"first"`
	Last  uint64 `json:"last"`
}

// SealIndex writes the index. It is signed and sealed like every object; a
// reader keeps the issue time of the last index it accepted and refuses an
// older one, so replaying an old index only repeats stale news.
func SealIndex(signer *Signer, to *EncryptionKey, link LinkID, idx Index, now time.Time) ([]byte, error) {
	if idx.First > idx.Last+1 {
		return nil, fmt.Errorf("%w: index first after last", ErrMalformed)
	}
	body, err := json.Marshal(idx)
	if err != nil {
		return nil, err
	}
	return Seal(signer, to, SealInput{Addr: Address{Kind: KindIndex, Link: link, Seq: 1}, IssuedAt: now, Body: body})
}

// OpenIndex opens an index. notBefore is the issue time of the last index
// the reader accepted (zero for none).
func OpenIndex(keys []*DecryptionKey, writer *Peer, link LinkID, obj []byte, notBefore, now time.Time) (Index, time.Time, error) {
	op, err := Open(keys, writer, Address{Kind: KindIndex, Link: link, Seq: 1}, obj)
	if err != nil {
		return Index{}, time.Time{}, err
	}
	at := op.Meta.IssuedAt
	if at.After(now.Add(MaxSkew)) || at.Before(notBefore) {
		return Index{}, time.Time{}, ErrClock
	}
	var idx Index
	dec := json.NewDecoder(bytes.NewReader(op.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&idx); err != nil || idx.First > idx.Last+1 {
		return Index{}, time.Time{}, ErrMalformed
	}
	return idx, at, nil
}

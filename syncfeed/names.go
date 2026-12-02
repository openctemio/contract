package syncfeed

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Object names. A name holds a link token (a hash of the link id, not the
// id) and the sequence number, nothing else: no host name, no organization,
// no time. Sequence numbers are zero-padded so names sort in order.
//
//	l/<token>/r/<seq>   page (edge writes, relay reads)
//	l/<token>/s/<seq>   scope document (relay writes, edge reads)
//	l/<token>/h/<seq>   hello (edge writes once, relay reads)
//	p/<offer token>     pairing offer (relay writes, edge reads)
//
// Every name is written once: a writer never replaces an object (it uses a
// conditional create), and a reader takes only the next sequence number.

const seqDigits = 20

// LinkToken is the mailbox folder of a link.
func LinkToken(link LinkID) string {
	sum := sha256.Sum256(append([]byte("openctem-syncfeed-prefix/v1\x00"), link[:]...))
	return hex.EncodeToString(sum[:16])
}

func kindDir(k Kind) string {
	switch k {
	case KindPage:
		return "r"
	case KindScope:
		return "s"
	case KindHello:
		return "h"
	}
	return ""
}

// LinkPrefix is the folder that holds a link's objects of one kind, with a
// trailing slash.
func LinkPrefix(link LinkID, kind Kind) string {
	return "l/" + LinkToken(link) + "/" + kindDir(kind) + "/"
}

// ObjectName is the name of the object at a.
func ObjectName(a Address) string {
	return LinkPrefix(a.Link, a.Kind) + fmt.Sprintf("%0*d", seqDigits, a.Seq)
}

// ErrName is returned for a name that is not an object of the link and kind.
var ErrName = errors.New("syncfeed: not an object name of this link and kind")

// ParseObjectName reads the sequence number of a name under LinkPrefix.
func ParseObjectName(link LinkID, kind Kind, name string) (uint64, error) {
	p := LinkPrefix(link, kind)
	rest, ok := strings.CutPrefix(name, p)
	if !ok || len(rest) != seqDigits {
		return 0, ErrName
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return 0, ErrName
		}
	}
	n, err := strconv.ParseUint(rest, 10, 64)
	if err != nil || n == 0 {
		return 0, ErrName
	}
	return n, nil
}

// ValidName reports whether s is a name this contract can produce. A
// mailbox backend refuses anything else, so a peer cannot address a path
// outside the mailbox (no "..", no absolute path, no other characters).
func ValidName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	parts := strings.Split(s, "/")
	switch {
	case len(parts) == 2 && parts[0] == "p":
		return isHex(parts[1], 32)
	case len(parts) == 4 && parts[0] == "l" && isHex(parts[1], 32):
		if parts[2] != "r" && parts[2] != "s" && parts[2] != "h" || len(parts[3]) != seqDigits {
			return false
		}
		for _, c := range parts[3] {
			if c < '0' || c > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

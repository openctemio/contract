package dnsposture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Report counts what Validate removed.
type Report struct {
	// Dropped are answers the rules would not have asked for, or repeated.
	Dropped int
}

var errTooLarge = errors.New("dnsposture: response too large")

// Validate checks a collector's output for in and returns the clean copy. It
// replays the rules over the answers: one the rules would not have asked for
// is dropped, a private address is never "asked", and a set that lacks an
// answer it needs is not complete, whatever the sender says. An output that
// breaks the contract as a whole is ErrInvalid.
func Validate(in Input, out Output) (Output, Report, error) {
	in, err := CheckInput(in)
	if err != nil {
		return Output{}, Report{}, err
	}
	if err := checkOutput(in, out); err != nil {
		return Output{}, Report{}, err
	}
	answers := make(map[Question]Answer, len(out.Answers))
	for _, a := range out.Answers {
		if _, dup := answers[a.Question]; !dup {
			answers[a.Question] = a
		}
	}
	clean, err := Collect(context.Background(), replay(answers), in, Options{})
	if err != nil {
		return Output{}, Report{}, err
	}
	for i, st := range out.Sets {
		if !st.Complete {
			clean.Sets[i] = st
		}
	}
	return clean, Report{Dropped: len(out.Answers) - len(clean.Answers)}, nil
}

// Decode reads an encoded output and validates it for in. A member this
// version does not know is ignored.
func Decode(in Input, b []byte) (Output, Report, error) {
	if len(b) > MaxOutputBytes {
		return Output{}, Report{}, invalid("%d bytes, at most %d", len(b), MaxOutputBytes)
	}
	var out Output
	if err := json.Unmarshal(b, &out); err != nil {
		return Output{}, Report{}, invalid("not an output: %v", err)
	}
	return Validate(in, out)
}

// replay answers from an output.
type replay map[Question]Answer

func (r replay) Ask(_ context.Context, q Question) (Reply, error) {
	a, ok := r[q]
	if !ok {
		return Reply{}, errMissing
	}
	if a.State == StateAnswered {
		return Reply{RCode: a.RCode, AuthenticatedData: a.AuthenticatedData, Authoritative: a.Authoritative, Records: a.Records, Authority: a.Authority}, nil
	}
	switch a.Reason {
	case ReasonTimeout:
		return Reply{}, ErrTimeout
	case ReasonMalformed:
		return Reply{}, ErrMalformed
	case ReasonTooLarge:
		return Reply{}, errTooLarge
	case ReasonNetwork:
		return Reply{}, errors.New("network")
	}
	return Reply{}, errMissing // not asked, though the rules would have
}

func checkOutput(in Input, out Output) error {
	if out.Domain != in.Domain {
		return invalid("answers for %q, asked for %s", clip(out.Domain), in.Domain)
	}
	if len(out.Answers) > MaxAnswers {
		return invalid("%d answers, at most %d", len(out.Answers), MaxAnswers)
	}
	if len(out.Sets) != len(in.Sets) {
		return invalid("%d set statuses for %d sets", len(out.Sets), len(in.Sets))
	}
	for i, st := range out.Sets {
		known := slices.Contains([]string{StopTime, StopSilent, StopSize, StopMissing}, st.Reason)
		if st.Set != in.Sets[i] || st.Complete == known || (st.Complete && st.Reason != "") {
			return invalid("set status %d is not one of set %s", i, in.Sets[i])
		}
	}
	for _, a := range out.Answers {
		reasons, ok := map[State][]string{
			StateAnswered: {""},
			StateFailed:   {ReasonTimeout, ReasonNetwork, ReasonMalformed, ReasonTooLarge},
			StateNotAsked: {ReasonPrivateAddress, ReasonServerSilent},
		}[a.State]
		if !ok || !slices.Contains(reasons, a.Reason) || (a.State == StateAnswered) != isRCode(a.RCode) {
			return invalid("answer to %q: state %q, reason %q, code %q", clip(a.String()), clip(string(a.State)), clip(a.Reason), clip(a.RCode))
		}
	}
	return nil
}

// isRCode: a response code by name.
func isRCode(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	return strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == ""
}

// readable: record fields are printable ASCII (they reach logs and pages).
func readable(recs []Record) bool {
	return !slices.ContainsFunc(recs, func(r Record) bool {
		return r.Name == "" || !isRCode(r.Type) || !printable(r.Name) || !printable(r.Data)
	})
}

func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

func tooLarge(recs []Record) bool {
	return len(recs) > MaxRecords || slices.ContainsFunc(recs, func(r Record) bool {
		return len(r.Data) > MaxDataLength || len(r.Name) > 4*MaxNameLength
	})
}

// EscapeText makes the joined strings of a TXT record printable: a backslash
// is doubled and a byte outside printable ASCII is \DDD (RFC 1035
// section 5.1).
func EscapeText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			b.WriteString(`\\`)
		case c < 0x20 || c > 0x7e:
			fmt.Fprintf(&b, `\%03d`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// UnescapeText returns the bytes EscapeText was given.
func UnescapeText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		if i+3 < len(s) && strings.Trim(s[i+1:i+4], "0123456789") == "" {
			if n := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0'); n < 256 {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		i++
		b.WriteByte(s[i])
	}
	return b.String()
}

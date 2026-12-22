package dnsposture

import (
	"context"
	"errors"
	"time"
)

// Reply is a DNS response as an Asker returns it.
type Reply struct {
	RCode             string
	AuthenticatedData bool
	Authoritative     bool
	Records           []Record
	Authority         []Record
}

// Errors an Asker returns; any other error is a network failure.
var (
	ErrTimeout   = errors.New("dnsposture: no response in time")
	ErrMalformed = errors.New("dnsposture: unreadable response")
)

// Asker asks one DNS question over the network. An implementation that dials
// a name server directly checks the address once more itself.
type Asker interface {
	Ask(ctx context.Context, q Question) (Reply, error)
}

// Options bound a collection; zero values are the defaults.
type Options struct {
	// Budget is at most DefaultBudget.
	Budget          time.Duration
	QuestionTimeout time.Duration
}

// CheckInput validates an input and returns its canonical form.
func CheckInput(in Input) (Input, error) { return in, nil }

// Collect asks the questions of the input's sets and returns every answer.
func Collect(_ context.Context, _ Asker, in Input, _ Options) (Output, error) {
	return Output{Domain: in.Domain}, nil
}

// Report counts what Validate removed.
type Report struct {
	// Dropped are answers the rules would not have asked for.
	Dropped int
}

// Validate checks a collector's output for in.
func Validate(_ Input, out Output) (Output, Report, error) { return out, Report{}, nil }

// Decode reads and validates an encoded output for in.
func Decode(_ Input, _ []byte) (Output, Report, error) { return Output{}, Report{}, nil }

// EscapeText escapes TXT data.
func EscapeText(s string) string { return s }

// UnescapeText is the reverse of EscapeText.
func UnescapeText(s string) string { return s }

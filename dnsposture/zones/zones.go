// Package zones holds recorded DNS zones for the tests of every implementation
// of check.dns_posture@1: the input, what a resolver and the name servers
// answer, the questions the collector asks in order, and the state of each
// set. An implementation that serves a zone's replies over real DNS must
// return the same output as the collector does over Asker.
//
// Every name is an example name and every public address a documentation
// address.
package zones

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/openctemio/contract/dnsposture"
)

//go:embed data/*.json
var data embed.FS

// Zone is one recorded zone.
type Zone struct {
	Name        string `json:"-"`
	Description string `json:"description"`
	Input       dnsposture.Input
	Replies     []Reply
	// Asked are the questions that reach the network, in order
	// (Question.String).
	Asked []string
	// NotAsked are "question: reason" of the answers with state not_asked.
	NotAsked []string `json:"not_asked"`
	// Incomplete are "set: reason"; every other set of the input is complete.
	Incomplete []string
	Validates  dnsposture.Validates
}

// Reply is what the network answers to one question.
type Reply struct {
	// Ask is the question in the form of Question.String.
	Ask string
	// Fail is "timeout", "malformed" or "network": no usable response.
	Fail  string
	RCode string
	AD    bool
	AA    bool
	// Records and Authority are "name TYPE data".
	Records   []string
	Authority []string
}

// All returns the recorded zones by name.
func All() []Zone {
	entries, err := data.ReadDir("data")
	if err != nil {
		panic(err)
	}
	var out []Zone
	for _, e := range entries {
		b, err := data.ReadFile("data/" + e.Name())
		if err != nil {
			panic(err)
		}
		var z Zone
		if err := json.Unmarshal(b, &z); err != nil {
			panic(fmt.Sprintf("zones: %s: %v", e.Name(), err))
		}
		z.Name = strings.TrimSuffix(e.Name(), ".json")
		out = append(out, z)
	}
	return out
}

// Asker answers from the zone and records what it was asked. A question the
// zone has no reply for is an error and stays in Unknown.
type Asker struct {
	Zone    Zone
	Asked   []string
	Unknown []string
}

// Ask implements dnsposture.Asker.
func (a *Asker) Ask(_ context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
	a.Asked = append(a.Asked, q.String())
	for _, r := range a.Zone.Replies {
		if r.Ask != q.String() {
			continue
		}
		switch r.Fail {
		case "":
		case "timeout":
			return dnsposture.Reply{}, dnsposture.ErrTimeout
		case "malformed":
			return dnsposture.Reply{}, dnsposture.ErrMalformed
		default:
			return dnsposture.Reply{}, fmt.Errorf("zone %s: %s", a.Zone.Name, r.Fail)
		}
		rcode := r.RCode
		if rcode == "" {
			rcode = dnsposture.RCodeNoError
		}
		return dnsposture.Reply{RCode: rcode, AuthenticatedData: r.AD, Authoritative: r.AA,
			Records: records(r.Records), Authority: records(r.Authority)}, nil
	}
	a.Unknown = append(a.Unknown, q.String())
	return dnsposture.Reply{}, fmt.Errorf("zone %s has no reply for %s", a.Zone.Name, q)
}

func records(lines []string) []dnsposture.Record {
	var out []dnsposture.Record
	for _, l := range lines {
		f := strings.SplitN(l, " ", 3)
		if len(f) != 3 {
			panic("zones: record " + l)
		}
		out = append(out, dnsposture.Record{Name: f[0], Type: f[1], Data: f[2]})
	}
	return out
}

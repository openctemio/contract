package dnsposture_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/contract/dnsposture/zones"
)

func collect(t *testing.T, a dnsposture.Asker, in dnsposture.Input, o dnsposture.Options) dnsposture.Output {
	t.Helper()
	out, err := dnsposture.Collect(context.Background(), a, in, o)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func notAsked(o dnsposture.Output) []string {
	var out []string
	for _, a := range o.Answers {
		if a.State == dnsposture.StateNotAsked {
			out = append(out, a.String()+": "+a.Reason)
		}
	}
	return out
}

func incomplete(o dnsposture.Output) []string {
	var out []string
	for _, s := range o.Sets {
		if !s.Complete {
			out = append(out, string(s.Set)+": "+s.Reason)
		}
	}
	return out
}

func repeat[T any](s []T, n int) []T {
	var out []T
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return out
}

func same(a, b []string) bool { return len(a) == len(b) && (len(a) == 0 || slices.Equal(a, b)) }

// Every recorded zone: the exact questions, what was not asked and why, the
// state of each set, and an output that passes its own validation unchanged.
func TestRecordedZones(t *testing.T) {
	for _, z := range zones.All() {
		t.Run(z.Name, func(t *testing.T) {
			a := &zones.Asker{Zone: z}
			out := collect(t, a, z.Input, dnsposture.Options{})
			if !same(a.Asked, z.Asked) {
				t.Errorf("asked\n %s\nwant\n %s", strings.Join(a.Asked, "\n "), strings.Join(z.Asked, "\n "))
			}
			if got := notAsked(out); !same(got, z.NotAsked) {
				t.Errorf("not asked %v, want %v", got, z.NotAsked)
			}
			if got := incomplete(out); !same(got, z.Incomplete) {
				t.Errorf("incomplete %v, want %v", got, z.Incomplete)
			}
			if len(out.Sets) != len(z.Input.Sets) || out.ResolverValidates != z.Validates {
				t.Errorf("sets %v, validates %q", out.Sets, out.ResolverValidates)
			}
			b, err := json.Marshal(out)
			if err != nil {
				t.Fatal(err)
			}
			back, rep, err := dnsposture.Decode(z.Input, b)
			if err != nil || rep.Dropped != 0 || !reflect.DeepEqual(back, out) {
				t.Errorf("validated output differs: dropped %d, %v\n%+v\n%+v", rep.Dropped, err, back, out)
			}
		})
	}
}

// A failure is kept as a failure, with its reason, never as an empty answer.
func TestFailuresAreAnswers(t *testing.T) {
	z := zone(t, "resolver-trouble")
	out := collect(t, &zones.Asker{Zone: z}, z.Input, dnsposture.Options{})
	want := map[string]string{"a": "failed timeout", "b": "answered REFUSED", "c": "failed malformed", "d": "failed network"}
	for n, w := range want {
		a, ok := out.Find(dnsposture.Question{Name: n + ".example.com", Type: "A"})
		if got := strings.TrimSpace(fmt.Sprintf("%s %s%s", a.State, a.Reason, a.RCode)); !ok || got != w {
			t.Errorf("%s: %q, want %q", n, got, w)
		}
	}
}

func zone(t *testing.T, name string) zones.Zone {
	t.Helper()
	for _, z := range zones.All() {
		if z.Name == name {
			return z
		}
	}
	t.Fatalf("no zone %s", name)
	return zones.Zone{}
}

type askFunc func(context.Context, dnsposture.Question) (dnsposture.Reply, error)

func (f askFunc) Ask(ctx context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
	return f(ctx, q)
}

func manyNames() dnsposture.Input {
	in := dnsposture.Input{Domain: "example.com", Sets: []dnsposture.Set{dnsposture.SetEmail, dnsposture.SetDelegation, dnsposture.SetCAA}}
	for i := range dnsposture.MaxNames {
		in.Names = append(in.Names, fmt.Sprintf("h%d.example.com", i))
	}
	return in
}

// A zone that answers, but slowly, ends with its budget: what was collected
// is kept, and the sets that were cut say so.
func TestSlowZoneEndsWithTheBudget(t *testing.T) {
	slow := askFunc(func(ctx context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
		select {
		case <-ctx.Done():
			return dnsposture.Reply{}, ctx.Err()
		case <-time.After(20 * time.Millisecond):
			return dnsposture.Reply{RCode: dnsposture.RCodeNoError}, nil
		}
	})
	start := time.Now()
	out := collect(t, slow, manyNames(), dnsposture.Options{Budget: 200 * time.Millisecond})
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %s", d)
	}
	if !out.Complete(dnsposture.SetEmail) || out.Complete(dnsposture.SetDelegation) || len(out.Answers) < 4 {
		t.Fatalf("sets %+v, %d answers", out.Sets, len(out.Answers))
	}
	if got := incomplete(out); !slices.Contains(got, "delegation: time") {
		t.Fatalf("incomplete %v", got)
	}
	if _, _, err := dnsposture.Validate(manyNames(), out); err != nil {
		t.Fatal(err)
	}
}

// An Asker that ignores its context cannot hold the collection either.
func TestStuckAskerDoesNotHoldTheJob(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	stuck := askFunc(func(context.Context, dnsposture.Question) (dnsposture.Reply, error) {
		<-release
		return dnsposture.Reply{}, nil
	})
	start := time.Now()
	out := collect(t, stuck, manyNames(), dnsposture.Options{Budget: 5 * time.Second, QuestionTimeout: 10 * time.Millisecond})
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s", d)
	}
	if len(out.Answers) != dnsposture.MaxSilent {
		t.Fatalf("%d answers, want %d", len(out.Answers), dnsposture.MaxSilent)
	}
	// The e-mail set got its three questions, each of them failed; the sets
	// after it were cut.
	for _, a := range out.Answers {
		if a.State != dnsposture.StateFailed || a.Reason != dnsposture.ReasonTimeout {
			t.Fatalf("answer %+v", a)
		}
	}
	if got := incomplete(out); !slices.Equal(got, []string{"caa: silent", "delegation: silent"}) {
		t.Fatalf("incomplete %v", got)
	}
}

// The budget can be shortened, never lengthened, and a cancelled job ends.
func TestBudgetIsCapped(t *testing.T) {
	var left time.Duration
	a := askFunc(func(ctx context.Context, _ dnsposture.Question) (dnsposture.Reply, error) {
		d, _ := ctx.Deadline()
		left = max(left, time.Until(d))
		return dnsposture.Reply{RCode: dnsposture.RCodeNoError}, nil
	})
	in := dnsposture.Input{Domain: "example.com", Sets: []dnsposture.Set{dnsposture.SetPresence}}
	collect(t, a, in, dnsposture.Options{Budget: time.Hour, QuestionTimeout: time.Hour})
	if left == 0 || left > dnsposture.DefaultBudget {
		t.Fatalf("a question may take %s", left)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, err := dnsposture.Collect(ctx, a, in, dnsposture.Options{})
	if err != nil || out.Complete(dnsposture.SetPresence) {
		t.Fatalf("%+v %v", out, err)
	}
}

// Answers beyond the bounds are not cut to size: a short list would read as
// records that are not there.
func TestTooLarge(t *testing.T) {
	rec := func(n int, data string) []dnsposture.Record {
		return repeat([]dnsposture.Record{{Name: "examp1e.com", Type: "NS", Data: data}}, n)
	}
	in := dnsposture.Input{Domain: "examp1e.com", Sets: []dnsposture.Set{dnsposture.SetPresence}}
	for name, recs := range map[string][]dnsposture.Record{
		"records": rec(dnsposture.MaxRecords+1, "ns.example.net"), "data": rec(1, strings.Repeat("a", dnsposture.MaxDataLength+1)),
	} {
		out := collect(t, askFunc(func(context.Context, dnsposture.Question) (dnsposture.Reply, error) {
			return dnsposture.Reply{RCode: dnsposture.RCodeNoError, Records: recs}, nil
		}), in, dnsposture.Options{})
		if len(out.Answers) == 0 {
			t.Fatalf("%s: no answer", name)
		}
		if a := out.Answers[0]; a.State != dnsposture.StateFailed || a.Reason != dnsposture.ReasonTooLarge || len(a.Records) != 0 {
			t.Errorf("%s: %+v", name, a)
		}
	}
	big := askFunc(func(_ context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
		return dnsposture.Reply{RCode: dnsposture.RCodeNoError, Records: repeat([]dnsposture.Record{{Name: q.Name, Type: "TXT", Data: strings.Repeat("a", 8000)}}, 60)}, nil
	})
	out := collect(t, big, manyNames(), dnsposture.Options{})
	b, err := json.Marshal(out)
	if err != nil || len(b) > dnsposture.MaxOutputBytes || !slices.ContainsFunc(out.Sets, func(s dnsposture.SetStatus) bool { return s.Reason == dnsposture.StopSize }) {
		t.Fatalf("%d bytes, sets %+v, %v", len(b), out.Sets, err)
	}
}

func TestCheckInput(t *testing.T) {
	sets := []dnsposture.Set{dnsposture.SetCAA, dnsposture.SetEmail, dnsposture.SetCAA}
	got, err := dnsposture.CheckInput(dnsposture.Input{Domain: " Example.COM.", Names: []string{"B.example.com", "a.example.com", "b.example.com."}, Sets: sets})
	want := dnsposture.Input{Domain: "example.com", Names: []string{"b.example.com", "a.example.com"}, Sets: []dnsposture.Set{dnsposture.SetEmail, dnsposture.SetCAA}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
	if got, _ := dnsposture.CheckInput(dnsposture.Input{Domain: "example.com", Sets: sets}); !slices.Equal(got.Names, []string{"example.com"}) {
		t.Fatalf("names %v", got.Names)
	}
	one := []dnsposture.Set{dnsposture.SetEmail}
	dkim := []dnsposture.Set{dnsposture.SetDKIM}
	for name, in := range map[string]dnsposture.Input{
		"no domain":           {Sets: one},
		"a single label":      {Domain: "com", Sets: one},
		"an address":          {Domain: "192.0.2.1", Sets: one},
		"a wildcard":          {Domain: "*.example.com", Sets: one},
		"a URL":               {Domain: "https://example.com/", Sets: one},
		"another domain":      {Domain: "example.com", Names: []string{"example.org"}, Sets: one},
		"a look-alike suffix": {Domain: "example.com", Names: []string{"badexample.com"}, Sets: one},
		"a wildcard name":     {Domain: "example.com", Names: []string{"*.example.com"}, Sets: one},
		"too many names":      {Domain: "example.com", Names: append(manyNames().Names, "x.example.com"), Sets: one},
		"no set":              {Domain: "example.com"},
		"an unknown set":      {Domain: "example.com", Sets: []dnsposture.Set{"any"}},
		"dkim, no selector":   {Domain: "example.com", Sets: dkim},
		"selector, no dkim":   {Domain: "example.com", Sets: one, DKIMSelectors: []string{"s1"}},
		"a bad selector":      {Domain: "example.com", Sets: dkim, DKIMSelectors: []string{"s 1"}},
		"too many selectors":  {Domain: "example.com", Sets: dkim, DKIMSelectors: strings.Fields(strings.Repeat("s ", dnsposture.MaxSelectors+1))},
	} {
		if _, err := dnsposture.CheckInput(in); !errors.Is(err, dnsposture.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		asked := false
		_, err := dnsposture.Collect(context.Background(), askFunc(func(context.Context, dnsposture.Question) (dnsposture.Reply, error) {
			asked = true
			return dnsposture.Reply{}, nil
		}), in, dnsposture.Options{})
		if err == nil || asked {
			t.Errorf("%s: collected (%v, asked %v)", name, err, asked)
		}
	}
}

// A public suffix is not told apart here (the package comment says who does).
// If this ever fails, CheckInput learned to: change that comment too.
func TestPublicSuffixIsLeftToSignerAndSensor(t *testing.T) {
	for _, d := range []string{"co.uk", "com.vn"} {
		in, err := dnsposture.CheckInput(dnsposture.Input{Domain: d, Names: []string{"example." + d}, Sets: []dnsposture.Set{dnsposture.SetEmail}})
		if err != nil || in.Domain != d {
			t.Errorf("%s: %+v %v", d, in, err)
		}
	}
	if _, err := dnsposture.CheckInput(dnsposture.Input{Domain: "uk", Sets: []dnsposture.Set{dnsposture.SetEmail}}); !errors.Is(err, dnsposture.ErrInvalid) {
		t.Errorf("a single label: %v", err)
	}
}

// The platform does not trust the sensor's output: only answers the rules
// would have asked for stay, and a set that lacks one is not complete.
func TestValidate(t *testing.T) {
	z := zone(t, "lame-delegation")
	fresh := func() dnsposture.Output { return collect(t, &zones.Asker{Zone: z}, z.Input, dnsposture.Options{}) }

	foreign := fresh()
	foreign.Answers = append(foreign.Answers,
		dnsposture.Answer{Question: dnsposture.Question{Name: "victim.example.org", Type: "A"}, State: dnsposture.StateAnswered, RCode: dnsposture.RCodeNXDomain},
		foreign.Answers[0])
	out, rep, err := dnsposture.Validate(z.Input, foreign)
	if err != nil || rep.Dropped != 2 || len(out.Answers) != len(foreign.Answers)-2 || !out.Complete(dnsposture.SetDelegation) {
		t.Fatalf("foreign: dropped %d, %+v, %v", rep.Dropped, out.Sets, err)
	}

	short := fresh()
	short.Answers = short.Answers[:len(short.Answers)-1]
	out, _, err = dnsposture.Validate(z.Input, short)
	if err != nil || !slices.Equal(incomplete(out), []string{"delegation: missing"}) {
		t.Fatalf("short: %+v %v", out.Sets, err)
	}

	cut := fresh()
	cut.Sets[0] = dnsposture.SetStatus{Set: dnsposture.SetDelegation, Reason: dnsposture.StopTime}
	out, _, err = dnsposture.Validate(z.Input, cut)
	if err != nil || !slices.Equal(incomplete(out), []string{"delegation: time"}) {
		t.Fatalf("cut: %+v %v", out.Sets, err)
	}

	// A sensor that says it asked a private address, or skipped a public one.
	p := zone(t, "private-name-servers")
	lied := collect(t, &zones.Asker{Zone: p}, p.Input, dnsposture.Options{})
	for i := range lied.Answers {
		if lied.Answers[i].State == dnsposture.StateNotAsked {
			lied.Answers[i].State, lied.Answers[i].Reason, lied.Answers[i].RCode = dnsposture.StateAnswered, "", dnsposture.RCodeRefused
		}
	}
	if out, _, err = dnsposture.Validate(p.Input, lied); err != nil || !same(notAsked(out), p.NotAsked) {
		t.Fatalf("private: %v %v", notAsked(out), err)
	}

	for name, change := range map[string]func(*dnsposture.Output){
		"another domain": func(o *dnsposture.Output) { o.Domain = "example.org" },
		"no set status":  func(o *dnsposture.Output) { o.Sets = nil },
		"unknown reason": func(o *dnsposture.Output) { o.Sets[0] = dnsposture.SetStatus{Set: o.Sets[0].Set, Reason: "tired"} },
		"unknown state":  func(o *dnsposture.Output) { o.Answers[0].State = "maybe" },
		"unknown rcode":  func(o *dnsposture.Output) { o.Answers[0].RCode = "no error\n" },
		"too many":       func(o *dnsposture.Output) { o.Answers = repeat(o.Answers[:1], dnsposture.MaxAnswers+1) },
	} {
		o := fresh()
		change(&o)
		if _, _, err := dnsposture.Validate(z.Input, o); !errors.Is(err, dnsposture.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := dnsposture.Decode(z.Input, make([]byte, dnsposture.MaxOutputBytes+1)); !errors.Is(err, dnsposture.ErrInvalid) {
		t.Errorf("large: %v", err)
	}
	if _, _, err := dnsposture.Decode(z.Input, []byte(`{"domain":"example.com"}{}`)); !errors.Is(err, dnsposture.ErrInvalid) {
		t.Errorf("trailing data: %v", err)
	}
}

func TestEscapeText(t *testing.T) {
	const raw = "v=x \\ \"q\"\n\x00\xc3\xa9\xff"
	esc := dnsposture.EscapeText(raw)
	if esc != `v=x \\ "q"\010\000\195\169\255` || dnsposture.UnescapeText(esc) != raw {
		t.Fatalf("%q -> %q", esc, dnsposture.UnescapeText(esc))
	}
}

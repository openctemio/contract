package dnsposture

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/contract/addrscope"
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

// Asker asks one DNS question over the network. It should end with its
// context; the collection does not wait longer. An implementation that dials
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

// How far an answer is followed.
const (
	maxSPFFollow     = 20
	maxAncestors     = 5
	maxParentServers = 3
	maxNameServers   = 8
	maxServerAddrs   = 4
)

// CheckInput validates an input and returns its canonical form: names in
// lower case without a trailing dot, each once, Domain when there are none;
// sets in the order they are collected.
func CheckInput(in Input) (Input, error) {
	out := Input{Domain: normalize(in.Domain)}
	if _, err := netip.ParseAddr(out.Domain); err == nil || !isHost(out.Domain) || !strings.Contains(out.Domain, ".") {
		return Input{}, invalid("domain %q is not a host name with at least two labels", clip(in.Domain))
	}
	if len(in.Names) > MaxNames {
		return Input{}, invalid("%d names, at most %d", len(in.Names), MaxNames)
	}
	for _, raw := range in.Names {
		n := normalize(raw)
		if !isHost(n) || !under(n, out.Domain) {
			return Input{}, invalid("name %q is not %s or a name below it", clip(raw), out.Domain)
		}
		if !slices.Contains(out.Names, n) {
			out.Names = append(out.Names, n)
		}
	}
	if len(out.Names) == 0 {
		out.Names = []string{out.Domain}
	}
	for _, s := range in.Sets {
		if !slices.Contains(Sets(), s) {
			return Input{}, invalid("unknown set %q", clip(string(s)))
		}
	}
	for _, s := range Sets() {
		if slices.Contains(in.Sets, s) {
			out.Sets = append(out.Sets, s)
		}
	}
	if len(out.Sets) == 0 {
		return Input{}, invalid("no set")
	}
	if len(in.DKIMSelectors) > MaxSelectors {
		return Input{}, invalid("%d selectors, at most %d", len(in.DKIMSelectors), MaxSelectors)
	}
	for _, raw := range in.DKIMSelectors {
		s := normalize(raw)
		if !isHost(selectorName(s, out.Domain)) {
			return Input{}, invalid("selector %q is not a DNS label", clip(raw))
		}
		if !slices.Contains(out.DKIMSelectors, s) {
			out.DKIMSelectors = append(out.DKIMSelectors, s)
		}
	}
	if slices.Contains(out.Sets, SetDKIM) != (len(out.DKIMSelectors) > 0) {
		return Input{}, invalid("set dkim and its selectors go together")
	}
	return out, nil
}

func selectorName(selector, domain string) string { return selector + "._domainkey." + domain }

// Collect asks the questions of the input's sets and returns every answer.
// The error is only ever an invalid input: what the network did is in the
// output. It returns within the budget even when the Asker does not.
func Collect(ctx context.Context, asker Asker, in Input, o Options) (Output, error) {
	in, err := CheckInput(in)
	if err != nil {
		return Output{}, err
	}
	budget, question := o.Budget, o.QuestionTimeout
	if budget <= 0 || budget > DefaultBudget {
		budget = DefaultBudget
	}
	if question <= 0 {
		question = DefaultQuestionTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	c := &collector{ctx: ctx, asker: asker, timeout: question, in: in, seen: map[Question]Answer{}, silentServer: map[string]bool{},
		out: Output{Domain: in.Domain, Sets: []SetStatus{}, Answers: []Answer{}}}
	run := map[Set]func(){SetEmail: c.email, SetDNSSEC: c.dnssec, SetPresence: c.presence, SetCAA: c.caa, SetDelegation: c.delegation, SetDKIM: c.dkim}
	for _, s := range in.Sets {
		if c.stop == "" {
			run[s]()
		}
		c.out.Sets = append(c.out.Sets, SetStatus{Set: s, Complete: c.stop == "", Reason: c.stop})
	}
	return c.out, nil
}

type collector struct {
	ctx     context.Context
	asker   Asker
	timeout time.Duration
	in      Input
	out     Output
	seen    map[Question]Answer
	size    int
	// silent counts the questions in a row the resolver left unanswered.
	silent       int
	silentServer map[string]bool
	// stop is why the collection ended early; nothing is asked after it.
	stop string
}

// errMissing: a replayed output has no answer to the question (Validate).
var errMissing = errors.New("dnsposture: no such answer")

// ask returns the answer to q, asking at most once per job.
func (c *collector) ask(q Question) Answer {
	if a, ok := c.seen[q]; ok {
		return a
	}
	if c.stop != "" {
		return Answer{}
	}
	a := Answer{Question: q}
	if q.Server != "" {
		if addr, err := netip.ParseAddr(q.Server); err != nil || addrscope.IsInternal(addr) {
			a.State, a.Reason = StateNotAsked, ReasonPrivateAddress
			return c.keep(a)
		}
		if c.silentServer[q.Server] {
			a.State, a.Reason = StateNotAsked, ReasonServerSilent
			return c.keep(a)
		}
	}
	rep, err := c.wait(q)
	if c.ctx.Err() != nil {
		c.stop = StopTime // an answer that came too late says nothing certain
		return Answer{}
	}
	switch {
	case errors.Is(err, errMissing):
		c.stop = StopMissing
		return Answer{}
	case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		a.State, a.Reason = StateFailed, ReasonTimeout
	case errors.Is(err, ErrMalformed):
		a.State, a.Reason = StateFailed, ReasonMalformed
	case errors.Is(err, errTooLarge):
		a.State, a.Reason = StateFailed, ReasonTooLarge
	case err != nil:
		a.State, a.Reason = StateFailed, ReasonNetwork
	default:
		a.fill(rep)
	}
	unanswered := a.Reason == ReasonTimeout || a.Reason == ReasonNetwork
	switch {
	case q.Server != "":
		c.silentServer[q.Server] = unanswered
	case unanswered:
		c.silent++
	default:
		c.silent = 0
	}
	a = c.keep(a)
	if c.silent >= MaxSilent {
		c.stop = StopSilent
	}
	return a
}

// wait asks and returns when the question's time is up, whatever the Asker
// does: a stuck one costs a goroutine, never the job.
func (c *collector) wait(q Question) (Reply, error) {
	ctx, cancel := context.WithTimeout(c.ctx, c.timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return Reply{}, err
	}
	type result struct {
		rep Reply
		err error
	}
	ch := make(chan result, 1)
	go func() {
		rep, err := c.asker.Ask(ctx, q)
		ch <- result{rep, err}
	}()
	select {
	case r := <-ch:
		return r.rep, r.err
	case <-ctx.Done():
		return Reply{}, ErrTimeout
	}
}

// keep stores an answer, unless the output is full.
func (c *collector) keep(a Answer) Answer {
	b, err := json.Marshal(a)
	// 4 KiB are left for everything that is not an answer.
	if err != nil || len(c.out.Answers) >= MaxAnswers || c.size+len(b)+1 > MaxOutputBytes-4<<10 {
		c.stop = StopSize
		return Answer{}
	}
	c.size += len(b) + 1
	c.seen[a.Question] = a
	c.out.Answers = append(c.out.Answers, a)
	return a
}

// fill takes a response, or marks it unusable.
func (a *Answer) fill(r Reply) {
	switch {
	case !isRCode(r.RCode) || !readable(r.Records) || !readable(r.Authority):
		a.State, a.Reason = StateFailed, ReasonMalformed
	case tooLarge(r.Records) || tooLarge(r.Authority):
		a.State, a.Reason = StateFailed, ReasonTooLarge
	default:
		a.State, a.RCode = StateAnswered, r.RCode
		a.AuthenticatedData, a.Authoritative = r.AuthenticatedData, r.Authoritative
		a.Records, a.Authority = r.Records, r.Authority
	}
}

func (a Answer) ok() bool { return a.State == StateAnswered && a.RCode == RCodeNoError }

// data returns the data of the records of a type, of one owner when name is
// not empty, each once.
func data(recs []Record, typ, name string) []string {
	var out []string
	for _, r := range recs {
		if r.Type == typ && (name == "" || r.Name == name) && !slices.Contains(out, r.Data) {
			out = append(out, r.Data)
		}
	}
	return out
}

func (c *collector) resolve(typ, name string) Answer { return c.ask(Question{Name: name, Type: typ}) }

// email asks what the e-mail checks read: the records of RFC 7208 (SPF, with
// what it includes), RFC 9989 (DMARC), RFC 8461 and RFC 8460.
func (c *collector) email() {
	mx := c.resolve("MX", c.in.Domain)
	root := c.resolve("TXT", c.in.Domain)
	if spf := spfRecords(root); len(spf) == 1 {
		c.followSPF(spf[0], map[string]bool{c.in.Domain: true}, new(int))
	}
	c.resolve("TXT", "_dmarc."+c.in.Domain)
	for _, d := range data(mx.Records, "MX", "") {
		if _, host, ok := strings.Cut(d, " "); ok && host != "." { // "0 ." receives no mail
			c.resolve("TXT", "_mta-sts."+c.in.Domain)
			c.resolve("TXT", "_smtp._tls."+c.in.Domain)
			return
		}
	}
}

func spfRecords(a Answer) []string {
	var out []string
	for _, d := range data(a.Records, "TXT", "") {
		if f := strings.Fields(strings.ToLower(UnescapeText(d))); len(f) > 0 && f[0] == "v=spf1" {
			out = append(out, strings.Join(f, " "))
		}
	}
	return out
}

// followSPF fetches the records an SPF record includes or redirects to.
// Names with macros depend on the mail and are left alone.
func (c *collector) followSPF(record string, seen map[string]bool, fetched *int) {
	for _, term := range strings.Fields(record)[1:] {
		term = strings.TrimLeft(term, "+-~?")
		next, ok := strings.CutPrefix(term, "include:")
		if !ok {
			next, ok = strings.CutPrefix(term, "redirect=")
		}
		next = strings.TrimSuffix(next, ".")
		if !ok || !isHost(next) || seen[next] || *fetched >= maxSPFFollow {
			continue
		}
		seen[next] = true
		*fetched++
		if spf := spfRecords(c.resolve("TXT", next)); len(spf) == 1 {
			c.followSPF(spf[0], seen, fetched)
		}
	}
}

// dnssec asks for the chain of the domain. A question that fails while the
// resolver validates is asked again without validation: an answer then shows
// that the chain is broken, not the zone.
func (c *collector) dnssec() {
	c.out.ResolverValidates = ValidatesUnknown
	if root := c.ask(Question{Name: ".", Type: "SOA", DNSSEC: true}); root.ok() {
		c.out.ResolverValidates = ValidatesNo
		if root.AuthenticatedData {
			c.out.ResolverValidates = ValidatesYes
		}
	}
	for _, typ := range []string{"DS", "DNSKEY", "SOA"} {
		q := Question{Name: c.in.Domain, Type: typ, DNSSEC: true}
		if a := c.ask(q); a.RCode == RCodeServFail {
			q.CheckingDisabled = true
			c.ask(q)
		}
	}
}

func (c *collector) presence() {
	for _, n := range c.in.Names {
		if a := c.resolve("NS", n); a.RCode == RCodeNXDomain {
			continue
		}
		if a := c.resolve("A", n); len(data(a.Records, "A", "")) == 0 {
			c.resolve("AAAA", n)
		}
		c.resolve("MX", n)
	}
}

// caa climbs from each name to the domain until it finds CAA records
// (RFC 8659 section 3). A failure ends the climb: the name may have its own.
func (c *collector) caa() {
	for _, n := range c.in.Names {
		for name := n; under(name, c.in.Domain); _, name, _ = strings.Cut(name, ".") {
			a := c.resolve("CAA", name)
			if len(data(a.Records, "CAA", "")) > 0 || a.State != StateAnswered || (a.RCode != RCodeNoError && a.RCode != RCodeNXDomain) {
				break
			}
		}
	}
}

func (c *collector) dkim() {
	// A zone that answers every name with one text answers this one too.
	c.resolve("TXT", selectorName("openctem-no-such-selector", c.in.Domain))
	for _, s := range c.in.DKIMSelectors {
		c.resolve("TXT", selectorName(s, c.in.Domain))
	}
}

func (c *collector) delegation() {
	for _, n := range c.in.Names {
		a := c.resolve("A", n)
		if a.State != StateAnswered {
			continue
		}
		alias := ""
		if chain := data(a.Records, "CNAME", ""); len(chain) > 0 {
			alias = chain[len(chain)-1]
		}
		switch {
		case alias != "" && a.RCode == RCodeNXDomain:
			c.ancestors(alias)
		case alias != "":
			// It resolves, or its target fails: the name has no delegation.
		case a.RCode == RCodeServFail:
			c.lame(n)
		case a.RCode == RCodeNoError || a.RCode == RCodeNXDomain:
			c.nameServers(n)
		}
	}
}

// ancestors asks whether the domains above host exist, from the top, so the
// reader sees whether the registrable one does without a public suffix list
// here. Below a name that does not exist nothing does (RFC 8020).
func (c *collector) ancestors(host string) {
	labels := strings.Split(host, ".")
	if !isHost(host) || len(labels) < 2 {
		return
	}
	for i := 2; i <= min(len(labels), maxAncestors+1); i++ {
		if a := c.resolve("NS", strings.Join(labels[len(labels)-i:], ".")); a.State != StateAnswered || a.RCode == RCodeNXDomain {
			return
		}
	}
}

// hosts returns the host names among values, sorted, at most n.
func hosts(values []string, n int) []string {
	out := slices.DeleteFunc(values, func(s string) bool { return !isHost(s) })
	slices.Sort(out)
	return out[:min(len(out), n)]
}

// nameServers looks at the name servers a name is delegated to.
func (c *collector) nameServers(name string) {
	servers := hosts(data(c.resolve("NS", name).Records, "NS", name), maxNameServers)
	missing := 0
	for _, s := range servers {
		if c.resolve("A", s).RCode == RCodeNXDomain {
			missing++
		}
	}
	if missing == len(servers) {
		for _, s := range servers {
			c.ancestors(s)
		}
	}
}

// addresses resolves a name server.
func (c *collector) addresses(host string) []string {
	addrs := data(c.resolve("A", host).Records, "A", "")
	return addrs[:min(len(addrs), maxServerAddrs)]
}

// lame looks for a delegation nobody answers for. The resolver only says
// SERVFAIL there, so the parent zone's name servers are asked for the
// referral, and each delegated name server whether it serves the zone.
func (c *collector) lame(name string) {
	for _, child := range c.referral(name) {
		for _, addr := range c.addresses(child) {
			if a := c.ask(Question{Name: name, Type: "SOA", Server: addr}); a.Authoritative && (a.RCode == RCodeNoError || a.RCode == RCodeNXDomain) {
				break
			}
		}
	}
}

// referral returns the name servers the parent zone delegates name to. The
// parent is the job's domain or below it, so a registry is never asked.
func (c *collector) referral(name string) []string {
	var parent []string
	for zone := name; zone != c.in.Domain && len(parent) == 0; {
		_, zone, _ = strings.Cut(zone, ".")
		parent = hosts(data(c.resolve("NS", zone).Records, "NS", zone), maxNameServers)
	}
	asked := 0
	for _, ns := range parent {
		for _, addr := range c.addresses(ns) {
			if asked == maxParentServers {
				return nil
			}
			asked++
			a := c.ask(Question{Name: name, Type: "NS", Server: addr})
			if !a.ok() {
				continue
			}
			if a.Authoritative && len(data(a.Records, "NS", "")) > 0 {
				return nil // the parent serves the name itself
			}
			return hosts(data(a.Authority, "NS", name), maxNameServers)
		}
	}
	return nil
}

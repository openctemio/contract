// Package dnsposture is the contract of capability check.dns_posture@1: the
// DNS facts behind an organization's DNS checks, collected for one
// registrable domain and the names under it.
//
// The act is passive (tier 0): questions to a recursive resolver, and, for a
// delegation the resolver cannot follow, questions about the organization's
// own name to the public name servers of its zone. No packet reaches the
// domain's hosts.
//
// The collector reports raw answers and never judges. It is pure code: it has
// no network access and asks through the Asker it is given, so a sensor and a
// platform that asks its own resolver collect the same facts by the same
// rules (Collect), and the platform checks a sensor's answer by replaying
// those rules over it (Validate).
//
// What bounds it, whatever is asked:
//
//   - names are the job's domain or below it. The only other names are ones an
//     answer led to: an alias target, a name server, an SPF include;
//   - a name server address that is private or reserved (addrscope) is
//     reported as such and never asked;
//   - the collection ends within its time budget, also when a zone answers
//     slowly, never, or an Asker ignores its context;
//   - a failed question is reported as failed, never as "no record", and a set
//     that was not finished says so: nothing may be concluded from it.
//
// What it cannot check: this module has no dependencies, so no public suffix
// list. A public suffix such as "co.uk" looks like any domain of two labels
// and CheckInput accepts it. Refusing one is a duty of both sides that have
// the list: the signer before it signs a job, and the sensor before it asks
// the first question.
//
// Stability: v1. The questions a set asks are part of v1: more questions mean
// a new set, or an answer that is optional to its reader.
package dnsposture

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Capability is the capability a sensor reports when it collects DNS posture.
const Capability = "check.dns_posture@1"

// Tool is the name of the built-in tool that implements the capability.
const Tool = "dnsposture"

// Set is a group of facts one check needs.
type Set string

// Sets.
const (
	// SetEmail: MX, SPF with what it includes, DMARC, MTA-STS and TLS-RPT
	// records of the domain.
	SetEmail Set = "email"
	// SetDNSSEC: DS, DNSKEY and SOA of the domain with their signatures, and
	// whether the resolver validates.
	SetDNSSEC Set = "dnssec"
	// SetPresence: whether each name exists, with its name servers, an
	// address and its mail servers.
	SetPresence Set = "presence"
	// SetCAA: the CAA records that apply to each name.
	SetCAA Set = "caa"
	// SetDelegation: where each name points, and whether its alias target
	// and its name servers exist and answer.
	SetDelegation Set = "delegation"
	// SetDKIM: the keys of the given selectors of the domain.
	SetDKIM Set = "dkim"
)

// Sets returns every set in the order they are collected: a few questions
// about the domain first, so a slow zone costs the long sets, not all.
func Sets() []Set {
	return []Set{SetEmail, SetDNSSEC, SetPresence, SetCAA, SetDelegation, SetDKIM}
}

// Bounds.
const (
	// MaxNames is the most names of one job.
	MaxNames = 50
	// MaxSelectors is the most DKIM selectors of one job.
	MaxSelectors = 75
	// MaxNameLength is the longest host name.
	MaxNameLength = 253
	// MaxAnswers is the most answers of one output.
	MaxAnswers = 4000
	// MaxRecords is the most records of one answer section.
	MaxRecords = 64
	// MaxDataLength is the longest record data.
	MaxDataLength = 8192
	// MaxOutputBytes is the most bytes of an encoded output (JSON).
	MaxOutputBytes = 2 << 20
	// DefaultBudget is how long one collection takes at most. It leaves a
	// lookup job (100 s) time to report.
	DefaultBudget = 80 * time.Second
	// DefaultQuestionTimeout bounds one question.
	DefaultQuestionTimeout = 5 * time.Second
	// MaxSilent is how many questions in a row the resolver may leave
	// unanswered before the collection stops.
	MaxSilent = 5
)

// Input is what one job asks.
type Input struct {
	// Domain is the registrable domain, never a public suffix: the signer
	// and the sensor each refuse one (see the package comment).
	Domain string `json:"domain"`
	// Names are the names to look at, each Domain or below it; empty means
	// Domain itself. The sets email, dnssec and dkim look at Domain only.
	Names []string `json:"names,omitempty"`
	Sets  []Set    `json:"sets"`
	// DKIMSelectors are the selectors of set dkim.
	DKIMSelectors []string `json:"dkim_selectors,omitempty"`
}

// Question is one DNS question.
type Question struct {
	// Name is a host name in lower case without a trailing dot; "." is the
	// root.
	Name string `json:"name"`
	// Type is the record type in capitals ("TXT").
	Type string `json:"type"`
	// Server is the address of the name server asked directly, without
	// recursion; empty means the recursive resolver.
	Server string `json:"server,omitempty"`
	// CheckingDisabled asks the resolver not to validate (CD bit).
	CheckingDisabled bool `json:"checking_disabled,omitempty"`
	// DNSSEC asks for signatures with the records (DO bit).
	DNSSEC bool `json:"dnssec,omitempty"`
}

// String is "TYPE name", with "@server", "+cd" and "+dnssec" when set.
func (q Question) String() string {
	s := q.Type + " " + q.Name
	if q.Server != "" {
		s += " @" + q.Server
	}
	if q.CheckingDisabled {
		s += " +cd"
	}
	if q.DNSSEC {
		s += " +dnssec"
	}
	return s
}

// Record is one resource record.
type Record struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Data is the record data in presentation format (RFC 1035 section 5.1):
	// host names in lower case without a trailing dot ("10 mx.example.com").
	// A TXT record's strings are joined, unquoted and escaped (EscapeText).
	Data string `json:"data"`
}

// Response codes the rules read.
const (
	RCodeNoError  = "NOERROR"
	RCodeNXDomain = "NXDOMAIN"
	RCodeServFail = "SERVFAIL"
	RCodeRefused  = "REFUSED"
)

// State says what became of a question.
type State string

// States.
const (
	// StateAnswered: a response came, whatever its code.
	StateAnswered State = "answered"
	// StateFailed: asked, no usable response.
	StateFailed State = "failed"
	// StateNotAsked: the rules do not allow or no longer need the question.
	StateNotAsked State = "not_asked"
)

// Reasons of a failed or not asked question.
const (
	ReasonTimeout   = "timeout"
	ReasonNetwork   = "network"
	ReasonMalformed = "malformed"
	// ReasonTooLarge: more or longer records than the bounds; none is kept.
	ReasonTooLarge = "too_large"
	// ReasonPrivateAddress: the name server's address is private or reserved.
	ReasonPrivateAddress = "private_address"
	// ReasonServerSilent: this name server already left a question
	// unanswered in this job.
	ReasonServerSilent = "server_silent"
)

// Answer is one question and what came back.
type Answer struct {
	Question
	State  State  `json:"state"`
	Reason string `json:"reason,omitempty"`
	// RCode is the response code by name; codes without a name here are
	// "RCODE<n>".
	RCode string `json:"rcode,omitempty"`
	// AuthenticatedData: the resolver says it validated the answer (AD bit).
	AuthenticatedData bool `json:"authenticated_data,omitempty"`
	// Authoritative: the server answers for the zone (AA bit).
	Authoritative bool     `json:"authoritative,omitempty"`
	Records       []Record `json:"records,omitempty"`
	Authority     []Record `json:"authority,omitempty"`
}

// Validates says whether the resolver validates DNSSEC.
type Validates string

// Values of Validates.
const (
	ValidatesYes     Validates = "yes"
	ValidatesNo      Validates = "no"
	ValidatesUnknown Validates = "unknown"
)

// Reasons a set is incomplete.
const (
	// StopTime: the time budget ran out.
	StopTime = "time"
	// StopSilent: the resolver left MaxSilent questions in a row unanswered.
	StopSilent = "silent"
	// StopSize: the output reached MaxAnswers or MaxOutputBytes.
	StopSize = "size"
	// StopMissing: an answer the rules need is not in the output (Validate).
	StopMissing = "missing"
)

// SetStatus says whether every question of a set was dealt with. Single
// questions of a complete set can still have failed. Nothing may be concluded
// from a set that is not complete.
type SetStatus struct {
	Set      Set    `json:"set"`
	Complete bool   `json:"complete"`
	Reason   string `json:"reason,omitempty"`
}

// Output is the answer of one job.
type Output struct {
	Domain            string      `json:"domain"`
	ResolverValidates Validates   `json:"resolver_validates,omitempty"`
	Sets              []SetStatus `json:"sets"`
	Answers           []Answer    `json:"answers"`
}

// Complete reports whether the set was collected completely.
func (o Output) Complete(s Set) bool {
	return slices.ContainsFunc(o.Sets, func(st SetStatus) bool { return st.Set == s && st.Complete })
}

// Find returns the answer to q.
func (o Output) Find(q Question) (Answer, bool) {
	for _, a := range o.Answers {
		if a.Question == q {
			return a, true
		}
	}
	return Answer{}, false
}

// ErrInvalid marks an input or an output that breaks the contract as a whole.
var ErrInvalid = errors.New("dnsposture: invalid")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// isHost: dot-separated labels of a-z, 0-9, '-' and '_', at most
// MaxNameLength bytes. DNS names used for mail have labels with '_'.
func isHost(s string) bool {
	if s == "" || len(s) > MaxNameLength {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

func normalize(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func under(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

package v2

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"go4.org/netipx"
	"tailscale.com/types/views"
	"tailscale.com/util/cmpver"
)

// Device posture: named lists of assertions about a node's attributes that
// an ACL, grant or SSH rule can require of its source devices with
// srcPosture, or that defaultSrcPosture requires of every rule without one.
//
// Posture narrows sources, it never widens them: a tailnet node that meets
// none of a rule's postures is left out of the rule's sources. Addresses
// that are not a tailnet node, such as the devices behind a subnet router,
// keep matching on their IP, as in Tailscale.

const postureNamePrefix = "posture:"

var (
	ErrPostureName = errors.New(
		`posture name must start with "posture:" and have a name after it`,
	)
	ErrPostureUndefined   = errors.New("posture not defined in policy")
	ErrPostureEmpty       = errors.New("posture must have at least one assertion")
	ErrPostureOnFailure   = errors.New("posture onFailure is not supported")
	ErrPostureSyntax      = errors.New("invalid posture assertion")
	ErrPostureAttribute   = errors.New("unknown posture attribute")
	ErrPostureUnsupported = errors.New(
		"posture attribute is not supported by headscale",
	)
	ErrPostureOperator = errors.New("operator not valid for posture attribute")
	ErrPostureValue    = errors.New("invalid value for posture attribute")
)

// What a posture assertion's syntax or value is wrong in, under
// [ErrPostureSyntax] and [ErrPostureValue].
var (
	errPostureShape      = errors.New("want <attribute> <operator> <value>")
	errPostureUnknownOp  = errors.New("unknown operator")
	errPostureTakesNone  = errors.New("operator takes no value")
	errPostureTrailing   = errors.New("unexpected text after value")
	errPostureWantList   = errors.New("want a list such as ['a', 'b']")
	errPostureEmptyList  = errors.New("list must not be empty")
	errPostureListSep    = errors.New("want , or ] in list")
	errPostureNoValue    = errors.New("missing value")
	errPostureUnclosed   = errors.New("unterminated string")
	errPostureNotBool    = errors.New("not true or false")
	errPostureNotIP      = errors.New("not an IP address or prefix")
	errPostureNoVersion  = errors.New("empty version")
	errPostureNotNumber  = errors.New("not an integer")
	errPostureNotInRange = errors.New("not a value the attribute takes")
)

// PostureName names a posture, as "posture:<name>".
type PostureName string

func (n PostureName) Validate() error {
	name, ok := strings.CutPrefix(string(n), postureNamePrefix)
	if !ok || name == "" {
		return fmt.Errorf("%w: %q", ErrPostureName, string(n))
	}

	return nil
}

// Postures maps each posture name to its assertions.
type Postures map[PostureName]Posture

// Posture is a list of assertions a node meets when it meets all of them.
type Posture struct {
	Assertions []PostureAssertion
}

// UnmarshalJSON reads a posture in either form Tailscale accepts: a list of
// assertions, or an object holding them under "assertions".
func (p *Posture) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '[' {
		return json.Unmarshal(b, &p.Assertions, policyJSONOpts...)
	}

	var obj struct {
		Assertions []PostureAssertion `json:"assertions"`
		OnFailure  jsontext.Value     `json:"onFailure,omitzero"`
	}

	err := json.Unmarshal(b, &obj, policyJSONOpts...)
	if err != nil {
		return err
	}

	if len(obj.OnFailure) > 0 {
		return ErrPostureOnFailure
	}

	p.Assertions = obj.Assertions

	return nil
}

// MarshalJSON writes the posture as its list of assertions.
func (p Posture) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.Assertions)
}

// postureOp is an assertion operator.
type postureOp string

const (
	opEq     postureOp = "=="
	opNe     postureOp = "!="
	opLt     postureOp = "<"
	opLe     postureOp = "<="
	opGt     postureOp = ">"
	opGe     postureOp = ">="
	opIn     postureOp = "IN"
	opNotIn  postureOp = "NOT IN"
	opIsSet  postureOp = "IS SET"
	opNotSet postureOp = "NOT SET"
)

// postureOps lists the operators in the order the parser tries them: a
// longer operator before any operator it starts with.
var postureOps = []postureOp{
	opNotIn, opNotSet, opIsSet, opIn, opEq, opNe, opLe, opGe, opLt, opGt,
}

// PostureAssertion is one "<attribute> <operator> [value]" assertion.
type PostureAssertion struct {
	raw    string
	attr   string
	op     postureOp
	values []string
}

func (a *PostureAssertion) UnmarshalJSON(b []byte) error {
	var s string

	err := json.Unmarshal(b, &s, policyJSONOpts...)
	if err != nil {
		return err
	}

	parsed, err := parsePostureAssertion(s)
	if err != nil {
		return err
	}

	*a = parsed

	return nil
}

func (a PostureAssertion) MarshalJSON() ([]byte, error) {
	return json.Marshal(a.raw)
}

func (a PostureAssertion) String() string {
	return a.raw
}

// parsePostureAssertion parses the syntax of an assertion; [postureAttribute.validate]
// checks it against the attribute.
func parsePostureAssertion(s string) (PostureAssertion, error) {
	fail := func(why error) (PostureAssertion, error) {
		return PostureAssertion{}, fmt.Errorf("%w %q: %w", ErrPostureSyntax, s, why)
	}

	rest := strings.TrimSpace(s)

	attrEnd := strings.IndexFunc(rest, func(r rune) bool {
		return r == ' ' || r == '\t' || strings.ContainsRune("=!<>", r)
	})
	if attrEnd <= 0 {
		return fail(errPostureShape)
	}

	a := PostureAssertion{raw: s, attr: rest[:attrEnd]}
	rest = strings.TrimSpace(rest[attrEnd:])

	for _, op := range postureOps {
		if len(rest) < len(op) || !strings.EqualFold(rest[:len(op)], string(op)) {
			continue
		}

		after := rest[len(op):]

		// A word operator must end at a word boundary: "INx" is not "IN".
		if isWordOp(op) && after != "" && !strings.ContainsAny(after[:1], " \t[") {
			continue
		}

		a.op = op
		rest = strings.TrimSpace(after)

		break
	}

	if a.op == "" {
		return fail(errPostureUnknownOp)
	}

	if a.op.takesNoValue() {
		if rest != "" {
			return fail(fmt.Errorf("%s: %w", a.op, errPostureTakesNone))
		}

		return a, nil
	}

	if a.op.takesList() {
		values, err := parsePostureList(rest)
		if err != nil {
			return fail(err)
		}

		a.values = values

		return a, nil
	}

	value, tail, err := parsePostureLiteral(rest)
	if err != nil {
		return fail(err)
	}

	if strings.TrimSpace(tail) != "" {
		return fail(errPostureTrailing)
	}

	a.values = []string{value}

	return a, nil
}

func isWordOp(op postureOp) bool {
	return op[0] >= 'A' && op[0] <= 'Z'
}

// takesNoValue reports whether the operator tests only that a value is set.
func (op postureOp) takesNoValue() bool {
	return op == opIsSet || op == opNotSet
}

// takesList reports whether the operator takes a list of values.
func (op postureOp) takesList() bool {
	return op == opIn || op == opNotIn
}

// orders reports whether the operator orders values.
func (op postureOp) orders() bool {
	return op == opLt || op == opLe || op == opGt || op == opGe
}

// parsePostureList parses "['a', 'b']".
func parsePostureList(s string) ([]string, error) {
	inner, ok := strings.CutPrefix(s, "[")
	if !ok {
		return nil, errPostureWantList
	}

	var values []string

	rest := strings.TrimSpace(inner)
	for {
		if tail, ok := strings.CutPrefix(rest, "]"); ok && len(values) == 0 {
			if strings.TrimSpace(tail) != "" {
				return nil, errPostureTrailing
			}

			return nil, errPostureEmptyList
		}

		value, tail, err := parsePostureLiteral(rest)
		if err != nil {
			return nil, err
		}

		values = append(values, value)
		rest = strings.TrimSpace(tail)

		if tail, ok := strings.CutPrefix(rest, ","); ok {
			rest = strings.TrimSpace(tail)
			continue
		}

		tail, ok := strings.CutPrefix(rest, "]")
		if !ok {
			return nil, errPostureListSep
		}

		if strings.TrimSpace(tail) != "" {
			return nil, errPostureTrailing
		}

		return values, nil
	}
}

// parsePostureLiteral parses one value from the start of s: a string in
// single or double quotes, or a bare word such as true or 1.2.
func parsePostureLiteral(s string) (string, string, error) {
	if s == "" {
		return "", "", errPostureNoValue
	}

	if q := s[0]; q == '\'' || q == '"' {
		end := strings.IndexByte(s[1:], q)
		if end < 0 {
			return "", "", errPostureUnclosed
		}

		return s[1 : end+1], s[end+2:], nil
	}

	end := strings.IndexAny(s, " \t,]")
	if end < 0 {
		end = len(s)
	}

	if end == 0 {
		return "", "", errPostureNoValue
	}

	return s[:end], s[end:], nil
}

// postureKind is how an attribute's values compare.
type postureKind int

const (
	kindString postureKind = iota
	kindVersion
	kindBool
	kindIP
	// kindCustom is a custom: attribute an administrator set: a string,
	// an integer or a boolean.
	kindCustom
)

// postureAttribute is a node attribute an assertion can test.
type postureAttribute struct {
	kind postureKind

	// enum, if set, lists the values the attribute can take; values are
	// compared case-insensitively.
	enum []string

	// get returns the node's value, or false when the node has none.
	get func(node types.NodeView) (string, bool)
}

var postureAttributes = map[string]postureAttribute{
	"node:os": {
		kind: kindString,
		enum: []string{
			"macos", "windows", "linux", "ios", "android",
			"freebsd", "openbsd", "illumos", "js",
		},
		get: func(node types.NodeView) (string, bool) {
			hi := node.Hostinfo()
			if !hi.Valid() || hi.OS() == "" {
				return "", false
			}

			return strings.ToLower(hi.OS()), true
		},
	},
	"node:osVersion": {
		kind: kindVersion,
		get: func(node types.NodeView) (string, bool) {
			hi := node.Hostinfo()
			if !hi.Valid() || hi.OSVersion() == "" {
				return "", false
			}

			return hi.OSVersion(), true
		},
	},
	"node:tsVersion": {
		kind: kindVersion,
		get:  nodeTailscaleVersion,
	},
	"node:tsReleaseTrack": {
		kind: kindString,
		enum: []string{"stable", "unstable"},
		get: func(node types.NodeView) (string, bool) {
			v, ok := nodeTailscaleVersion(node)
			if !ok {
				return "", false
			}

			return releaseTrack(v)
		},
	},
	"node:tsAutoUpdate": {
		kind: kindBool,
		get: func(node types.NodeView) (string, bool) {
			hi := node.Hostinfo()
			if !hi.Valid() {
				return "", false
			}

			// The client sets AllowsUpdate when it applies updates on
			// its own, which is what the attribute reports.
			return strconv.FormatBool(hi.AllowsUpdate()), true
		},
	},
	"node:tsStateEncrypted": {
		kind: kindBool,
		get: func(node types.NodeView) (string, bool) {
			hi := node.Hostinfo()
			if !hi.Valid() {
				return "", false
			}

			encrypted, ok := hi.StateEncrypted().Get()
			if !ok {
				return "", false
			}

			return strconv.FormatBool(encrypted), true
		},
	},
	"ip:publicAddress": {
		kind: kindIP,
		get: func(node types.NodeView) (string, bool) {
			addr, ok := node.LastControlAddress().GetOk()
			if !ok {
				return "", false
			}

			return addr.String(), true
		},
	},
}

// lookupPostureAttribute returns the attribute name names: a built-in
// one, or a custom: one an administrator sets through the API.
func lookupPostureAttribute(name string) (postureAttribute, bool) {
	if attr, ok := postureAttributes[name]; ok {
		return attr, true
	}

	if !strings.HasPrefix(name, types.CustomPostureNamespace) ||
		types.ValidatePostureKey(name) != nil {
		return postureAttribute{}, false
	}

	return postureAttribute{
		kind: kindCustom,
		get: func(node types.NodeView) (string, bool) {
			attr, ok := node.PostureAttributes().GetOk(name)
			if !ok || attr.Expired(time.Now()) {
				return "", false
			}

			return attr.Text(), true
		},
	}, true
}

// nodeTailscaleVersion returns the client version without its build suffix:
// "1.80.2" of "1.80.2-t1234abcd-g5678".
func nodeTailscaleVersion(node types.NodeView) (string, bool) {
	hi := node.Hostinfo()
	if !hi.Valid() || hi.IPNVersion() == "" {
		return "", false
	}

	v, _, _ := strings.Cut(hi.IPNVersion(), "-")

	return v, true
}

// releaseTrack returns the track of a Tailscale version: an odd minor
// version is an unstable build.
func releaseTrack(version string) (string, bool) {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return "", false
	}

	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", false
	}

	if minor%2 == 1 {
		return "unstable", true
	}

	return "stable", true
}

// validate checks an assertion against the attribute it names.
func (a PostureAssertion) validate() error {
	attr, ok := lookupPostureAttribute(a.attr)
	if !ok {
		ns, _, _ := strings.Cut(a.attr, ":")
		switch ns {
		case "node", "ip":
			if a.attr == "ip:country" {
				return fmt.Errorf("%w: %q", ErrPostureUnsupported, a.attr)
			}

			return fmt.Errorf("%w: %q", ErrPostureAttribute, a.attr)
		case "custom":
			return fmt.Errorf(
				"%w: %w",
				ErrPostureAttribute,
				types.ValidatePostureKey(a.attr),
			)
		default:
			// The attributes of device-management integrations need data
			// headscale does not have.
			return fmt.Errorf("%w: %q", ErrPostureUnsupported, a.attr)
		}
	}

	opErr := func() error {
		return fmt.Errorf("%w: %q on %q", ErrPostureOperator, string(a.op), a.attr)
	}

	if a.op.orders() && attr.kind != kindVersion && attr.kind != kindCustom {
		return opErr()
	}

	// Only a number orders among custom values.
	if a.op.orders() && attr.kind == kindCustom {
		_, err := strconv.ParseInt(a.values[0], 10, 64)
		if err != nil {
			return fmt.Errorf(
				"%w %q: %q: %w",
				ErrPostureValue,
				a.attr,
				a.values[0],
				errPostureNotNumber,
			)
		}
	}

	if a.op.takesList() && attr.kind == kindBool {
		return opErr()
	}

	for _, v := range a.values {
		err := attr.validValue(v)
		if err != nil {
			return fmt.Errorf("%w %q: %w", ErrPostureValue, a.attr, err)
		}
	}

	return nil
}

func (attr postureAttribute) validValue(v string) error {
	switch attr.kind {
	case kindBool:
		if v != "true" && v != "false" {
			return fmt.Errorf("%q: %w", v, errPostureNotBool)
		}
	case kindIP:
		_, err := parsePosturePrefix(v)
		if err != nil {
			return fmt.Errorf("%q: %w", v, errPostureNotIP)
		}
	case kindVersion:
		if v == "" {
			return errPostureNoVersion
		}
	case kindCustom:
		// Any value: the attribute's type is set where it is written.
	case kindString:
		if attr.enum != nil &&
			!slices.ContainsFunc(attr.enum, func(e string) bool {
				return strings.EqualFold(e, v)
			}) {
			return fmt.Errorf(
				"%q: %w, one of %s",
				v,
				errPostureNotInRange,
				strings.Join(attr.enum, ", "),
			)
		}
	}

	return nil
}

func parsePosturePrefix(v string) (netip.Prefix, error) {
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return netip.Prefix{}, err
		}

		return p.Masked(), nil
	}

	addr, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, err
	}

	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// matches reports whether the node meets the assertion. A node without the
// attribute meets only NOT SET, whatever the operator, as in Tailscale.
func (a PostureAssertion) matches(node types.NodeView) bool {
	attr, ok := lookupPostureAttribute(a.attr)
	if !ok {
		return false
	}

	got, ok := attr.get(node)
	if a.op.takesNoValue() {
		return ok == (a.op == opIsSet)
	}

	if !ok {
		return false
	}

	equal := func(want string) bool {
		return attr.equal(got, want)
	}

	switch a.op {
	case opEq:
		return equal(a.values[0])
	case opNe:
		return !equal(a.values[0])
	case opIn:
		return slices.ContainsFunc(a.values, equal)
	case opNotIn:
		return !slices.ContainsFunc(a.values, equal)
	case opLt:
		c, ok := attr.compare(got, a.values[0])

		return ok && c < 0
	case opLe:
		c, ok := attr.compare(got, a.values[0])

		return ok && c <= 0
	case opGt:
		c, ok := attr.compare(got, a.values[0])

		return ok && c > 0
	case opGe:
		c, ok := attr.compare(got, a.values[0])

		return ok && c >= 0
	case opIsSet, opNotSet:
		// Answered above.
	}

	return false
}

// compare orders a node's value against one from an assertion; false when
// the two do not order, such as a custom string against a number.
func (attr postureAttribute) compare(got, want string) (int, bool) {
	if attr.kind != kindCustom {
		return cmpver.Compare(got, want), true
	}

	g, gerr := strconv.ParseInt(got, 10, 64)
	w, werr := strconv.ParseInt(want, 10, 64)

	if gerr != nil || werr != nil {
		return 0, false
	}

	return cmp.Compare(g, w), true
}

// equal compares a node's value with one from an assertion.
func (attr postureAttribute) equal(got, want string) bool {
	switch attr.kind {
	case kindCustom:
		if c, ok := attr.compare(got, want); ok {
			return c == 0
		}

		return got == want
	case kindVersion:
		return cmpver.Compare(got, want) == 0
	case kindIP:
		addr, err := netip.ParseAddr(got)
		if err != nil {
			return false
		}

		p, err := parsePosturePrefix(want)

		return err == nil && p.Contains(addr.Unmap())
	case kindString:
		return strings.EqualFold(got, want)
	case kindBool:
		return got == want
	}

	return false
}

// matches reports whether the node meets every assertion of the posture.
func (p Posture) matches(node types.NodeView) bool {
	for _, a := range p.Assertions {
		if !a.matches(node) {
			return false
		}
	}

	return true
}

// srcPosture returns the postures a rule requires: its own, or the policy's
// defaultSrcPosture when it has none.
func (pol *Policy) srcPosture(rule []PostureName) []PostureName {
	if len(rule) > 0 {
		return rule
	}

	if pol == nil {
		return nil
	}

	return pol.DefaultSrcPosture
}

// nodeMeetsPosture reports whether the node meets at least one of the
// postures; no postures are always met.
func (pol *Policy) nodeMeetsPosture(names []PostureName, node types.NodeView) bool {
	if len(names) == 0 {
		return true
	}

	for _, name := range names {
		if posture, ok := pol.Postures[name]; ok && posture.matches(node) {
			return true
		}
	}

	return false
}

// postureGate is what the postures of one rule remove from its sources:
// the addresses of the tailnet nodes that meet none of them.
type postureGate struct {
	// key names the postures, "" when the rule requires none.
	key     string
	failing *netipx.IPSet
}

// active reports whether the gate removes any address.
func (g postureGate) active() bool {
	return g.failing != nil && len(g.failing.Prefixes()) > 0
}

// postureGates builds each distinct posture list's gate once per compile.
type postureGates map[string]postureGate

func (gs postureGates) get(
	pol *Policy,
	rule []PostureName,
	nodes views.Slice[types.NodeView],
) postureGate {
	names := pol.srcPosture(rule)
	if len(names) == 0 {
		return postureGate{}
	}

	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = string(n)
	}

	key := strings.Join(parts, ",")
	if g, ok := gs[key]; ok {
		return g
	}

	var b netipx.IPSetBuilder

	for _, node := range nodes.All() {
		if !pol.nodeMeetsPosture(names, node) {
			for _, ip := range node.IPs() {
				b.Add(ip)
			}
		}
	}

	failing, _ := b.IPSet()

	g := postureGate{key: key, failing: failing}
	if gs != nil {
		gs[key] = g
	}

	return g
}

// apply removes the gate's failing addresses from sources.
func (g postureGate) apply(srcs []ResolvedAddresses) []ResolvedAddresses {
	if !g.active() {
		return srcs
	}

	out := make([]ResolvedAddresses, 0, len(srcs))

	for _, src := range srcs {
		if kept := g.remove(src); kept != nil {
			out = append(out, kept)
		}
	}

	return out
}

// remove returns src without the gate's failing addresses, nil if none is
// left.
func (g postureGate) remove(src ResolvedAddresses) ResolvedAddresses {
	if src == nil || !g.active() {
		return src
	}

	var b netipx.IPSetBuilder
	for _, p := range src.Prefixes() {
		b.AddPrefix(p)
	}

	b.RemoveSet(g.failing)

	ips, err := b.IPSet()
	if err != nil || len(ips.Prefixes()) == 0 {
		return nil
	}

	res := resolved{ips: *ips}

	// Keep writing node addresses one by one, as the source did.
	if r, ok := src.(resolved); ok && r.wire != nil {
		for _, w := range r.wire {
			addr, err := netip.ParseAddr(w)
			if err != nil {
				// Not a single address: write the set as ranges.
				res.wire = nil
				break
			}

			if !g.failing.Contains(addr) {
				res.wire = append(res.wire, w)
			}
		}
	}

	return res
}

// validatePostures checks the postures the policy defines and every posture
// name a rule refers to.
func (p *Policy) validatePostures() []error {
	var errs []error

	for name, posture := range p.Postures {
		err := name.Validate()
		if err != nil {
			errs = append(errs, err)
			continue
		}

		if len(posture.Assertions) == 0 {
			errs = append(errs, fmt.Errorf("%w: %q", ErrPostureEmpty, name))
		}

		for _, a := range posture.Assertions {
			err := a.validate()
			if err != nil {
				errs = append(errs, fmt.Errorf("%q: %w", name, err))
			}
		}
	}

	refs := func(where string, names []PostureName) {
		for _, n := range names {
			err := n.Validate()
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", where, err))
				continue
			}

			if _, ok := p.Postures[n]; !ok {
				errs = append(
					errs,
					fmt.Errorf("%s: %w: %q", where, ErrPostureUndefined, n),
				)
			}
		}
	}

	refs("defaultSrcPosture", p.DefaultSrcPosture)

	for i, acl := range p.ACLs {
		refs(fmt.Sprintf("acls[%d].srcPosture", i), acl.SrcPosture)
	}

	for i, grant := range p.Grants {
		refs(fmt.Sprintf("grants[%d].srcPosture", i), grant.SrcPosture)
	}

	for i, ssh := range p.SSHs {
		refs(fmt.Sprintf("ssh[%d].srcPosture", i), ssh.SrcPosture)
	}

	return errs
}

// postureChanged reports whether an attribute a posture of the policy tests
// differs between the two views of a node. Other attribute changes, such as
// a client upgrade under a policy without postures, recompile nothing.
func (pol *Policy) postureChanged(oldNode, newNode types.NodeView) bool {
	if pol == nil || len(pol.Postures) == 0 {
		return false
	}

	for _, posture := range pol.Postures {
		for _, a := range posture.Assertions {
			attr, ok := lookupPostureAttribute(a.attr)
			if !ok {
				continue
			}

			oldValue, oldSet := attr.get(oldNode)
			newValue, newSet := attr.get(newNode)

			if oldSet != newSet || oldValue != newValue {
				return true
			}
		}
	}

	return false
}

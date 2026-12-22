package v2

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/opt"
)

func TestParsePostureAssertion(t *testing.T) {
	tests := []struct {
		in         string
		wantAttr   string
		wantOp     postureOp
		wantValues []string
		wantErr    bool
	}{
		{
			in:         "node:os == 'macos'",
			wantAttr:   "node:os",
			wantOp:     opEq,
			wantValues: []string{"macos"},
		},
		{
			in:         `node:os != "linux"`,
			wantAttr:   "node:os",
			wantOp:     opNe,
			wantValues: []string{"linux"},
		},
		{
			in:         "node:os=='macos'",
			wantAttr:   "node:os",
			wantOp:     opEq,
			wantValues: []string{"macos"},
		},
		{
			in:         "node:os IN ['macos', 'linux']",
			wantAttr:   "node:os",
			wantOp:     opIn,
			wantValues: []string{"macos", "linux"},
		},
		{
			in:         "node:os not in ['windows']",
			wantAttr:   "node:os",
			wantOp:     opNotIn,
			wantValues: []string{"windows"},
		},
		{
			in:         "node:tsVersion >= '1.60'",
			wantAttr:   "node:tsVersion",
			wantOp:     opGe,
			wantValues: []string{"1.60"},
		},
		{
			in:         "node:tsVersion < '1.60'",
			wantAttr:   "node:tsVersion",
			wantOp:     opLt,
			wantValues: []string{"1.60"},
		},
		{
			in:         "node:tsAutoUpdate == true",
			wantAttr:   "node:tsAutoUpdate",
			wantOp:     opEq,
			wantValues: []string{"true"},
		},
		{
			in:       "node:tsStateEncrypted IS SET",
			wantAttr: "node:tsStateEncrypted",
			wantOp:   opIsSet,
		},
		{
			in:       "node:tsStateEncrypted NOT SET",
			wantAttr: "node:tsStateEncrypted",
			wantOp:   opNotSet,
		},
		{
			in:      "node:os",
			wantErr: true,
		},
		{
			in:      "node:os ~= 'macos'",
			wantErr: true,
		},
		{
			in:      "node:os == ",
			wantErr: true,
		},
		{
			in:      "node:os == 'macos",
			wantErr: true,
		},
		{
			in:      "node:os == 'macos' 'linux'",
			wantErr: true,
		},
		{
			in:      "node:os IN []",
			wantErr: true,
		},
		{
			in:      "node:os IN ['macos'",
			wantErr: true,
		},
		{
			in:      "node:os IN 'macos'",
			wantErr: true,
		},
		{
			in:      "node:os IS SET 'x'",
			wantErr: true,
		},
		{
			in:      "node:os INSIDE ['macos']",
			wantErr: true,
		},
		{
			in:      "",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := parsePostureAssertion(tt.in)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrPostureSyntax)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantAttr, got.attr)
			assert.Equal(t, tt.wantOp, got.op)
			assert.Equal(t, tt.wantValues, got.values)
			assert.Equal(t, tt.in, got.String())
		})
	}
}

func TestPosturePolicyValidation(t *testing.T) {
	const acl = `"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]`

	tests := []struct {
		name    string
		pol     string
		wantErr error
	}{
		{
			name: "list form",
			pol: `{"postures": {"posture:mac": ["node:os == 'macos'"]},
				` + acl + `, "srcPosture": ["posture:mac"]}]}`,
		},
		{
			name: "object form",
			pol: `{"postures": {"posture:mac": {"assertions": ["node:os == 'macos'"]}},
				` + acl + `, "srcPosture": ["posture:mac"]}]}`,
		},
		{
			name: "default posture",
			pol: `{"postures": {"posture:mac": ["node:os == 'macos'"]},
				"defaultSrcPosture": ["posture:mac"], ` + acl + `}]}`,
		},
		{
			name: "grant and ssh",
			pol: `{"postures": {"posture:new": ["node:tsVersion >= '1.60'"]},
				"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": ["posture:new"]}],
				"ssh": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self"],
					"users": ["autogroup:nonroot"], "srcPosture": ["posture:new"]}]}`,
		},
		{
			name: "public address",
			pol: `{"postures": {"posture:office": ["ip:publicAddress IN ['198.51.100.0/24', '2001:db8::1']"]},
				` + acl + `, "srcPosture": ["posture:office"]}]}`,
		},
		{
			name:    "undefined posture",
			pol:     `{` + acl + `, "srcPosture": ["posture:nope"]}]}`,
			wantErr: ErrPostureUndefined,
		},
		{
			name:    "undefined default posture",
			pol:     `{"defaultSrcPosture": ["posture:nope"], ` + acl + `}]}`,
			wantErr: ErrPostureUndefined,
		},
		{
			name:    "bad name",
			pol:     `{"postures": {"mac": ["node:os == 'macos'"]}, ` + acl + `}]}`,
			wantErr: ErrPostureName,
		},
		{
			name:    "empty posture",
			pol:     `{"postures": {"posture:mac": []}, ` + acl + `}]}`,
			wantErr: ErrPostureEmpty,
		},
		{
			name: "custom attribute",
			pol:  `{"postures": {"posture:x": ["custom:tier == 'prod'", "custom:score >= 50"]}, ` + acl + `}]}`,
		},
		{
			name:    "custom attribute with a bad key",
			pol:     `{"postures": {"posture:x": ["custom:my-tier == 'prod'"]}, ` + acl + `}]}`,
			wantErr: ErrPostureAttribute,
		},
		{
			name:    "custom ordering against a string",
			pol:     `{"postures": {"posture:x": ["custom:score >= 'high'"]}, ` + acl + `}]}`,
			wantErr: ErrPostureValue,
		},
		{
			name:    "integration attribute",
			pol:     `{"postures": {"posture:x": ["falcon:ztaScore >= 50"]}, ` + acl + `}]}`,
			wantErr: ErrPostureUnsupported,
		},
		{
			name:    "country attribute",
			pol:     `{"postures": {"posture:x": ["ip:country == 'GB'"]}, ` + acl + `}]}`,
			wantErr: ErrPostureUnsupported,
		},
		{
			name:    "unknown node attribute",
			pol:     `{"postures": {"posture:x": ["node:colour == 'red'"]}, ` + acl + `}]}`,
			wantErr: ErrPostureAttribute,
		},
		{
			name:    "ordering on a string",
			pol:     `{"postures": {"posture:x": ["node:os >= 'macos'"]}, ` + acl + `}]}`,
			wantErr: ErrPostureOperator,
		},
		{
			name:    "IN on a boolean",
			pol:     `{"postures": {"posture:x": ["node:tsAutoUpdate IN [true]"]}, ` + acl + `}]}`,
			wantErr: ErrPostureOperator,
		},
		{
			name:    "unknown os",
			pol:     `{"postures": {"posture:x": ["node:os == 'beos'"]}, ` + acl + `}]}`,
			wantErr: ErrPostureValue,
		},
		{
			name:    "not a boolean",
			pol:     `{"postures": {"posture:x": ["node:tsAutoUpdate == 'yes'"]}, ` + acl + `}]}`,
			wantErr: ErrPostureValue,
		},
		{
			name:    "not an address",
			pol:     `{"postures": {"posture:x": ["ip:publicAddress == 'office'"]}, ` + acl + `}]}`,
			wantErr: ErrPostureValue,
		},
		{
			name: "onFailure",
			pol: `{"postures": {"posture:x": {"assertions": ["node:os == 'macos'"],
				"onFailure": {"message": "update"}}}, ` + acl + `}]}`,
			wantErr: ErrPostureOnFailure,
		},
		{
			name:    "syntax error",
			pol:     `{"postures": {"posture:x": ["node:os"]}, ` + acl + `}]}`,
			wantErr: ErrPostureSyntax,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := unmarshalPolicy([]byte(tt.pol))
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
		})
	}
}

// postureNode is a node with the attributes postures test.
func postureNode(
	id types.NodeID,
	ipv4, ipv6 string,
	user types.User,
	hi *tailcfg.Hostinfo,
) *types.Node {
	n := node(fmt.Sprintf("node%d", id), ipv4, ipv6, user)
	n.ID = id
	n.Hostinfo = hi

	return n
}

func TestPostureAssertionMatches(t *testing.T) {
	user := types.User{ID: 1, Name: "user1"}
	addr := netip.MustParseAddr("198.51.100.7")

	mac := postureNode(1, "100.64.0.1", "fd7a:115c:a1e0::1", user, &tailcfg.Hostinfo{
		OS:             "macOS",
		OSVersion:      "15.2.0",
		IPNVersion:     "1.80.2-t1234abcd-g5678",
		AllowsUpdate:   true,
		StateEncrypted: opt.True,
	})
	mac.LastControlAddress = &addr

	unstable := postureNode(2, "100.64.0.2", "fd7a:115c:a1e0::2", user, &tailcfg.Hostinfo{
		OS:         "linux",
		IPNVersion: "1.81.5",
	})

	bare := postureNode(3, "100.64.0.3", "fd7a:115c:a1e0::3", user, nil)

	tests := []struct {
		assertion string
		node      *types.Node
		want      bool
	}{
		{"node:os == 'macos'", mac, true},
		{"node:os == 'MacOS'", mac, true},
		{"node:os != 'macos'", mac, false},
		{"node:os IN ['linux', 'macos']", mac, true},
		{"node:os NOT IN ['linux', 'macos']", mac, false},
		{"node:osVersion >= '15'", mac, true},
		{"node:osVersion < '15.10'", mac, true},
		{"node:tsVersion >= '1.80.2'", mac, true},
		{"node:tsVersion > '1.80.2'", mac, false},
		{"node:tsVersion == '1.80.2'", mac, true},
		{"node:tsVersion < '1.9'", mac, false},
		{"node:tsReleaseTrack == 'stable'", mac, true},
		{"node:tsReleaseTrack == 'unstable'", unstable, true},
		{"node:tsAutoUpdate == true", mac, true},
		{"node:tsAutoUpdate == false", unstable, true},
		{"node:tsStateEncrypted == 'true'", mac, true},
		{"node:tsStateEncrypted IS SET", mac, true},
		{"node:tsStateEncrypted NOT SET", unstable, true},
		{"node:tsStateEncrypted == false", unstable, false},
		{"ip:publicAddress == '198.51.100.7'", mac, true},
		{"ip:publicAddress IN ['198.51.100.0/24']", mac, true},
		{"ip:publicAddress NOT IN ['198.51.100.0/24']", mac, false},
		{"ip:publicAddress != '203.0.113.1'", mac, true},
		// A node without the attribute fails, whatever the operator.
		{"ip:publicAddress != '203.0.113.1'", unstable, false},
		{"node:os != 'macos'", bare, false},
		{"node:os NOT IN ['macos']", bare, false},
		{"node:os NOT SET", bare, true},
	}

	for _, tt := range tests {
		t.Run(tt.node.Hostname+"/"+tt.assertion, func(t *testing.T) {
			a, err := parsePostureAssertion(tt.assertion)
			require.NoError(t, err)
			require.NoError(t, a.validate())

			assert.Equal(t, tt.want, a.matches(tt.node.View()))
		})
	}
}

// srcsAllow reports whether any rule lets ip in as a source.
func srcsAllow(rules []tailcfg.FilterRule, ip string) bool {
	addr := netip.MustParseAddr(ip)

	for _, m := range matcher.MatchesFromFilterRules(rules) {
		if m.SrcsContainsIPs(addr) {
			return true
		}
	}

	return false
}

func TestPostureFilter(t *testing.T) {
	users := types.Users{
		{ID: 1, Name: "user1", Email: "user1@headscale.net"},
		{ID: 2, Name: "user2", Email: "user2@headscale.net"},
	}

	newMac := &tailcfg.Hostinfo{OS: "macOS", IPNVersion: "1.80.0"}
	oldMac := &tailcfg.Hostinfo{OS: "macOS", IPNVersion: "1.50.0"}
	linux := &tailcfg.Hostinfo{OS: "linux", IPNVersion: "1.80.0"}

	passing := postureNode(1, "100.64.0.1", "fd7a:115c:a1e0::1", users[0], newMac)
	failing := postureNode(2, "100.64.0.2", "fd7a:115c:a1e0::2", users[0], oldMac)
	other := postureNode(3, "100.64.0.3", "fd7a:115c:a1e0::3", users[0], linux)

	server := postureNode(4, "100.64.0.4", "fd7a:115c:a1e0::4", users[1], linux)
	server.Tags = []string{"tag:server"}

	nodes := types.Nodes{passing, failing, other, server}

	const postures = `"tagOwners": {"tag:server": ["user2@"]},
		"postures": {
			"posture:newMac": ["node:os == 'macos'", "node:tsVersion >= '1.60'"],
			"posture:linux": ["node:os == 'linux'"]
		}`

	type want struct {
		node  *types.Node
		allow bool
	}

	tests := []struct {
		name string
		pol  string
		want []want
	}{
		{
			name: "acl srcPosture leaves failing nodes out",
			pol: `{` + postures + `, "acls": [{"action": "accept", "src": ["user1@"],
				"dst": ["tag:server:22"], "srcPosture": ["posture:newMac"]}]}`,
			want: []want{{passing, true}, {failing, false}, {other, false}},
		},
		{
			name: "several postures: meeting any is enough",
			pol: `{` + postures + `, "acls": [{"action": "accept", "src": ["user1@"],
				"dst": ["tag:server:22"], "srcPosture": ["posture:newMac", "posture:linux"]}]}`,
			want: []want{{passing, true}, {failing, false}, {other, true}},
		},
		{
			name: "wildcard source",
			pol: `{` + postures + `, "acls": [{"action": "accept", "src": ["*"],
				"dst": ["tag:server:22"], "srcPosture": ["posture:newMac"]}]}`,
			want: []want{{passing, true}, {failing, false}, {other, false}},
		},
		{
			name: "danger-all source",
			pol: `{` + postures + `, "grants": [{"src": ["autogroup:danger-all"],
				"dst": ["tag:server"], "ip": ["22"], "srcPosture": ["posture:newMac"]}]}`,
			want: []want{{passing, true}, {failing, false}, {other, false}},
		},
		{
			name: "grant srcPosture",
			pol: `{` + postures + `, "grants": [{"src": ["user1@"],
				"dst": ["tag:server"], "ip": ["22"], "srcPosture": ["posture:linux"]}]}`,
			want: []want{{passing, false}, {failing, false}, {other, true}},
		},
		{
			name: "defaultSrcPosture applies to rules without one",
			pol: `{` + postures + `, "defaultSrcPosture": ["posture:newMac"],
				"acls": [{"action": "accept", "src": ["user1@"], "dst": ["tag:server:22"]}]}`,
			want: []want{{passing, true}, {failing, false}, {other, false}},
		},
		{
			name: "a rule's own srcPosture replaces the default",
			pol: `{` + postures + `, "defaultSrcPosture": ["posture:newMac"],
				"acls": [{"action": "accept", "src": ["user1@"], "dst": ["tag:server:22"],
					"srcPosture": ["posture:linux"]}]}`,
			want: []want{{passing, false}, {failing, false}, {other, true}},
		},
		{
			name: "postures without srcPosture change nothing",
			pol: `{` + postures + `, "acls": [{"action": "accept", "src": ["user1@"],
				"dst": ["tag:server:22"]}]}`,
			want: []want{{passing, true}, {failing, true}, {other, true}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pm, err := NewPolicyManager([]byte(tt.pol), users, nodes.ViewSlice())
			require.NoError(t, err)

			rules, err := pm.FilterForNode(server.View())
			require.NoError(t, err)

			for _, w := range tt.want {
				assert.Equal(
					t,
					w.allow,
					srcsAllow(rules, w.node.IPv4.String()),
					"%s %s",
					w.node.Hostname,
					w.node.IPv4,
				)
				assert.Equal(
					t,
					w.allow,
					srcsAllow(rules, w.node.IPv6.String()),
					"%s %s",
					w.node.Hostname,
					w.node.IPv6,
				)
			}
		})
	}
}

// TestPostureSubnetRoutesUnaffected pins that posture narrows tailnet devices
// only: the devices behind a subnet router match on their IP, as in
// Tailscale.
func TestPostureSubnetRoutesUnaffected(t *testing.T) {
	users := types.Users{{ID: 1, Name: "user1", Email: "user1@headscale.net"}}

	router := postureNode(
		1,
		"100.64.0.1",
		"fd7a:115c:a1e0::1",
		users[0],
		&tailcfg.Hostinfo{
			OS:          "linux",
			IPNVersion:  "1.50.0",
			RoutableIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		},
	)
	router.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}

	server := postureNode(
		2,
		"100.64.0.2",
		"fd7a:115c:a1e0::2",
		users[0],
		&tailcfg.Hostinfo{
			OS:         "linux",
			IPNVersion: "1.80.0",
		},
	)

	pol := `{
		"postures": {"posture:new": ["node:tsVersion >= '1.60'"]},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"], "srcPosture": ["posture:new"]}]
	}`

	pm, err := NewPolicyManager(
		[]byte(pol),
		users,
		types.Nodes{router, server}.ViewSlice(),
	)
	require.NoError(t, err)

	rules, err := pm.FilterForNode(server.View())
	require.NoError(t, err)

	assert.False(t, srcsAllow(rules, "100.64.0.1"), "the router itself fails")
	assert.True(t, srcsAllow(rules, "10.0.0.5"), "devices behind it match on IP")
	assert.True(t, srcsAllow(rules, "100.64.0.2"))
}

// TestPostureRecompileOnUpgrade pins that a node starts to meet a posture
// as soon as it reports the attribute, without a policy reload.
func TestPostureRecompileOnUpgrade(t *testing.T) {
	users := types.Users{{ID: 1, Name: "user1", Email: "user1@headscale.net"}}

	client := postureNode(
		1,
		"100.64.0.1",
		"fd7a:115c:a1e0::1",
		users[0],
		&tailcfg.Hostinfo{
			OS:         "linux",
			IPNVersion: "1.50.0",
		},
	)
	server := postureNode(
		2,
		"100.64.0.2",
		"fd7a:115c:a1e0::2",
		users[0],
		&tailcfg.Hostinfo{
			OS:         "linux",
			IPNVersion: "1.80.0",
		},
	)

	pol := `{
		"postures": {"posture:new": ["node:tsVersion >= '1.60'"]},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"], "srcPosture": ["posture:new"]}]
	}`

	pm, err := NewPolicyManager(
		[]byte(pol),
		users,
		types.Nodes{client, server}.ViewSlice(),
	)
	require.NoError(t, err)

	rules, err := pm.FilterForNode(server.View())
	require.NoError(t, err)
	require.False(t, srcsAllow(rules, "100.64.0.1"))

	upgraded := client.Clone()
	upgraded.Hostinfo = &tailcfg.Hostinfo{OS: "linux", IPNVersion: "1.80.0"}

	changed, err := pm.SetNodes(types.Nodes{upgraded, server}.ViewSlice())
	require.NoError(t, err)
	require.True(t, changed)

	rules, err = pm.FilterForNode(server.View())
	require.NoError(t, err)
	assert.True(t, srcsAllow(rules, "100.64.0.1"))

	// An attribute no posture tests changes nothing.
	renamed := upgraded.Clone()
	renamed.Hostinfo = &tailcfg.Hostinfo{
		OS:         "linux",
		IPNVersion: "1.80.0",
		OSVersion:  "6.1",
	}

	changed, err = pm.SetNodes(types.Nodes{renamed, server}.ViewSlice())
	require.NoError(t, err)
	assert.False(t, changed)
}

func TestPostureSSH(t *testing.T) {
	users := types.Users{{ID: 1, Name: "user1", Email: "user1@headscale.net"}}

	passing := postureNode(
		1,
		"100.64.0.1",
		"fd7a:115c:a1e0::1",
		users[0],
		&tailcfg.Hostinfo{
			OS:         "linux",
			IPNVersion: "1.80.0",
		},
	)
	failing := postureNode(
		2,
		"100.64.0.2",
		"fd7a:115c:a1e0::2",
		users[0],
		&tailcfg.Hostinfo{
			OS:         "linux",
			IPNVersion: "1.50.0",
		},
	)

	pol := `{
		"postures": {"posture:new": ["node:tsVersion >= '1.60'"]},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
		"ssh": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self"],
			"users": ["autogroup:nonroot"], "srcPosture": ["posture:new"]}]
	}`

	pm, err := NewPolicyManager(
		[]byte(pol),
		users,
		types.Nodes{passing, failing}.ViewSlice(),
	)
	require.NoError(t, err)

	sshPol, err := pm.SSHPolicy("https://headscale.example.com", passing.View())
	require.NoError(t, err)
	require.NotNil(t, sshPol)

	var principals []string

	for _, rule := range sshPol.Rules {
		for _, p := range rule.Principals {
			principals = append(principals, p.NodeIP)
		}
	}

	assert.Contains(t, principals, "100.64.0.1")
	assert.NotContains(t, principals, "100.64.0.2")
}

// TestRapidPostureAssertionParse checks that the parser never panics, and
// that what it accepts it keeps as written.
func TestRapidPostureAssertionParse(t *testing.T) {
	attrs := []string{"node:os", "node:tsVersion", "node:osVersion", "ip:publicAddress"}
	ops := []string{"==", "!=", "<", "<=", ">", ">=", "IN", "NOT IN", "IS SET", "NOT SET"}

	rapid.Check(t, func(t *rapid.T) {
		s := rapid.OneOf(
			rapid.String(),
			rapid.Custom(func(t *rapid.T) string {
				return rapid.SampledFrom(attrs).Draw(t, "attr") + " " +
					rapid.SampledFrom(ops).Draw(t, "op") + " " +
					rapid.StringMatching(`(\[)?'[a-z0-9.]{0,6}'(, '[a-z0-9.]{0,6}')*(\])?`).
						Draw(t, "value")
			}),
		).Draw(t, "assertion")

		a, err := parsePostureAssertion(s)
		if err != nil {
			return
		}

		if a.String() != s || a.attr == "" || a.op == "" {
			t.Fatalf("parsed %q as %+v", s, a)
		}

		if a.op.takesNoValue() != (len(a.values) == 0) {
			t.Fatalf("%q: %s with values %v", s, a.op, a.values)
		}
	})
}

// TestPostureEditWithoutFilterChange pins that an edited posture is in force
// even when the edit changes no filter yet: the next node change is judged
// by the new assertions.
func TestPostureEditWithoutFilterChange(t *testing.T) {
	users := types.Users{{ID: 1, Name: "user1", Email: "user1@headscale.net"}}

	client := postureNode(
		1,
		"100.64.0.1",
		"fd7a:115c:a1e0::1",
		users[0],
		&tailcfg.Hostinfo{
			OS:         "linux",
			IPNVersion: "1.80.0",
		},
	)
	server := postureNode(
		2,
		"100.64.0.2",
		"fd7a:115c:a1e0::2",
		users[0],
		&tailcfg.Hostinfo{
			OS:         "linux",
			IPNVersion: "1.80.0",
		},
	)

	pol := func(minVersion string) []byte {
		return []byte(`{
			"postures": {"posture:new": ["node:tsVersion >= '` + minVersion + `'"]},
			"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"], "srcPosture": ["posture:new"]}]
		}`)
	}

	pm, err := NewPolicyManager(
		pol("1.60"),
		users,
		types.Nodes{client, server}.ViewSlice(),
	)
	require.NoError(t, err)

	_, err = pm.SetPolicy(pol("1.70"))
	require.NoError(t, err)

	downgraded := client.Clone()
	downgraded.Hostinfo = &tailcfg.Hostinfo{OS: "linux", IPNVersion: "1.65.0"}

	require.True(t, pm.NodeChangeAffectsPolicy(client.View(), downgraded.View()))

	_, err = pm.SetNodes(types.Nodes{downgraded, server}.ViewSlice())
	require.NoError(t, err)

	rules, err := pm.FilterForNode(server.View())
	require.NoError(t, err)
	assert.False(t, srcsAllow(rules, "100.64.0.1"), "1.65 fails the edited posture")
}

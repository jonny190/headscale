package servertest_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/opt"
	"tailscale.com/wgengine/filter/filtertype"
)

// srcAllowed reports whether any match lets addr in as a source.
func srcAllowed(matches []filtertype.Match, addr netip.Addr) bool {
	for _, m := range matches {
		for _, src := range m.Srcs {
			if src.Contains(addr) {
				return true
			}
		}
	}

	return false
}

// TestPostureFollowsHostinfo pins that a device gains access the moment it
// reports meeting a posture, without a policy reload. The attribute here,
// tsStateEncrypted, is not one peers read, so only the posture makes the
// Hostinfo change reach the destination's packet filter.
func TestPostureFollowsHostinfo(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t)
	st := srv.State()
	alice := srv.CreateUser(t, "alice")

	_, changes, err := st.UpdatePolicy([]byte(`{
		"postures": {"posture:encrypted": ["node:tsStateEncrypted == true"]},
		"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["*:22"],
			"srcPosture": ["posture:encrypted"]}]
	}`))
	require.NoError(t, err)
	srv.App.Change(changes...)

	server := servertest.NewClient(
		t,
		srv,
		"server",
		servertest.WithUser(alice),
		servertest.WithHostinfo(&tailcfg.Hostinfo{
			BackendLogID:   "servertest-server",
			Hostname:       "server",
			OS:             "linux",
			StateEncrypted: opt.True,
		}),
	)

	laptopHostinfo := &tailcfg.Hostinfo{
		BackendLogID:   "servertest-laptop",
		Hostname:       "laptop",
		OS:             "linux",
		StateEncrypted: opt.False,
	}
	laptop := servertest.NewClient(
		t,
		srv,
		"laptop",
		servertest.WithUser(alice),
		servertest.WithHostinfo(laptopHostinfo.Clone()),
	)

	laptop.WaitForPeerCount(t, 1, 10*time.Second)

	laptopNM := laptop.Netmap()
	require.NotNil(t, laptopNM)
	require.True(t, laptopNM.SelfNode.Valid())

	laptopIP := laptopNM.SelfNode.Addresses().At(0).Addr()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		nm := server.Netmap()
		require.NotNil(c, nm)
		assert.True(c, hasDstPort(nm.PacketFilter, 22), "server has the rule")
		assert.False(c, srcAllowed(nm.PacketFilter, laptopIP), "laptop fails the posture")
	}, 10*time.Second, 50*time.Millisecond)

	laptopHostinfo.StateEncrypted = opt.True
	laptop.Direct().SetHostinfo(laptopHostinfo.Clone())
	require.NoError(t, laptop.Direct().SendUpdate(t.Context()))

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		nm := server.Netmap()
		require.NotNil(c, nm)
		assert.True(
			c,
			srcAllowed(nm.PacketFilter, laptopIP),
			"laptop now meets the posture",
		)
	}, 10*time.Second, 50*time.Millisecond)
}

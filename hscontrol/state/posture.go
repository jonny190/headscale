package state

import (
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
)

var (
	// ErrPostureKeyTaken is a key another node holds in another case:
	// keys are unique regardless of case, as on Tailscale.
	ErrPostureKeyTaken = errors.New("posture attribute key is taken")
	// ErrPostureKindTaken is a value of another type than the key holds on
	// another node: a key's type is fixed by the first value written.
	ErrPostureKindTaken = errors.New("posture attribute key holds another type")
	// ErrPostureExpiryPast is an expiry that has already passed.
	ErrPostureExpiryPast = errors.New("posture attribute expiry is in the past")
)

// postureColumns is what a posture attribute write persists.
var postureColumns = []string{"PostureAttributes"}

// SetPostureAttribute sets a custom posture attribute on a node. The
// change is a policy change when a posture of the policy tests the key.
func (s *State) SetPostureAttribute(
	nodeID types.NodeID,
	key string,
	attr types.PostureAttribute,
) (types.NodeView, change.Change, error) {
	err := types.ValidatePostureKey(key)
	if err != nil {
		return types.NodeView{}, change.Change{}, err
	}

	if attr.Expired(time.Now()) {
		return types.NodeView{}, change.Change{}, ErrPostureExpiryPast
	}

	// The checks across nodes and the write are one step for posture
	// writes, so two writes cannot both pass them.
	s.postureMu.Lock()
	defer s.postureMu.Unlock()

	err = s.checkPostureKey(nodeID, key, attr.Kind)
	if err != nil {
		return types.NodeView{}, change.Change{}, err
	}

	return s.writePostureAttributes(nodeID, func(attrs types.PostureAttributes) bool {
		attrs[key] = attr

		return true
	})
}

// DeletePostureAttribute removes a custom posture attribute from a node.
// Removing one the node does not have changes nothing.
func (s *State) DeletePostureAttribute(
	nodeID types.NodeID,
	key string,
) (types.NodeView, change.Change, error) {
	err := types.ValidatePostureKey(key)
	if err != nil {
		return types.NodeView{}, change.Change{}, err
	}

	s.postureMu.Lock()
	defer s.postureMu.Unlock()

	return s.writePostureAttributes(nodeID, func(attrs types.PostureAttributes) bool {
		_, had := attrs[key]
		delete(attrs, key)

		return had
	})
}

// DeleteExpiredPostureAttributes removes every custom posture attribute
// whose expiry has passed at now, and returns the changes to publish.
func (s *State) DeleteExpiredPostureAttributes(now time.Time) []change.Change {
	var expired []types.NodeID

	for _, node := range s.nodeStore.ListNodes().All() { //nolint:unqueryvet // NodeStore.ListNodes not a SQL query
		for _, attr := range node.PostureAttributes().All() {
			if attr.Expired(now) {
				expired = append(expired, node.ID())

				break
			}
		}
	}

	if len(expired) == 0 {
		return nil
	}

	s.postureMu.Lock()
	defer s.postureMu.Unlock()

	var changes []change.Change

	for _, id := range expired {
		_, c, err := s.writePostureAttributes(
			id,
			func(attrs types.PostureAttributes) bool {
				removed := false

				for key, attr := range attrs {
					if attr.Expired(now) {
						delete(attrs, key)

						removed = true
					}
				}

				return removed
			},
		)
		if err != nil && !errors.Is(err, ErrNodeNotInNodeStore) {
			log.Error().
				Err(err).
				Uint64(zf.NodeID, id.Uint64()).
				Msg("removing expired posture attributes")
		}

		if !c.IsEmpty() {
			changes = append(changes, c)
		}
	}

	return changes
}

// checkPostureKey refuses a key another node holds in another case, or
// with a value of another type. Called with postureMu held.
func (s *State) checkPostureKey(
	nodeID types.NodeID,
	key string,
	kind types.PostureValueKind,
) error {
	folded := types.FoldPostureKey(key)

	for _, node := range s.nodeStore.ListNodes().All() { //nolint:unqueryvet // NodeStore.ListNodes not a SQL query
		for held, attr := range node.PostureAttributes().All() {
			if types.FoldPostureKey(held) != folded {
				continue
			}

			if held != key {
				return fmt.Errorf("%w: %q is set as %q", ErrPostureKeyTaken, key, held)
			}

			// The node's own value is replaced, so only others fix the type.
			if node.ID() != nodeID && attr.Kind != kind {
				return fmt.Errorf(
					"%w: %q holds a %s, not a %s",
					ErrPostureKindTaken,
					key,
					attr.Kind,
					kind,
				)
			}
		}
	}

	return nil
}

// writePostureAttributes applies edit to a copy of the node's attributes
// and stores them when edit reports a change. Called with postureMu held.
func (s *State) writePostureAttributes(
	nodeID types.NodeID,
	edit func(types.PostureAttributes) bool,
) (types.NodeView, change.Change, error) {
	genBefore := s.polMan.NodesGeneration()
	changed := false

	view, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		// The map is shared with the snapshot the update replaces.
		attrs := maps.Clone(n.PostureAttributes)
		if attrs == nil {
			attrs = types.PostureAttributes{}
		}

		if !edit(attrs) {
			return
		}

		changed = true

		if len(attrs) == 0 {
			attrs = nil
		}

		n.PostureAttributes = attrs
	})
	if !ok {
		return types.NodeView{}, change.Change{}, fmt.Errorf(
			"%w: %d",
			ErrNodeNotInNodeStore,
			nodeID,
		)
	}

	if !changed {
		return view, change.Change{}, nil
	}

	view, err := s.persistNodeWith(view, postureColumns, nil)

	return view, s.policyChangeSince(genBefore), err
}

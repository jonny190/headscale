# Device posture phase 2: handover notes

Delete this file before opening a pull request to upstream.

Branch: `posture-custom-attributes` (on the `jonny190/headscale` fork). Phase 1 (`postures`, `srcPosture`,
`defaultSrcPosture`, built-in `node:*` and `ip:publicAddress` attributes) is merged to the fork's `main` as PR #1.

Phase 2 adds **custom posture attributes**: `custom:*` values an administrator sets per device through the API, which
postures can test.

## Set up on a new machine

```bash
# Nix with flakes; once per machine
echo 'experimental-features = nix-command flakes' | sudo tee -a /etc/nix/nix.conf

git clone https://github.com/jonny190/headscale.git && cd headscale
git switch posture-custom-attributes
git config user.name jonny190
git config user.email jonny190@gmail.com
nix develop            # pinned Go, golangci-lint (with wrapform), prek
prek install           # pre-commit hooks; never skip them
```

Without Nix, Go 1.27.5 builds and tests, but `make fmt`, `make lint` and the hooks need the dev shell.

## Done and passing

- `hscontrol/types/posture.go`: `PostureAttribute` (string, integer or boolean, optional expiry) and
  `PostureAttributes`, key and value validation with Tailscale's limits, JSON as stored in the row.
- `types.Node.PostureAttributes`, stored in the new `nodes.posture_attributes` column. Migration
  `202612221200-node-posture-attributes` in `hscontrol/db/db.go`, `schema.sql`, and pinned goldens in
  `hscontrol/db/testdata/migrations/{sqlite,postgres}/`. Views and cloner regenerated.
- `hscontrol/state/posture.go`: `SetPostureAttribute`, `DeletePostureAttribute`, `DeleteExpiredPostureAttributes`.
  Keys are unique regardless of case across the tailnet, and a key's value type is fixed by its first value, as on
  Tailscale. `postureMu` makes the checks and the write one step. Each write returns a policy change when a posture tests
  the key.
- `hscontrol/tasks.go`: the expiry ticker removes expired attributes, which recompiles filters.
- `hscontrol/policy/v2/posture.go`: `custom:*` assertions. Equality is exact; numbers also compare by value; `<`, `<=`,
  `>`, `>=` take an integer. An expired attribute reads as unset. `lookupPostureAttribute` resolves both kinds.
- Tests: `go test ./hscontrol/policy/v2/ ./hscontrol/db/ ./hscontrol/state/ ./hscontrol/ ./hscontrol/api/...` pass;
  `golangci-lint` reports 0 issues.

## Still to do, in order

1. **API v2 endpoints** in `hscontrol/api/v2/devices.go`, Tailscale's shape (`DevicePostureAttributeRequest` in
   `tailscale.com/client/tailscale/v2`):
   - `POST /api/v2/device/{id}/attributes/{key}` with body `{"value": …, "expiry": "RFC 3339", "comment": "…"}`; answer
     `{}`. Scope `devices:posture_attributes`. Map `types.ErrPostureKey`, `types.ErrPostureValue`,
     `state.ErrPostureKeyTaken`, `state.ErrPostureKindTaken`, `state.ErrPostureExpiryPast` to 400.
   - `DELETE /api/v2/device/{id}/attributes/{key}`; answer `{}`, also when the node does not have it.
   - `GET .../attributes`: add the custom attributes to `devicePostureAttributesFromView`, and their expiries to
     `Expiries`. Skip expired ones.
   - Publish the returned `change.Change` with the app's `Change`, as other v2 device writes do.
   - Regenerate the OpenAPI spec and clients: `make generate`.
2. **API v0** (`hscontrol/api/headscale/v0/nodes.go`, `Attributes`): show custom attributes too.
3. **Tests**:
   - `hscontrol/types`: key and value validation, JSON round trip.
   - `hscontrol/state`: set, replace, delete, case conflict, type conflict, past expiry, expiry sweep.
   - `hscontrol/policy/v2`: custom evaluation (string, number ordering, boolean, expired, unset).
   - `hscontrol/servertest`: set an attribute through the API and see the peer's packet filter change; same for delete
     and for expiry.
   - API v2 tests beside `hscontrol/api/v2/devices_test.go` and `hscontrol/apiv2_devices_test.go`.
4. **CLI** (optional): `headscale nodes attributes set|delete`. Read `cmd/headscale/cli` and the CLI layer rules in
   `AGENTS.md` first.
5. **Docs**: `docs/ref/policy.md` "Device posture" section (attribute table, `custom:*`, limits, expiry) and its
   Limitations bullet, which still says `custom:*` isn't supported.
6. **Changelog**: read `.agents/skills/changelog/SKILL.md`; extend the existing device posture entry rather than adding a
   second one. Open the PR on the fork first to get its link.

## Decisions to check

- String equality on custom attributes is case-sensitive (built-in `node:os` is not). Tailscale's docs do not say.
- An expiry in the past is refused; Tailscale's behaviour is not documented.
- The Tailscale API rules come from the archived `api.md` (tag `v1.66.4` of `tailscale/tailscale`, "Set custom device
  posture attributes"), because the current API reference is rendered with JavaScript.

## Known problem unrelated to this work

`go test -race ./hscontrol/servertest/` hangs in `TestRapidHAProber` (stuck in `TryNewClient`) on `main` too, with the
rest of the package waiting behind it. Run `servertest` with `-run` for the tests you need, or with a `-timeout`.
`TestAPIv2*` need `tscli` and `tofu`, which only the Nix dev shell provides.

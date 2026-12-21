# Changelog

## Unreleased

- The relay now enforces the 80% daily SQLite row-write circuit breaker: it counts the rows
  every statement writes, and at 80% of `RELAY_DAILY_SQL_WRITE_LIMIT` (default `100000`,
  the Workers Free ceiling; Workers Paid raises it to the plan's ceiling, for example
  `5000000`) it refuses new lease, persistent server and volume creates with
  `503 relay_daily_write_budget_nearing_limit`. The remaining 20% stays reserved solely
  for `DELETE`, the alarm reaper and the local `reap-all --local` teardown, so deletion
  cannot stall on admission traffic. Signed reads write zero SQLite rows (their replay
  defence is a bounded in-memory nonce window), so a read flood cannot spend the budget or
  the reserve either. The breaker cannot be disabled: `0`, `off`,
  `unlimited` or any value below `100` is refused at startup. The counter is persisted
  every 16 rows and at the end of every mutating request, alarm pass and local reap, so a
  Durable Object eviction never restarts a sparse fleet's count at zero.
  `/v1/monovps/leases/health` reports `dailyWriteLimit`, `dailyWritesUsed`,
  `dailyWriteBudgetTripped` and `dailyWriteResetsAt`.
- `MONOVPS_RELAY_EMERGENCY_TOKEN` is read after `POOLFUSE_RELAY_EMERGENCY_TOKEN` and
  `OPERATOR_EMERGENCY_TOKEN` in the Worker and the Node runtime.
- `wrangler.toml.template` now ships the same security defaults as `wrangler.jsonc`:
  `LEASE_ONLY="true"`, `MAX_PERSISTENT="0"`, `ALLOW_CONSOLE="false"`, `MAX_VOLUMES="5"`,
  `MAX_VOLUME_GB="500"`, the write-budget knob and the emergency-token secret.
- Read `POOLFUSE_PUBLIC_KEY`, `POOLFUSE_CONNECTION_ID` and
  `POOLFUSE_RELAY_EMERGENCY_TOKEN` first in the Worker, the Docker image and the single
  executable. The legacy `MONOVPS_PUBLIC_KEY`, `MONOVPS_CONNECTION_ID` and
  `OPERATOR_EMERGENCY_TOKEN` names are read when the PoolFuse names are unset, so an
  existing relay upgrades with no configuration change. Nothing on the wire changed: the
  signing domains (`monovps-relay-*-v1`), the `x-monovps-*` headers, the `/v1/monovps/*`
  routes and every `mcbp-*` / `managed-by=monovps` marker are untouched.
- The Relay image is `poolfuse/relay`, the repository is `poolfuse/poolfuse-relay` and the
  CLI banner reads `poolfuse relay <version>`.
- The pack licence text reads `PoolFuse Relay Pack Licence 1.0`, so every shipped pack
  digest changed; `PACK-DIGESTS.json` is repinned and a customer applies the new pack
  explicitly.

## 2.2.0

### Per-relay ownership and a signed absence probe

- Every lease create now carries this relay's own `mcbp-relay=<info key id>` label or
  tag, truncated to the pack's declared value limit and to 63 characters (Hetzner's
  label-value ceiling). The local emergency reap deletes a row only when the lease is in
  this relay's ledger or the row carries this relay's marker; a row with only the global
  `mcbp-lease` marker is reported `unproven` and left alone, so two relays on one cloud
  account never delete each other's servers. `reap-all --adopt <serverId>` re-reads one
  exact pre-2.2.0 row, requires its lease marker, records it and then deletes it.
- New signed route `GET /v1/monovps/leases/{leaseId}/absence?server=<id>`. It runs the
  relay's unfiltered marker search and an exact server read and returns a signed absence
  statement, so the control plane no longer reads the `managed-by` inventory to prove
  absence. It works in lease-only mode and after the lease row was pruned.
- Inline create devices are stamped with the required label as well as the lease marker,
  so `MAX_VOLUMES` counts them cumulatively.
- `ALLOW_CONSOLE=false` now strips the pack's console fields from native create, action,
  volume and SSH-key mutation responses, not only from reads.
- Nonces are retained ten minutes past their acceptance window to narrow a wall-clock
  rollback replay; a rejected `start()` is no longer cached, and an alarm that leaves no
  stored deadline re-arms itself.
- `/v1/monovps/leases/health` reports `creating`, and `/healthz` requires an alarm while
  any creating, active or deleting lease exists.

### Local bounds, enforced by the relay

- Lease-only is the default. Only `LEASE_ONLY=false` opts a relay into native server
  and hosting-panel management, and a lease-only relay defaults `MAX_PERSISTENT` to 0.
  A relay upgraded with `LEASE_ONLY` unset becomes lease-only and changes its
  configuration pin, so the connection needs one revalidation.
- Native actions carry a class from a closed set (`power`, `rebuild`, `console`,
  `rescue`, `password`, `iso`, `disk`). Actions in the console, rescue, password and
  ISO classes are refused before any provider read unless `ALLOW_CONSOLE=true`; disk
  mutations are always refused as unsupported recovery points.
- Provider reads and list rows drop the response fields a pack declares in
  `consoleFields` unless `ALLOW_CONSOLE=true`, so a console password cannot ride
  along on a read.
- `MAX_VOLUMES` (default 5) and `MAX_VOLUME_GB` (default 500) bound volume creates and
  resizes, and every volume create spends a `CREATES_PER_HOUR` unit. Storage devices
  declared inside a create body are bounded and counted the same way; the boot-disk
  clone is only size-bounded. An inventory that cannot prove the labelled volume list
  fails the create closed.
- An optional `MAX_HOURLY_MICRO_USD` refuses a lease whose signed hourly quote is
  above it. It is a tripwire for a misconfigured or buggy control plane, not a bound
  against a compromised one; `ALLOWED_PLANS` remains the local price control.
- A blank environment value counts as unset in every runtime.

### Local operator emergency teardown

- New local endpoint `POST /v1/monovps/emergency/reap`, authenticated only by the
  customer-held `OPERATOR_EMERGENCY_TOKEN` (constant-time compare). It makes no request to
  MonoVPS, so it works while `api.monovps.com` is unreachable or dead.
- The reap lists the provider inventory through the installed pack, deletes every server
  carrying this relay's lease marker with the pack's deletion recipe, and confirms the
  provider answers `404`. Servers without the lease marker are untouched. A cascade
  dependency the relay can neither prove it owns nor adopt is left alone and reported as
  `skipped`; it never keeps the lease-marked server alive. The JSON receipt reports each
  resource (`deleted`, `pending`, `failed`, `skipped`) and is idempotent on a re-run.
  `OPERATOR_EMERGENCY_TOKEN` must be at least 16 characters; a shorter value is refused as
  if unset.
- `monovps relay init` generates a 32-byte `OPERATOR_EMERGENCY_TOKEN` locally and writes a
  private env template (`--write`, mode 600). The token is never sent to MonoVPS.
- `monovps relay reap-all --local` drives the endpoint from the CLI and exits non-zero
  until every delete is confirmed.

### Pack format 1.1.0

- `policy.serverAction` entries are `{ command, class }` objects. A missing, unknown
  or duplicate class fails validation.
- `runtime.consoleFields` is required (`[]` when a provider reads carry no console
  material) and create devices must declare their size field.
- A 1.0.0 pack no longer validates. The relay answers `503 relay_pack_invalid` until
  the customer applies the new pack; compare its hash before applying it.

### Upgrade notes

- Pack rule `relayMarkerValueMax` is new in 2.2.0 and requires relay `>= 2.2.0`: the
  relay's `rules` object is strict, so a 2.1.0 relay rejects a pack carrying it with
  `503 relay_pack_invalid`. The shipped Hetzner and DigitalOcean packs leave it unset —
  the relay already truncates its identity to 63 characters by default, which is the
  cap both providers accept — so a pack applied during a rolling upgrade keeps working
  on an older relay. Only set it for a provider whose native limit is smaller than 63.
- Set `LEASE_ONLY=false` before upgrading a relay that manages persistent servers.
  After an upgrade with `LEASE_ONLY` unset, the relay is lease-only and native reads
  and deletes of existing servers answer `403 relay_lease_only` until the variable is
  set and the connection revalidated.
- `MAX_VOLUME_GB` defaults to 500 GB: resizing an existing larger volume, creating a
  larger one, or leasing a plan whose boot disk is larger is refused with
  `403 volume_cap` until the operator raises the value.
- `ALLOW_CONSOLE` stays off by default. Enabling it also re-enables console material
  in provider reads.

### Sandbox egress (since 2.0.0)

- Provider packs move out of the relay: the relay loads exactly one signed pack
  (`RELAY_PACK` or `RELAY_PACK_FILE`) and holds no provider knowledge.
- `/v1/info` gains a signed v2 envelope plus capability headers (`config-hash`,
  `pack-hash`, split caps) and, when the installed pack carries firewall routes,
  `x-monovps-firewall: 1`.
- Sandbox egress protection: the Hetzner and DigitalOcean packs expose firewall
  read/create/update/delete and (DigitalOcean) tag routes. Writes are restricted to
  `mcbp-fw-<policy hash>[-<shard>]` names, membership is pinned to the firewall's own
  label selector or tag, and firewall lists/reads are filtered to those names.
- Lease-only relays treat the firewall routes as lease-essential.
- **Upgrade note:** adding the firewall routes changes the pack policy hash, so every
  connection revalidates once (`409 relay_policy_changed`) before protected leases
  work. Existing leases keep running.

## 1.7.0

- Advertises the largest lease TTL it accepts and enforces the pinned policy hash on
  signed requests. Superseded by 2.0.0; 1.7.x packs shipped provider data and are
  retired.

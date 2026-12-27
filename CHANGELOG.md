# Changelog

## 2.5.1

- **Flat secret-manager env support.** `SecretStore.get()` falls back to flat string
  environment variables for slots declared by the active pack (for example
  `EXOSCALE_API_KEY`, `EXOSCALE_API_SECRET`, `SCW_SECRET_KEY`, `BRIGHTBOX_CLIENT_ID`,
  `BRIGHTBOX_CLIENT_SECRET`), after `CLOUD_API_SECRETS` and `CLOUD_API_TOKEN` /
  `CLOUD_API_TOKEN_STORE` (`token` slot). Lowercase pack slots `apikey` and `keystone`
  also accept `CLOUD_API_APIKEY` and `CLOUD_API_KEYSTONE`. A fixed deny-list refuses
  `POOLFUSE_*`, `MONOVPS_*`, `OPERATOR_*`, `RELAY_*`, the Relay's own `CLOUD_API_*`
  config keys, secret-manager bootstrap tokens (`DOPPLER_*`, `OP_SERVICE_ACCOUNT_TOKEN`,
  `OP_CONNECT_*`, `INFISICAL_*`, `VAULT_TOKEN`, `VAULT_ROLE_ID`, `VAULT_SECRET_ID`,
  `SOPS_*`, `GITHUB_TOKEN`, `GH_TOKEN`, `NPM_TOKEN`), and OS/Node internals for every
  pack. Non-string Worker bindings are ignored.
- **Lazy `*_FILE` secret reads & digest-keyed OAuth caches.** Node runtime supports
  `POOLFUSE_PUBLIC_KEY_FILE`, `POOLFUSE_CONNECTION_ID_FILE`,
  `POOLFUSE_RELAY_EMERGENCY_TOKEN_FILE` (plus legacy aliases), `CLOUD_API_TOKEN_FILE`,
  `CLOUD_API_SECRETS_FILE`, and `<SLOT>_FILE` (including `CLOUD_API_APIKEY_FILE` and
  `CLOUD_API_KEYSTONE_FILE`). Files are re-read lazily on use; if a mounted file is
  transiently empty, unreadable, or invalid (including truncated JSON for a JSON-object
  slot) during atomic rotation, the last known good value is kept. `oauth-client-credentials`
  and `oauth-jwt-exchange` now key `AccessTokenCache` by secret SHA-256 digest alongside
  `apikey-exchange` and `keystone-v3`. Explicitly configured files fail fast on initial
  boot when missing, empty, or invalid; a broken or missing pack never blocks the SQLite
  reaper from starting and reaping overdue leases.
- **Log sanitization.** `node/server.mjs` and `node/sqlite-storage.mjs` emit bounded
  `{ error, code }` objects instead of raw `error.message` strings.
- **Docs, `.gitignore`, and Compose.** Added `docker-compose.yml`, ignored `relay.env` and
  `*.env`, fixed the `poolfuse/relay:2.5.1` image name and container
  `CLOUD_API_TOKEN_FILE=/run/secrets/provider-token` path in `README.md`, clarified
  `REQUIRED_LABEL=managed-by=monovps`, and added Doppler, 1Password, Infisical,
  Docker/Kubernetes `*_FILE`, SOPS, and `systemd LoadCredential=` recipes.
- All `2.5.0` packs remain 100% compatible without re-generation.

## 2.5.0

**Release order.** Publish Relay 2.5.0 FIRST, then deploy the PoolFuse API that ships the packs
naming it. A 2.5.0 relay parses every pack the released API shipped (main's 31, measured by
each release's own schema in `relay-pack-schema-matrix.test.ts`), so it serves each customer's
existing pack unchanged while the API is still old. The other order hands a 2.4.0 relay a
1.2.0 pack it refuses as `relay_pack_invalid` and a live lease it can no longer read.

- **Account identity.** A pack may declare `runtime.accountIdentity`: the one collection
  that states which cloud account the relay holds. The signed `GET /v1/relay/account`
  answers `{ "account": { "id", "organization_id"? } }` and nothing else from that read.
  It takes no query or body. With a match field exactly one row must match; without one
  the list must be non-empty and every row must state the same account. Otherwise the
  answer is `502 provider_identity_unavailable`, or `409 account_organization_required`
  when the pack needs `ACCOUNT_ORGANIZATION` and it is unset.
- `rows: "document"` declares that the answer is ONE account document, which is the one
  row (`GET /v4/account` answers `{euuid, …}` itself, `GET /v2/organization` answers
  `{id, …}`). A list answered where a document is declared is refused, and a document where
  a list is declared is refused; a document declaration carries no `listPointer` path and
  no `matchField`. Only the declared id leaves the relay: never a name, an e-mail or a
  balance from the same document.
- An image check may certify a CAPABILITY (`imageChecks[].contains`): the row's field is an
  array and must carry the value (`capabilities: ["cloud-init", …]`). A lease whose whole
  guest setup is cloud-init is refused before it buys anything when the image cannot run it.
- The packs that moved to a new version for this release declare the member they need and
  require Relay 2.5.0. Every pack a released version published keeps that version and its
  EXACT bytes (brightbox, cloudscale, gandi, vultr and ibm at 1.1.0, leafcloud at 1.2.0), so
  a relay on any of them keeps serving its pack, and `released-packs` in
  `scripts/relay-release` fails a release that changes them. A cloud whose pack needs
  `runtime.accountIdentity` gets it in a NEW pack version, not in released bytes.
- **Upgrade the relay before installing the 1.2.0 pack, or before PLACING a lease on a cloud
  whose pack now needs 2.5.0.** A relay older than 2.5.0 refuses this release's 1.2.0 packs
  as `relay_pack_invalid`, because a release that predates `rules.createAllocation` cannot
  enforce it. A customer's first step is therefore the relay, not the pack: the setup
  (`GET /v1/byok/relay-pack` `minimumRelayVersion`), the dashboard and the CLI offer the
  1.2.0 pack only to a relay reporting 2.5.0, and tell an older relay to update first.
  **A relay that holds a pack keeps serving it,** and this control plane never pushes a pack
  or rewrites the one a relay has: a connection on a released relay (2.3.0, 2.4.0) with its
  own 1.1.0 pack connects, creates, reads, extends and deletes as before, because the pack it
  holds is the one the control plane serves it. What changes is only what a NEW setup
  offers: the clouds whose pack moved are offered their 1.2.0 pack to a 2.5.0 relay alone.

- **A refused create is proven absent.** When the provider refuses a create with a readable
  `400`, `401`, `403`, `404` or `422`, no placement was accepted and the lease's marker
  lookup finds nothing, the `failed` lease carries `absenceConfirmedAt`. Timeouts, `5xx`,
  unreadable bodies and any accepted placement never do. `DELETE` on a `failed` lease that
  is still unproven looks the marker up again.
- **A teardown that leaves an item behind names the ITEM.** A guard row's own id is the
  item a customer must look for (`/id` when the pack declares no `idPointer`: a Linode
  volume, a Vultr block or reserved IP, an IBM floating IP). Relay 2.5.0 reported the
  server's id in its place (`volumes:<instance>`), which names nothing the customer can
  find. A guard row that states no own id is refused (`provider_response`) and the teardown
  retries instead of naming a wrong item.
- **A lease Relay 2.3.0/2.4.0 left `active` is still deleted after the upgrade.** TTL and
  `DELETE` write `deleting` before a teardown reads the row, so the teardown could not see
  that the row was `active`: a server that had lost its lease tag halted as
  `teardown_ownership_lost` and kept running. The proof is now recorded when the ledger
  opens, so such a server is deleted at its TTL or on `DELETE`. A lease those versions
  already marked `needs_attention` is not retried: check it in the cloud console by hand.
- **Refusals stored before the upgrade stay unproven.** Relay 2.4.0 did not record whether a
  refusal body was readable, so 2.5.0 treats every one as unreadable: those `failed` leases
  are never certified absent, by `DELETE` or otherwise. Check them in the cloud console.
- **A refused post-create step tears the server down.** A readable `400`, `401`, `403` or
  `422` to a step such as the power-on deletes the server with the lease's recipe; the
  lease ends `deleted` once that proves it gone, never `active`.
- **A lease with post-create steps is `active` only when every step finished.** A step that
  answers anything else (a `5xx`, `429`, `404`, `409`, `412`), a lost answer or a relay
  restart leaves the lease `creating`; recovery then deletes the server with the lease's
  recipe instead of adopting it. The steps are never re-run. After the upgrade, an `active`
  lease stays `active`, and a lease still `creating` on such a pack is deleted. Packs without
  post-create steps adopt a found server as before. A volume that the Scaleway volume-tag
  step never marked is not deleted (`teardown_unowned_items`): delete it in the console.
- **A create a provider's operation refuses is a refusal, not an unknown.** Some providers
  answer a create with an operation and report the refusal on it, in an answer whose own
  status is `200`. A pack may now declare `lease.createFollowUp.operationErrorPointer`,
  and `operationErrorCodePointer` with `lease.operationErrors`
  rows; a settled (`DONE`-with-error) operation is definitive whatever status it carries,
  and its refusal is that placement's outcome: the next approved placement is tried, and
  with none left the lease is failed and, when the marker lookup agrees nothing exists,
  proven absent. A settled operation whose code no row names, or that states no code, keeps the lease `creating` (`create_outcome_unknown`) for the reaper's absence
  proof. A synchronous `5xx` is still ambiguous: `rules.createErrors` only names `4xx`.
  A pack that declares neither behaves exactly as before.

## 2.4.0

- **Signed lease extension.** `POST /v1/monovps/leases/{leaseId}/extend { requestId,
  extendBySeconds }` moves this relay's own teardown alarm by the signed increment, so the
  control plane can keep a lease alive and the relay still reaps it at the deadline it holds.
  2.3.0 reserved the route and refused it (`403 path_denied`); 2.4.0 serves it.
- That route is advertised as the `x-monovps-lease-extend-seconds` capability header on
  `/v1/info`, with the same TTL window `/v1/info` already publishes. A control plane never
  moves a deadline on a relay that omits it: it refuses with `409 relay_upgrade_required` and
  nothing changes. `LEASE_EXTENSIONS=false` turns the capability and the route off.
- A negative increment is an **undo**, and it must name the forward move it reverses in
  `undoes` (the forward's `requestId`). The relay applies an undo only while that move is still
  the last one the lease applied, and otherwise changes nothing and answers the recorded lease.
  A negative increment without `undoes`, or a positive one with it, is `400 invalid_body`. An
  undo therefore can never move a deadline on its own authority, so a control plane cannot use
  one to reap a lease early. A future anti-entropy pass would use the same undo (not shipped
  yet). Every move is idempotent on the extension's `requestId`: a retry answers
  the recorded lease, and the key never appears in the lease JSON. A deleted,
  tearing-down, absent or already-expired lease is refused, and so is a forward move outside
  the advertised window.
- No pack's `minimumLeaseVersion` changes for this: the capability is a header, not a pack
  feature.
- OpenStack Keystone v3 packs may authenticate with an **application credential**
  (`methods: ['application_credential']`) instead of a password. The token is cached per
  secret value, renewed once on a `401`, and never written to logs or receipts.
- Catalog-following packs route each request to the service endpoint named in the
  Keystone catalog (`serviceEndpoints`). Every forward goes through one join and one pin:
  the target origin must be a declared catalog origin and must not be a private, loopback,
  link-local, CGN, multicast or reserved address (IPv4-mapped, IPv4-compatible and NAT64
  IPv6 forms are unwrapped and checked as IPv4). A route that matches no declared service
  goes to the pack's `serviceType` endpoint, and one whose version prefix that endpoint
  cannot serve is refused.
- New deploy-time pins for such packs: `TOKEN_ORIGIN` (the Keystone origin) and
  `CATALOG_ORIGINS` (the service origins the catalog may name).
- Packs that need these features declare `minimumLeaseVersion: '2.4.0'`; a 2.3.0 relay
  refuses them with `relay_pack_invalid`. Existing packs are unchanged.

## 2.3.0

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
  MonoVPS, so it works while the PoolFuse API is unreachable or dead.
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
  `503 relay_pack_invalid`. The shipped Hetzner and DigitalOcean packs leave it unset
  (the relay already truncates its identity to 63 characters by default, which is the
  cap both providers accept), so a pack applied during a rolling upgrade keeps working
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

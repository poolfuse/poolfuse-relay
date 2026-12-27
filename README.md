# PoolFuse BYOC relay

Run non-custodial keys for any cloud provider your signed Relay pack supports, in your
own infrastructure. Your token never leaves your relay for PoolFuse. PoolFuse sees
provider responses and can make requests within your configured policy.

The same relay source ships as a Cloudflare Worker, a Docker image and a single Linux
executable. All three keep leases and teardown in one shared implementation: the storage
and scheduler are interchangeable, and an existing Worker keeps its Durable Object
state when upgraded. The relay carries no provider packs; PoolFuse generates the pack
for your provider and you deploy it with the relay. PoolFuse never pushes a pack.
The relay source is MIT licensed, but packs are separate proprietary data: see
[Relay pack licence](PACKS-LICENCE.md).

## Zero-custody architecture, SQLite Durable Object alarms and the write budget

The relay is the only component that holds your provider credential, and it must keep
deleting after PoolFuse is unreachable. Three properties make that true:

- **SQLite-backed Durable Object alarms, not Cloudflare Cron Triggers.** The lease
  deadline, retry schedule and deletion progress live in the same SQLite-backed Durable
  Object that records the lease. The platform re-delivers a persisted alarm after an
  isolate eviction and retries a failed handler, so an accepted lease is reaped
  `at-least-once` even when no request arrives, the Worker restarts or PoolFuse never
  calls again. A Cron Trigger is a best-effort, account-wide schedule with no per-lease
  deadline, no retry contract and no durable link to the lease row; a missed tick leaves
  a server billing with nothing scheduled to delete it. The relay therefore never uses
  Cron Triggers for lease expiry.
- **An 80% daily SQLite row-write circuit breaker.** Cloudflare counts Durable Object
  SQLite writes per day (100,000 rows on Workers Free). A busy fleet that spent that
  ceiling on new leases would leave the reaper and the local emergency teardown unable to
  write a single row. The relay counts the rows every statement writes, and at 80% of the
  configured daily ceiling it refuses new lease, persistent server and volume creates with
  `503 relay_daily_write_budget_nearing_limit` (the body names `dailyWriteLimit`,
  `dailyWritesUsed` and `resetsAtUtc`). The remaining 20% is reserved exclusively for
  `DELETE`, the alarm reaper and the local `reap-all` teardown, so deletion can never
  stall on admission traffic. Signed reads are not part of that reserve either: they
  write zero SQLite rows (their replay defence is a bounded in-memory window), so a read
  flood cannot spend the budget or the reserve. The counter resets at UTC midnight, is
  persisted on
  every mutating request (so an evicted Durable Object never restarts it at zero) and
  survives a restart. Set `RELAY_DAILY_SQL_WRITE_LIMIT` to your plan's ceiling: `100000`
  is the Workers Free default, Workers Paid raises it (for example `5000000`). The
  breaker cannot be disabled: `0`, `off`, `unlimited` or any value below `100` is
  refused at startup, because the reserved 20% is what keeps deletion working. Current
  usage is in the lease health response as `dailyWritesUsed`, `dailyWriteLimit`,
  `dailyWriteBudgetTripped` and `dailyWriteResetsAt`.
- **A local emergency reap that needs no control plane.**
  `poolfuse relay reap-all --local` authenticates with the customer-held
  `POOLFUSE_RELAY_EMERGENCY_TOKEN`, lists the provider inventory through the installed
  pack and deletes every server this relay can prove it created, confirming the
  provider's `404`. It keeps working while `api.poolfuse.com` is compromised or gone, and
  it is not subject to the 80% admission breaker.

The relay runtime is MIT licensed; the packs are separate proprietary data under
[`PACKS-LICENCE.md`](PACKS-LICENCE.md). You can read, audit and self-host every line that
touches your credential, and the pack that teaches it your provider's API is a licence you
hold, not an open-source grant.

Workers Free covers evaluation fleets. Its Durable Object SQLite ceiling is 100,000 row
writes and 5 million row reads per day. A high-concurrency fleet (many parallel agents
creating and deleting leases) should run the same relay on the **$5/month Workers Paid**
plan, which raises those ceilings, and set `RELAY_DAILY_SQL_WRITE_LIMIT` to the plan's
daily row-write budget so the breaker keeps reserving the last 20% for teardown.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/poolfuse/poolfuse-relay)

## Deploy to Cloudflare (one click)

The **Deploy to Cloudflare** button clones the relay into your GitHub account,
creates the `RELAY_STATE` Durable Object and deploys the Worker. The link carries
no credential. After the deploy, add these Worker secrets in your own Cloudflare
account:

```sh
pnpm exec wrangler secret put CLOUD_API_TOKEN    # your provider token
pnpm exec wrangler secret put POOLFUSE_PUBLIC_KEY # from the PoolFuse setup screen
pnpm exec wrangler secret put RELAY_PACK         # compact gz1: value from the setup screen
pnpm exec wrangler secret put POOLFUSE_RELAY_EMERGENCY_TOKEN # local reap-all secret you generate
```

The setup screen shows the provider, API origin, pack and connection ID. You
choose `ALLOWED_PLANS` and `ALLOWED_REGIONS` yourself; an empty list is invalid:
the Docker and executable relays refuse to start, and a Worker deploys but answers
every signed request with an error. You also choose the caps. You can paste the
values into the Cloudflare dashboard or use the checked-in
[`wrangler.toml.template`](wrangler.toml.template). The deploy link is
`https://deploy.workers.cloudflare.com/?url=https://github.com/poolfuse/poolfuse-relay`.

## Set up the Worker

1. Open **Account → Non-custodial keys** in PoolFuse and copy the current signing
   public key and connection ID. From a terminal, use `poolfuse byok relay-key`.
2. Open the relay setup screen in PoolFuse and download the pack for your provider.
   It shows the pack, its stable hash, and the environment values to set. Deploy
   one Worker per provider account or project. The pack supplies the provider and
   API origin; set `CLOUD_API_ORIGIN` to the pack's origin and put the pack JSON in
   the `RELAY_PACK` secret, or point the Docker image or executable at a file with
   `RELAY_PACK_FILE`. The relay refuses a pack whose provider, origin or required
   identity sentinel does not match its environment.
3. Set `ALLOWED_PLANS` (comma-separated native plan identifiers), `ALLOWED_REGIONS`
   (comma-separated native region identifiers), `REQUIRED_LABEL` (defaults to
   `managed-by=monovps`, the internal ownership marker required by PoolFuse's relay wire
   contract; do not rename it), and the caps: `MAX_PERSISTENT` (non-lease servers,
   0–100, default 0 while lease-only is on and 3 when it is off), `MAX_LEASED`
   (leases alive at once, 0–100, default 10), `CREATES_PER_HOUR` (rolling
   60-minute create budget for servers, leases, volumes and keys, 1–1000,
   default 30), `MAX_VOLUMES` (native volumes this relay may own at once,
   0–100, default 5) and `MAX_VOLUME_GB` (largest single volume in GB, for
   creates and resizes, 1–65536, default 500). `MAX_SERVERS` is accepted for one
   release as an alias for both server caps when the new names are absent.
   The generated setup environment sets `LEASE_ONLY=true`; see
   [relay defaults and local bounds](#relay-defaults-and-local-bounds).
   If your pack declares an organization-scoped account lookup (its project list),
   set `ACCOUNT_ORGANIZATION` to your own organization id. It is the only value the
   pack's `{organization}` placeholder is filled from, it is never logged, and a
   missing or malformed value refuses that lookup rather than guessing. The
   Scaleway pack 1.2.0 needs it.
4. Supply the provider credentials and the PoolFuse public key as
   `POOLFUSE_PUBLIC_KEY`. Set `POOLFUSE_CONNECTION_ID` to the connection ID
   displayed in PoolFuse. The legacy `MONOVPS_PUBLIC_KEY` and
   `MONOVPS_CONNECTION_ID` names are still read when the PoolFuse names are unset. A pack names the credential *slots* it needs, so the
   relay accepts either form:

   - one provider token as the `CLOUD_API_TOKEN` Worker secret (the `token` slot);
   - a JSON object of named secrets as `CLOUD_API_SECRETS`, for example
     `{"AWS_ACCESS_KEY_ID":"…","AWS_SECRET_ACCESS_KEY":"…"}`. The setup screen
     lists the exact names with empty values to fill in. This covers request
     signing with a second secret, a session token, an OpenStack login, and a
     Google service-account JSON key;
   - flat environment variables matching the slot names declared by the active pack
     (for example `EXOSCALE_API_KEY` + `EXOSCALE_API_SECRET`, `SCW_SECRET_KEY`, or
     `BRIGHTBOX_CLIENT_ID` + `BRIGHTBOX_CLIENT_SECRET`), which works directly with
     `doppler run`, `op run`, `infisical run`, `sops exec-env`, and Cloudflare Worker
     secret syncing. For lowercase pack slots `apikey` and `keystone`, the uppercase
     aliases `CLOUD_API_APIKEY` and `CLOUD_API_KEYSTONE` are also accepted.
     `CLOUD_API_SECRETS` always takes precedence over flat variables. A fixed deny-list
     blocks `POOLFUSE_*`, `MONOVPS_*`, `OPERATOR_*`, `RELAY_*`, the Relay's own
     `CLOUD_API_*` config keys, and standard OS/Node internals from ever being read by
     any pack. On Workers, only non-blank string values are accepted (non-string
     bindings are ignored).

   The values are entered only into your own relay and are never sent to
   PoolFuse. A missing named slot fails closed. To use Cloudflare Secrets Store,
   bind your account's secret as `CLOUD_API_TOKEN_STORE` and remove
   `CLOUD_API_TOKEN` from `secrets.required` in your Wrangler configuration.
   Use [Cloudflare's Secrets Store binding configuration](https://developers.cloudflare.com/secrets-store/integrations/workers/).
5. A pack that declares an identity sentinel (Hetzner) needs an empty spread
   placement group labeled `mcbp-identity=<UUID>`. Create it in the provider
   project, set `SENTINEL_ID` to its numeric ID and save the UUID for
   registration. Leave the group empty. `HETZNER_SENTINEL_ID` is accepted as a
   deprecated alias for one release. The relay allows reading this one group to
   prove the provider project identity.
6. Call `GET https://<worker>.<account>.workers.dev/v1/info?nonce=<32 lowercase hex characters>`
   and copy `keyId` from the response. Submit the Worker URL and fingerprint to
   PoolFuse. Enter the Hetzner group UUID when prompted. PoolFuse verifies a fresh
   signature and checks that the provider credentials resolve to the expected account.

To deploy from a checkout, use Node.js 24 and pnpm. Run `pnpm install --frozen-lockfile`,
`pnpm typecheck` and `pnpm deploy`. Set deployment secrets in Cloudflare. Before
deploying, add `PROVIDER`, `CLOUD_API_ORIGIN`, `RELAY_PACK`, `ALLOWED_PLANS`,
`ALLOWED_REGIONS` and the caps to `wrangler.jsonc` for your account; the checked-in
configuration intentionally does not supply these required values. For a Worker, set
`RELAY_PACK` to the dashboard's compact `gz1:` value (gzip of the canonical JSON,
base64 encoded) so it fits the 5 KB per-variable limit; the downloaded plain JSON is
also accepted by Docker, the executable and `RELAY_PACK_FILE`. Applying a newer pack is
always your action: the dashboard shows the new payload, its hash and the difference
from the installed one. You are the trust anchor for the pack: compare its hash with
the one PoolFuse shows before applying it, and check the installed pack hash in relay
health.

## Relay defaults and local bounds

The relay enforces its own bounds with data it verifies itself, so a compromised
PoolFuse cannot widen what your relay allows. Four settings decide how much a
signed request can do on your provider account.

- **Lease-only by default.** `LEASE_ONLY=true` is the setting the setup screen
  generates. A lease-only relay serves leases, the autonomous reaper, and the
  provider operations needed to identify the account and start a lease. Native
  server and volume management, backups, snapshots, console and credential actions
  are disabled. Manage persistent servers or a BYOC hosting panel by setting
  `LEASE_ONLY=false`; only that exact value turns lease-only off, so a typo or an
  empty value keeps the stricter policy. A lease-only relay also defaults
  `MAX_PERSISTENT` to 0, because it creates no native servers.
- **Console classes off by default.** Every native action in a pack carries a class
  from a closed set: `power`, `rebuild`, `console`, `rescue`, `password`, `iso` or
  `disk`. The relay refuses the `console`, `rescue`, `password` and `iso` classes
  with `403 console_denied` before it reads the server or calls the provider, unless
  you set `ALLOW_CONSOLE=true`. Those classes hand out an interactive session, a
  reset credential or a rescue/ISO boot, and some answers carry a root password.
  Classes in a pack are part of the pinned pack payload, so a different
  classification means a different pack hash for you to compare and apply. The
  `disk` class (snapshots, images, backups) is always refused with
  `recovery_points_unsupported`; relay mode has no recovery mutations.
- **Console material is stripped from reads.** A pack lists the response fields
  that carry console or root-password material (`consoleFields`, for example
  `remote_access_password`). Provider reads and list rows drop every listed field
  unless `ALLOW_CONSOLE=true`, whatever the response shape. A pack must state the
  list, even when it is empty.
- **Bounded volumes.** `MAX_VOLUMES` (default 5) caps how many native volumes this
  relay may own at once, counting only volumes that carry `REQUIRED_LABEL`.
  `MAX_VOLUME_GB` (default 500) caps each create and resize. A volume create also
  spends one unit of `CREATES_PER_HOUR`, like a server, lease or key create. If
  the labelled volume list cannot be enumerated completely, or a pack's volume rows
  do not carry the label field at all, the relay refuses the create
  (`volume_inventory_unavailable`) instead of guessing.
- **Storage devices in a create body count as volumes.** A pack may let a create
  body declare extra storage devices (UpCloud does). Every created device must state
  a size within `MAX_VOLUME_GB`, counts toward `MAX_VOLUMES` together with the
  relay's existing volumes, and spends one `CREATES_PER_HOUR` unit. `MAX_VOLUMES=0`
  refuses any created device. The boot-disk clone from a template is not a volume
  create and does not count, but its size is bounded by `MAX_VOLUME_GB` when the
  pack lets the body set it, so a plan whose disk exceeds your cap is refused.
- **Optional hourly price ceiling.** Set `MAX_HOURLY_MICRO_USD` to refuse a lease
  whose signed hourly quote is above it. It is a tripwire for a misconfigured or
  buggy control plane, not a security bound: the number comes from the signed
  lease body, and a compromised control plane can sign a lower quote or an
  unlimited `maxMicros`. The local price control is `ALLOWED_PLANS`, which bounds
  which plans a lease may request at all. The control plane shows the refusal as
  `hourly_price_ceiling`; it is a durable rejection, not a relay outage.

Lease-only also defaults `MAX_PERSISTENT` to 0 and `LEASE_ONLY` is part of the
configuration pin. Upgrading a relay whose `LEASE_ONLY` is unset therefore turns
lease-only on and changes the pin: PoolFuse refuses the next signed call with
`409 relay_policy_changed`, and you revalidate the connection once to record the
new pin. Set `LEASE_ONLY=false` before upgrading if the relay manages persistent
servers. The relay prints a warning at start when `LEASE_ONLY` is unset, and
separately when `MAX_VOLUMES` or `MAX_VOLUME_GB` is unset on a relay that is not
lease-only, so the effective bounds are never silent. A blank value (`MAX_VOLUMES=`)
counts as unset in the Worker and in the Docker and executable runtime.

## Emergency teardown (local)

If PoolFuse is unreachable, compromised or gone, you can still delete every server this
relay created. The relay exposes one local operator endpoint, authenticated only by the
`POOLFUSE_RELAY_EMERGENCY_TOKEN` you hold; it never contacts PoolFuse and never accepts a PoolFuse
signature as authority.

1. Generate the token locally with `poolfuse relay init` (or `openssl rand -base64 32`).
   The token is yours: `relay init` writes it into the env file it generates, and it is
   never sent to PoolFuse, stored in the dashboard or accepted from the control plane.
2. Set it on the relay. A Worker takes it as a secret (`wrangler secret put
   POOLFUSE_RELAY_EMERGENCY_TOKEN`, or the legacy `OPERATOR_EMERGENCY_TOKEN` /
   `MONOVPS_RELAY_EMERGENCY_TOKEN` names); Docker and
   the executable read it from the environment. The
   token must be at least 16 characters (use the 32-byte value `relay init` generates). A
   relay without one, or with a shorter token, answers `503 emergency_reap_unavailable`; a
   wrong token answers `401 invalid_operator_token`. Both comparisons are constant-time.
3. Run the reap from anywhere that can reach the relay:

```sh
poolfuse relay reap-all --local \
  --relay-url https://relay.example.test \
  --emergency-token "$POOLFUSE_RELAY_EMERGENCY_TOKEN"
```

The reap lists the provider inventory through the installed pack. It deletes a server only
when it can prove the server is this relay's own: the lease is in this relay's ledger, or
the server carries this relay's `mcbp-relay=<info key id, at most 63 characters>` marker,
which every lease create has carried since 2.2.0. A row with only the global
`mcbp-lease` marker (another
relay's server on the same cloud account, or a server created before the marker existed)
is **reported as `unproven` and left untouched**; it is never guessed into ownership. A
pack-declared cascade dependency that the relay can neither prove it owns nor adopt (for
example a Primary IP with `auto_delete: false` attached to a server whose ledger entry was
lost) is **left untouched and reported under `skipped`**; it never blocks deleting the
proven lease-marked server, and the relay never deletes a resource it cannot prove. The
JSON receipt lists each resource with `conclusion` `deleted`, `pending`, `failed` or
`unproven` and any `skipped` dependencies; `confirmed` is true only when every resource is
deleted, so an unproven row keeps the command non-zero and visible to the operator.
Re-running is safe and idempotent. If the provider is slow to settle, a resource is
reported `pending`; run the same command again.

A row created before 2.2.0 has no `mcbp-relay` marker, so the reap reports it instead of
deleting it. When the operator has verified that exact row, `--adopt <serverId>` (repeat
the flag for several) makes the relay re-read it, require a valid `mcbp-lease` marker,
record it in the ledger and then delete it through the pack recipe. An adopted row is
never deleted on the flag alone.

`LEASE_ONLY=true` does not disable this endpoint: emergency teardown is the way out of a
relay that has no control plane.

## Local runtime

The relay lockfile pins Wrangler 4.82.2 and workerd 1.20260410.1. The Worker compatibility date is 2026-03-13.

Use the relay checkout's lockfile and keep its Worker compatibility date pinned.
The local restart test verifies that a pending Durable Object alarm dispatches
after the local runtime restarts. The test passed with the relay's locked `workerd`
version. The older `workerd` 1.20260312.1 missed the pending alarm after a hard restart.

## Run the relay yourself: Docker or single executable

The Worker, the Docker image and the executable are the same relay. Choose one per
provider account; do not run two against the same state directory.

The Node runtime needs the same settings as the Worker, supplied as environment
variables: `PROVIDER`, `CLOUD_API_ORIGIN`, `RELAY_PACK` or `RELAY_PACK_FILE`,
`ALLOWED_PLANS`, `ALLOWED_REGIONS`, `MAX_PERSISTENT`, `MAX_LEASED`,
`CREATES_PER_HOUR`, `REQUIRED_LABEL`, `POOLFUSE_PUBLIC_KEY`, `POOLFUSE_CONNECTION_ID`,
the provider credentials in `CLOUD_API_SECRETS` (a JSON object of named
secrets, or a file named by `CLOUD_API_SECRETS_FILE`), flat environment variables
matching the active pack's declared slots (or `<SLOT>_FILE`, plus `CLOUD_API_APIKEY` /
`CLOUD_API_KEYSTONE` and their `*_FILE` variants for lowercase `apikey` / `keystone`
slots), or, for a single token, `CLOUD_API_TOKEN` or `CLOUD_API_TOKEN_FILE`, and
`SENTINEL_ID` when the pack requires one. File variants also work for
`POOLFUSE_PUBLIC_KEY_FILE`, `POOLFUSE_CONNECTION_ID_FILE`, and
`POOLFUSE_RELAY_EMERGENCY_TOKEN_FILE` (plus legacy aliases). Every `*_FILE` secret is
re-read lazily on use without restarting the container; if a file becomes transiently
empty, unreadable, or invalid during atomic rotation, the relay keeps the last known
good value. Optional
settings are `LEASE_MIN_TTL_SECONDS`, `LEASE_MAX_TTL_SECONDS`, `LEASE_ONLY` (default
`true`), `MAX_VOLUMES`, `MAX_VOLUME_GB`, `MAX_HOURLY_MICRO_USD`, `ALLOW_CONSOLE`,
`POOLFUSE_RELAY_EMERGENCY_TOKEN` (local only; the legacy `OPERATOR_EMERGENCY_TOKEN` and `MONOVPS_RELAY_EMERGENCY_TOKEN` names are still read; see [emergency teardown](#emergency-teardown-local)),
`HOST`, `PORT` and `RELAY_PUBLIC_ORIGIN`. Set `RELAY_PUBLIC_ORIGIN` to the exact public
HTTPS origin that is registered in PoolFuse; it is required when a proxy terminates TLS.
The state database is `RELAY_DB_PATH` (default `relay-data/relay.sqlite`).

Start the container with a state volume and either an environment secret or a file
secret mounted read-only:

```sh
# Run the published image directly; keep settings in your own relay.env.
docker run -d --name poolfuse-relay --restart unless-stopped -p 8787:8787 \
  --env-file relay.env -v poolfuse-relay-state:/data \
  -v "$PWD/pack.json:/data/pack.json:ro" poolfuse/relay:2.5.1
```

To build the container from a checkout instead:

```sh
docker build -t poolfuse/relay:2.5.1 .

docker run -d --name relay --restart unless-stopped -p 8787:8787 \
  --env-file relay.env -v relay-state:/data \
  -v "$PWD/pack.json:/data/pack.json:ro" poolfuse/relay:2.5.1
```

Or use the included [`docker-compose.yml`](docker-compose.yml) with `./pack.json` and
`./relay.env`.

`relay.env` holds non-secret settings plus `RELAY_DB_PATH=/data/relay.sqlite`. Do not
commit `relay.env` or any `*.env` file (they are ignored in `.gitignore`). For a file
secret, mount the **parent secrets directory** read-only inside the container (not a
single-file bind mount, because Docker single-file bind mounts pin the host inode and
miss atomic `mv` replacements) and point `CLOUD_API_TOKEN_FILE` (or
`CLOUD_API_SECRETS_FILE` for a named-secret JSON object, or `<SLOT>_FILE` for a flat
pack slot) at the **container** path `/run/secrets/provider-token`; the file is read
lazily when accessed (never written to the database), so rotating the mounted file
takes effect on the next request without restarting the container.

```sh
docker run -d --name relay --restart unless-stopped -p 8787:8787 \
  --env-file relay.env -v relay-state:/data \
  -v "$PWD/pack.json:/data/pack.json:ro" \
  -v /etc/poolfuse-secrets:/run/secrets:ro \
  -e CLOUD_API_TOKEN_FILE=/run/secrets/provider-token poolfuse/relay:2.5.1
```

### Secret-manager pull recipes

Prefer injecting secrets at runtime from a secret manager instead of storing plaintext
tokens on disk. Multi-slot packs accept flat env names directly (and lowercase slots
`apikey` / `keystone` accept `CLOUD_API_APIKEY` / `CLOUD_API_KEYSTONE`).

**Doppler (`doppler run` and Cloudflare Workers sync):**

```sh
# Self-hosted Docker Compose (ephemeral FIFO; forwards every Doppler variable including
# custom provider pack slots without writing secrets to persistent disk or clobbering relay.env)
doppler run --mount relay.env --format env-no-quotes -- docker compose up -d

# Self-hosted Docker (flat shell env injection)
doppler run -- docker run -d --name relay --restart unless-stopped -p 8787:8787 \
  -v relay-state:/data -v "$PWD/pack.json:/data/pack.json:ro" \
  -e PROVIDER -e CLOUD_API_ORIGIN -e ALLOWED_PLANS -e ALLOWED_REGIONS \
  -e REQUIRED_LABEL -e POOLFUSE_PUBLIC_KEY -e POOLFUSE_CONNECTION_ID \
  -e CLOUD_API_TOKEN poolfuse/relay:2.5.1

# Single executable
doppler run -- ./dist/poolfuse-relay-linux-x64

# Cloudflare Workers: enable Doppler's Cloudflare Workers integration to sync
# CLOUD_API_TOKEN (or flat slot names like SCW_SECRET_KEY, EXOSCALE_API_KEY,
# EXOSCALE_API_SECRET, CLOUD_API_APIKEY) plus POOLFUSE_PUBLIC_KEY and
# POOLFUSE_RELAY_EMERGENCY_TOKEN directly into your Worker secrets.
```

**1Password (`op run`):**

```sh
# In relay.env.tpl, reference vault entries such as:
#   CLOUD_API_TOKEN=op://infra/poolfuse-relay/token
op run --env-file=relay.env.tpl -- ./dist/poolfuse-relay-linux-x64
```

**Infisical (`infisical run`):**

```sh
infisical run --env=prod -- ./dist/poolfuse-relay-linux-x64
```

**Docker / Kubernetes `*_FILE` mounts (lazy reload, no restart):**

```yaml
# Mount Secret files read-only at /run/secrets/* and point *_FILE env vars at them.
env:
  - name: CLOUD_API_TOKEN_FILE
    value: /run/secrets/provider-token
  - name: POOLFUSE_PUBLIC_KEY_FILE
    value: /run/secrets/poolfuse-public-key
  - name: POOLFUSE_CONNECTION_ID_FILE
    value: /run/secrets/poolfuse-connection-id
  - name: POOLFUSE_RELAY_EMERGENCY_TOKEN_FILE
    value: /run/secrets/emergency-token
volumeMounts:
  - name: relay-secrets
    mountPath: /run/secrets
    readOnly: true
```

**SOPS (`sops exec-env`):**

```sh
sops exec-env secrets.enc.env './dist/poolfuse-relay-linux-x64'
```

**`systemd LoadCredential=`:**

```ini
[Service]
EnvironmentFile=/etc/poolfuse-relay/relay.env
LoadCredential=provider_token:/etc/poolfuse-relay/provider-token
LoadCredential=emergency_token:/etc/poolfuse-relay/emergency-token
Environment=CLOUD_API_TOKEN_FILE=%d/provider_token
Environment=POOLFUSE_RELAY_EMERGENCY_TOKEN_FILE=%d/emergency_token
ExecStart=/usr/local/bin/poolfuse-relay
```

The image runs as the unprivileged `node` user, listens on port 8787 and declares a
healthcheck on `/healthz`.

To build a single executable for the current Linux architecture (x64 or arm64), run
`pnpm install --frozen-lockfile`, `pnpm typecheck`, `node scripts/build-node.mjs`
to check the bundle, then `pnpm build:exe`. The script bundles the relay, creates a Node
SEA blob, injects it into a copy of the Node 24 binary and prints the result under
`dist/`. It uses `npx postject` at build time, so the build host needs that package
available; the executable itself has no package-manager or repository dependency. Build
on each target architecture; do not copy an x64 binary to an arm64 host. Run it with
`--version` to check the artifact, then start it with the same environment variables as
the container.

```sh
# Build and print the version in one line on a Linux x64 or arm64 host.
git clone --depth 1 https://github.com/poolfuse/poolfuse-relay.git \
  && cd poolfuse-relay && corepack pnpm install --frozen-lockfile \
  && node scripts/build-executable.mjs

# Start it with your own relay.env (the token is read from that file, not this command).
set -a; . ./relay.env; set +a
./dist/poolfuse-relay-linux-$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/')
```

The Node runtime stores state in SQLite with WAL and `synchronous=FULL`, so a committed
lease deadline survives a crash. One process owns the database: the relay holds a
kernel POSIX lock on a small companion database for its whole lifetime, so a second
process or container that mounts the same volume refuses to start instead of running a
second reaper. The lock is released by the kernel when the holder exits, including
SIGKILL, so there is no stale-lock cleanup and no PID heuristic. POSIX file locking is
required: network filesystems that do not provide it correctly are not supported for
relay state.

On start, before it accepts a request, the relay tries every lease whose deadline
passed while it was down through the same provider-confirmed absence path as a normal
expiry. The sweep tries each due lease at most once within a 10-second budget, then
starts listening; the normal timer continues immediately with anything the budget did
not reach, with the usual backoff. **While a self-hosted relay is down it cannot delete
servers; the sweep runs at the next start**, and the provider keeps billing in the
meantime. Keep the state volume and token available until cleanup is confirmed.

`/healthz` returns 503 only when the ledger cannot be read or a lease has been due for
minutes with no reaper run and no timer that fires inside that window. A halted lease
(`needs_attention`) or clock drift does not fail it, because restarting cannot fix
either. A failed alarm (including a storage write error while consuming or re-arming
it) is retried in memory with a doubling backoff capped at 60 seconds until the reaper
succeeds, and a restart recomputes the alarm from the ledger.

Lease time is a monotonic projection. On Linux it follows time since boot including
suspend (`/proc/uptime`), so a suspended machine or VM does not freeze lease deadlines;
`process.hrtime` is only the fallback where `/proc` is unavailable. A wall-clock jump
alone cannot move lease time forward or back. If the wall clock was behind at start and
NTP corrects it forward, the relay waits for independent evidence: a signature-verified
control-plane request whose timestamp agrees with the wall clock re-anchors it. Until
then the difference is logged once and reported as `clock.driftMs` in the lease health
response. A wall jump that the signed timestamp contradicts is ignored. The projection
survives a restart while the machine's monotonic clock is continuous; after a machine
reboot it restarts from the wall clock. If the host clock was ahead when the relay
started, deletion still happens one TTL after creation in real time, but `createdAt`,
`expiresAt` and the health timestamps are shifted relative to true time. Even then
teardown only ever deletes a server that carries this lease's own marker, and unknown
servers are never touched.

## Update an existing Worker

Hetzner leases require version 1.3.0 or later. DigitalOcean leases and native volumes
on either provider require version 1.4.0 or later. Regular server creates require
version 1.2.1 or later. Upgrade Hetzner relays to 1.4.0 to use multiple plans
and regions and the expanded TTL range. Version 1.6.0 rejects every signed request
that does not carry the pinned policy hash. Version 1.7.0 accepts seven-day leases,
sweeps overdue leases at start and advertises its effective maximum in the
`x-monovps-lease-max-ttl-seconds` response header. The header is not part of the signed
body, so a PoolFuse control plane that predates it keeps reading the relay and simply
assumes a 24-hour maximum until it is updated; no relay/control-plane release order is
required for the bound. Upgrading changes the policy hash, because the hash covers the
protocol version, pack and TTL bounds. PoolFuse refuses lease calls on a connection whose
pin no longer matches with `409 relay_policy_changed`; revalidate the connection once
after the upgrade to record the new pin, and again after any change to
`LEASE_MIN_TTL_SECONDS`, `LEASE_MAX_TTL_SECONDS`, the split caps, `LEASE_ONLY`,
`MAX_VOLUMES`, `MAX_VOLUME_GB`, `MAX_HOURLY_MICRO_USD` or `ALLOW_CONSOLE`. The current
release makes lease-only the default and adds the console, volume and price bounds, so
an upgraded relay with `LEASE_ONLY` unset becomes lease-only and needs one re-pin; set
`LEASE_ONLY=false` before upgrading if it manages persistent servers. From an updated checkout, carry
forward your Worker configuration, run `pnpm install --frozen-lockfile`, then run `pnpm deploy`
against the same Worker. Preserve the `RELAY_STATE` Durable Object namespace, connection ID,
signing keys and provider token. The existing PoolFuse connection and fingerprint can be
reused. Check the version reported by `/v1/info` and revalidate the connection before
submitting a new order.

### Pack 1.1.0 and the MAX_VOLUME_GB default

This release also changes the pack format: every `serverAction` entry now carries a
class, `runtime.consoleFields` is required, and a pack that declares create devices
must name their size field. A 1.0.0 pack therefore fails validation and the relay
answers `503 relay_pack_invalid` until you apply the new pack from the dashboard.
Compare the new pack hash before applying it, as usual; the class list is part of
that hash. Leases created before the upgrade keep the pack they were created with,
so teardown still works.

`MAX_VOLUME_GB` defaults to 500 GB. A resize or a create of a larger volume is
refused with `403 volume_cap` until you set a higher value, and an UpCloud plan
whose boot disk is larger than the default is refused for the same reason. Set
`MAX_VOLUME_GB` to the largest volume or boot disk you actually use before
upgrading.

### Account identity (Relay 2.5.0)

PoolFuse connects some clouds only through an account identity that the pack
declares: Relay 2.5.0 with the Scaleway or Civo pack 1.2.0. The relay reads the
declared collection from the cloud and answers `GET /v1/relay/account` with the
account id, and the organization id where the pack names one. It returns nothing
else from the account, and refuses when the cloud states no identity or two
different ones. To update: deploy Relay 2.5.0, replace the pack with the one from
the setup screen, set `ACCOUNT_ORGANIZATION` for Scaleway, then validate the
connection again.

**The pack you already run keeps working.** A pack version that a released relay
published is never changed, and PoolFuse only offers a new pack to a relay whose
release can read it: the setup screen names the relay version to install first
(`minimumRelayVersion`) and the login shows "Update the relay to 2.5.0" instead of
"Update available" while a relay is older. Nothing about a running lease changes
until you upgrade the relay and apply the pack yourself.

## Check lease readiness

Lease-only is the default deployment: a lease-only Worker allows signed leases,
the autonomous reaper, and the provider operations required to identify the
account and start a lease. It disables ordinary server and volume management,
backups, snapshots and console access. Use a dedicated Worker for leases if you
also manage persistent resources; that Worker sets `LEASE_ONLY=false`. PoolFuse
shows the mode reported by the relay's signed guardrails under **Check relay
health**.

After connecting your relay, choose **Check relay health** under **Account → Non-custodial keys** to verify
its identity and check the lease reaper. If the check reports overdue leases
or a reaper error, review the relay and check the affected servers directly in
your provider dashboard. Preserve the Worker and its Durable Object state when
updating the relay.

## Authority and failure behavior

Every provider request requires a PoolFuse Ed25519 signature. The signed message
binds the HTTP method, path, query, SHA-256 body digest, timestamp, nonce, relay
origin, PoolFuse connection ID and signing key ID. The Worker accepts at most 60 seconds of clock skew.
A SQLite-backed Durable Object records each authenticated mutating nonce before provider
I/O. Signed reads are replayed against a bounded in-memory nonce window instead, because a
read must write zero SQLite rows and must never spend the budget the teardown reserve
protects. That storage backend is available on Workers Free. The same object keeps the
relay's info-signing key and serializes create reservations. Preserve its namespace
when changing the code or signing keys. To rotate the PoolFuse key, set
`POOLFUSE_PUBLIC_KEY` to a comma-separated list containing both old and new public
keys. Remove the old key after PoolFuse has switched.

The relay enforces allowlisted operations, validates creates against the configured
plans and regions, and checks server ownership before writes. The server maximum
applies to allocations through this Worker, including stopped servers and uncertain
creates. A slot whose create response was lost remains reserved until the matching
server is observed and later confirmed absent. If the provider never created it,
check your provider inventory before replacing the relay namespace and pin.
The pilot includes managed server and billing-relevant dependency observations, SSH
key operations, power and rebuild, telemetry and public catalog reads. Actions in the
`console`, `rescue`, `password` and `iso` classes are available only when the operator
sets `ALLOW_CONSOLE=true`: their answers carry an interactive provider login, a reset
credential or a rescue boot, and sometimes a root password. Provider reads drop the
console fields a pack declares unless that setting is on. Direct
account, DNS, billing, token, project and unrelated resource requests are denied.

When allocating a server, PoolFuse uses the fixed `monovps-no-password` protocol public key
to suppress provider-generated password delivery. The private key was generated
as non-extractable and was never retained. The relay permits registration of that
exact public key under the fixed name and lets the adapter reuse it. The customer
chooses an SSH public key or an initial root password for guest access.

The relay has no snapshot, backup or restore mutations. They answer
`403 recovery_points_unsupported`. Use a vault connection for copy, snapshot,
backup and restore operations: only the vault can authorize those billable
provider mutations. The relay still performs the scoped image, backup, volume,
IP and load-balancer reads that the deletion manifest needs, and it keeps
rebuild from a public image.

If the relay becomes unreachable, servers keep billing on your provider account.
PoolFuse pauses new creates. Spending limits, traffic auto-stop and orphan cleanup
cannot act through the disconnected relay. Use the provider's dashboard to stop
or delete servers if needed. Restore the same Worker and key pin, then verify the
connection before resuming management.

## Lease expiry and recovery

The relay supports the servers and volumes its installed signed pack describes; the
pack is what names the provider and its API, so this README does not enumerate
providers. Choose any plan and region listed in `ALLOWED_PLANS` and `ALLOWED_REGIONS`.
PoolFuse accepts leases from 300 seconds to 2592000 seconds (5 minutes to 30 days).
The relay defaults to the same range and advertises the effective maximum in the
`x-monovps-lease-max-ttl-seconds` response header and in the lease health response. Set `LEASE_MIN_TTL_SECONDS` and
`LEASE_MAX_TTL_SECONDS` to narrow the range for your relay.

The relay stores the deadline and arms a Durable Object alarm before it submits
the create to the provider. The alarm runs independently of PoolFuse and your CI
runner. The pack decides how a lease is marked (a label, a tag or the server name)
so the relay can recover a lost create response. It starts deletion at expiration
or when it receives a delete request. Leases count toward `MAX_LEASED` until
the provider reports the exact ID absent and the marker search is empty. Native
servers that are not leases count toward `MAX_PERSISTENT`. Each lease keeps the
exact pack it was created with, so a later pack change cannot alter its recipe; a
lease that has been in error for over an hour moves once to the current pack.

A lease becomes overdue five minutes after its deadline if cleanup is still
pending. The relay retries with backoff and continues every 15 minutes after the
initial retries. A revoked token or disabled relay can leave the server running
or billing. Keep the Worker, its Durable Object namespace and provider token
available until cleanup is confirmed.

If you lose the relay or its provider token, find the server in your provider's
console by the lease marker the pack writes and in the PoolFuse dashboard by its
lease ID. Verify the server and its configured relay marker before deleting it,
then repeat the search to verify that the server is gone. Restoring the same
Durable Object namespace with a valid token lets the relay verify absence and
release the slot.

## Native volumes

Protocol 1.4.0 supports listing, creating, reading, attaching, detaching,
resizing and deleting native volumes. The relay stamps `REQUIRED_LABEL` (or the
corresponding `<key>:<value>` tag, as the pack declares) on the volumes it owns.
It checks the marker before returning or mutating a volume and limits
creates to `ALLOWED_REGIONS`. Use the same relay connection for the volume and
its server. Volumes have an independent lifecycle and are billed by the
provider while detached.

Volume creates and resizes stay inside the relay's own caps: `MAX_VOLUMES` bounds
how many labelled volumes the relay may own, `MAX_VOLUME_GB` bounds each create and
resize, and every create spends one unit of `CREATES_PER_HOUR`. A create answers
`403 volume_limit` when the count is at the cap, `403 volume_cap` when the size is
above the ceiling, and `502 volume_inventory_unavailable` when the labelled volume
list cannot be enumerated completely. Devices a create body creates itself count the
same way: each one is a volume, so it is bounded and counted, and `MAX_VOLUMES=0`
refuses any. Lease-only Workers refuse native volume management entirely; create
volumes through a Worker with `LEASE_ONLY=false`.

## Release ordering (Relay 2.0.0)

Deploy the control plane with 2.0 pack support **before** publishing Relay 2.0.0.
Relay 2.0.0 reports a `configHash` instead of the 1.x policy hash, so a control plane
older than that release sees a policy change and halts affected lease workflows. Once
2.0.0 is published, never roll the control plane back below the first release that
supports 2.0 packs: only that release can re-pin a 1.x connection to a 2.0 relay.
The relay itself is rolled out per customer and never pushed by PoolFuse.

## Verify this release

Release artifacts are built by GitHub Actions, which records build provenance and a Sigstore keyless signature next to the tarball. Verify a downloaded tarball before installing it:

Set `REPOSITORY` to the GitHub owner and repository containing the release.

```sh
gh attestation verify poolfuse-relay-<version>.tgz --repo "$REPOSITORY"

cosign verify-blob \
  --bundle poolfuse-relay-<version>.tgz.bundle \
  --certificate-identity-regexp "^https://github.com/${REPOSITORY}/.github/workflows/release.yml@" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  poolfuse-relay-<version>.tgz
```

MIT license.

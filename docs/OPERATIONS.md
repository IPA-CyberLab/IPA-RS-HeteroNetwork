# Operations Runbook

This runbook covers the current operational path for a Linux-first HeteroNetwork deployment.

## Bootstrap A Public Node

Generate an issuer key, bootstrap services, and a first join token:

```bash
umask 077
head -c 32 /dev/urandom | base64 > ./control-plane-operator-api.token
ipars init \
  --public-endpoint 203.0.113.10:51820 \
  --issuer-private-key-path ./issuer.key \
  --issuer-key-id root \
  --control-plane-operator-api-bearer-token-path ./control-plane-operator-api.token \
  --allowed-route 10.250.0.0/16 \
  --unlimited-uses \
  --spawn-daemons \
  --daemon-state-dir ./heteronetwork-state
```

With `--spawn-daemons`, spawned services receive only a fixed system `PATH` and `C` locale rather than the operator's full environment. `init` passes the selected Control Plane listener to Signal and waits for each service's `/healthz` endpoint before returning; `--daemon-ready-timeout-seconds` bounds that wait. If a service exits or never becomes ready, already-started services are terminated and the per-service log path is included in the error. Relay provisioning is enabled by default: `init` creates an owner-only relay-agent state/token and starts a dry-run relay-agent after the core services are ready; it registers the same relay Node ID used by the UDP Relay and keeps the capability fresh through signed heartbeats. The Control Plane receives the operator credential by file path, not token value in argv. Its policy and metric routes are absent when no operator credential is configured. The bootstrap state directory and `logs/` directory are made owner-only, and service log files must be regular, non-symlink, non-hardlinked owner-only files. Without `--spawn-daemons`, run the emitted `iparsd control-plane`, `iparsd signal`, `iparsd stun`, `iparsd relay`, and relay-agent commands manually or under systemd. Pass `--disable-relay` only to omit relay permission and Relay/relay-agent service bootstrap.

All file-backed daemon Bearer credentials must be direct regular files with one hard link, an owner-read bit, and no group or world permissions. Use mode `0400` or `0600`; the `umask 077` examples in this runbook create compliant files. The daemon rejects a final symlink component and verifies file identity across open/read, so mount the credential file itself rather than a symlink managed outside the deployment's trust boundary.

Default relay provisioning creates or validates the owner-only relay admission credential at `--relay-admission-bearer-token-path` or `<daemon-state-dir>/relay-admission.token`, with or without `--spawn-daemons`. The value is passed to Relay and relay-agent by file path only and is never included in daemon argv or JSON output. `--disable-relay` omits this credential, Relay endpoints, and Relay/relay-agent service bootstrap.

Signal metrics also require a distinct operator token. For a manually supervised Signal service, generate one with `umask 077`, pass `--operator-api-bearer-token-path /etc/heteronetwork/signal-operator-api.token`, and configure the same credential in the metrics scraper. If omitted, Signal metric routes remain absent while health and signed protocol routes continue operating.

STUN HTTP metrics require another distinct token through `iparsd stun --operator-api-bearer-token-path /etc/heteronetwork/stun-operator-api.token`. Omitting it removes only `/metrics` and `/v1/metrics`; UDP Binding, RFC5780 probes, and `/healthz` remain available.

Signal must be able to reach at least one control-plane API to authenticate node registrations. Configure repeated `iparsd signal --control-plane-url http://control-plane-a:8443 --control-plane-url http://control-plane-b:8443` values, or the comma-delimited `HETERONETWORK_SIGNAL_CONTROL_PLANE_URLS` environment variable. The default authenticated-membership TTL is 90 seconds; agents refresh every 30 seconds. Tune it with `--node-auth-ttl-seconds` or `HETERONETWORK_SIGNAL_NODE_AUTH_TTL_SECONDS` between 1 and 3600 seconds, keeping it above the refresh interval and consistent across redundant Signal instances.

## Deploy Active-Active Public Nodes

Use the units and environment contract in [`deploy/systemd`](../deploy/systemd/README.md) on at least two independently reachable, enrolled machines. Both Control Planes must use the same cluster ID, issuer public key, policy, and PostgreSQL database. Each machine uses a unique service instance and Relay node ID, sets both `HETERONETWORK_SERVICE_OWNER_HOST_ID` and `HETERONETWORK_SERVICE_OWNER_NODE_ID` to its registered Node ID, and advertises only its reachable Control Plane, Signal, STUN, Relay, and Web UI URLs. Leases without a healthy, publicly reachable registered owner are excluded from the service directory and HA counts. A Control Plane requires at least one advertised endpoint and may publish a partial lease, but the aggregate directory is not distributed as an authoritative bootstrap replacement unless it contains Control Plane, Signal, and STUN. Keep the issuer private key offline; public nodes need only the public key.

To expose **Add device** in the Web UI, create a separate enrollment signer and
install the same root-owned key as
`/etc/credstore/node-enrollment-issuer.key` on every Control Plane replica. The
packaged unit imports that file with systemd `LoadCredential=` so only the
Control Plane receives a readable copy. Configure
`HETERONETWORK_NODE_ENROLLMENT_ENABLED=true`, a distinct
`HETERONETWORK_NODE_ENROLLMENT_ISSUER_KEY_ID`, the bounded
`HETERONETWORK_NODE_ENROLLMENT_MAX_TTL_SECONDS`, and the release artifact path in
`HETERONETWORK_NODE_ENROLLMENT_BINARY_PATH`. Set
`HETERONETWORK_NODE_ENROLLMENT_CLI_BINARY_PATH` to the matching `ipars` release
artifact; node installers verify and install both binaries. Do not copy the root
issuer private key to these nodes. A direct non-systemd invocation must instead set
`HETERONETWORK_NODE_ENROLLMENT_ISSUER_PRIVATE_KEY_PATH`. Enrollment issuance
also reads the cluster-wide, owner-only Relay admission credential selected by
`HETERONETWORK_RELAY_ADMISSION_BEARER_TOKEN_PATH`. Use the same credential on
every Relay replica; relay-enabled install scripts place it and the Agent
systemd drop-in automatically on joining nodes. Enrollment issuance requires
authenticated management access
and two distinct active URLs for Control Plane, Signal, and STUN, plus two Relay
URLs when relay permission is requested.

The public-services autopilot applies the same rule to automatically promoted
Control Planes. It enables enrollment only when the root-owned
`/etc/credstore/node-enrollment-issuer.key` and
`/etc/heteronetwork/agent-relay-admission.token` are both present with mode
`0400` or `0600`; otherwise that replica remains verification-only. Provision
the same dedicated signer on at least two promoted public nodes when enrollment
must survive a node failure.

Local roles have independent failure boundaries. Signal uses `signal-services.env` and authenticates through the active remote Control Plane directory; STUN uses `udp-services.env`; Relay reports its own live capability. The Agent publishes healthy Signal/STUN/Relay endpoints in a signed 45-second heartbeat lease. The local Control Plane alone requires PostgreSQL and renews its separate lease. Losing SQL or public HTTPS therefore does not stop the traversal and signaling roles. A failed endpoint disappears from `/v1/admin/services` after its lease expires. Deploy the three-member private PostgreSQL quorum described in [`POSTGRES_HA.md`](POSTGRES_HA.md); a single database on a public host still makes Control Plane failover asymmetric.

Mint join tokens from the active directory instead of manually copying endpoint lists:

```bash
ipars token create \
  --service-directory-url https://public-a.example:8443 \
  --control-plane-operator-api-bearer-token-path ./control-plane-operator-api.token \
  --issuer-private-key-path ./issuer.key \
  --issuer-key-id root \
  --allowed-route 10.250.0.0/16 \
  --unlimited-uses
```

The command requires two active endpoints for Control Plane, Signal, STUN, and Relay by default. `--disable-relay` is the only opt-out and disables relay permission, so Relay endpoints are not required. `--allow-degraded-service-directory` exists for deliberate disaster recovery, not routine provisioning. Signed token entries are initial-discovery seeds only. Agents persist the first core-complete directory learned from registration, heartbeat, or peer-map responses as the authoritative endpoint set; subsequent complete directories replace it across Control Plane, Signal, and STUN consumers, and retired token or static entries are not retained.

The Web UI workflow performs the same HA directory check, signs and records the
token in the shared ledger, and returns a Linux x86_64 install command. The
generated installer checks root/systemd prerequisites, downloads the pinned
daemon through the still-active token, verifies SHA-256, enrolls once into an
owner-only state file, deletes the token, and enables the Agent service with an
event-driven conntrack detector that activates lazy peers on first traffic. A
single-use token cannot download the artifact again after its successful join;
expired, revoked, exhausted, or unknown tokens are rejected.
Relay admission is configured by default. To opt a node out explicitly, append
`--disable-relay` to the returned command, or run a downloaded script as
`sudo sh install-heteronetwork.sh --disable-relay`.
Automatic public-service promotion is also enabled by default. A joined node
advertises its VPN-reachable Control Plane and Web UI plus public STUN and Relay
services while its Agent reports a fresh directly reachable public
classification and its Relay and PostgreSQL HA dependencies are healthy. It
adds Signal only while the local public HTTPS gateway probe succeeds. A gateway
failure therefore withdraws Signal but leaves STUN and Relay running; losing a
base prerequisite withdraws the remaining services.
Append `--disable-public-services` only for an explicit node opt-out.

For a node behind persistent one-to-one or port DNAT, append
`--mapped-public-ip <public-ip>` to the generated install command:

```bash
sudo sh install-heteronetwork.sh --mapped-public-ip "$PUBLIC_IP"
```

Set `PUBLIC_IP` to the node's actual globally routable DNAT address. The
declaration is not trusted by itself. The Agent emits `mapped_public` only
while STUN observes the same globally routable IP through a stable
endpoint-independent mapping; an address mismatch or repeated discovery
failure withdraws its public candidate. Forward the configured public UDP
ports to the node's matching listeners: `51820` for WireGuard, `18445` for
Relay, and `19444` for STUN. Those UDP services do not require the public HTTPS
gateway route; only public Signal promotion requires TCP `443`.

The Linux enrollment form also has **ポート設定**. Declare each service's local
listen port and, when different, its public router port. The same settings are
available on the generated command or downloaded script:

```sh
sudo sh install-heteronetwork.sh \
  --wireguard-listen-port 30100 --wireguard-public-port 40100 \
  --relay-listen-port 30101 --relay-public-port 40101 \
  --stun-listen-port 30102 --stun-public-port 40102 \
  --https-listen-port 8443 --https-public-port 9443
```

For this example, forward public UDP `40100/40101/40102` to local UDP
`30100/30101/30102`, and public TCP `9443` to local TCP `8443`. Configure those
router/firewall rules separately. Unspecified listen ports keep the defaults
`51820/18445/19444/443`. A blank public port in the form, or `--*-public-port auto`
on the command, uses the listen port for Relay/STUN/HTTPS and the actual STUN
observation for WireGuard. An explicit WireGuard public port is an expectation,
not a fabricated candidate: automatic public services are withdrawn if STUN
observes a different port. UDP listeners must be distinct and must not conflict
with the Agent's internal DNS/probe/transit listeners.

The authenticated `POST /v1/admin/enrollment` API accepts an optional `ports`
object. For example, `{"relay_listen_port":30101,"relay_public_port":40101}`
changes only Relay. Supported names are `{wireguard,relay,stun,https}_listen_port`
and `{wireguard,relay,stun,https}_public_port`; public ports may be `null` for
automatic selection. Invalid ranges, duplicate UDP ports, internal listener
conflicts and unknown fields are rejected. Older requests without `ports`
continue to work. Both returned installer delivery methods carry the declaration.

Enrollment saves the profile in the root-owned, mode-0600
`/etc/heteronetwork/node-ports.env` and installs the Agent's `06-node-ports.conf`
systemd drop-in. Relay/STUN listeners and the advertised service URLs use this
profile, including IPv6 addresses and different public/local ports. Reboots and
automatic `--promote-existing` runs retain it; a failed installation restores the
previous profile together with the Relay transaction. Subsequent enrollment
declarations override the saved profile, and explicit command arguments override
the declaration in a downloaded script.

Changing HTTPS's application port does not change ACME's external validation
ports. The automatic IP certificate still needs public TCP `80` (HTTP-01) or
`443` (TLS-ALPN-01) routed to its corresponding local challenge listener. With
neither reachable, automatic public HTTPS cannot become healthy. See Caddy's
[HTTPS port option](https://caddyserver.com/docs/caddyfile/options#https-port)
and [ACME challenge options](https://caddyserver.com/docs/caddyfile/directives/tls).
The VPN Signal, Relay and STUN roles retain their independent health checks.

An idle ACL-visible peer remains installed in WireGuard as a passive quarantine
entry with its overlay `/32` AllowedIP and host route, a loopback discard hold
endpoint, no keepalive, and a public key distinct from the advertised real peer
key. The host route selects the overlay source address for the first socket,
and the local hold endpoint keeps that socket retryable without sending a
handshake outside the host. The quarantine key also prevents an incoming real
peer packet from reactivating the entry through WireGuard endpoint roaming. On
activation the Agent replaces the quarantine entry with the real peer at the
selected endpoint, resetting any hold-endpoint handshake timer. The initiating
Agent publishes the actual local packet-activity timestamp as a bounded marker in its signed
path snapshot; any healthy Control Plane instance returns a fresh marker as an
intent to the target Agent, which immediately wakes its Signal and peer-map
loops. This reciprocal activation allows the first one-sided flow to establish
a path without keeping an all-to-all set of active sessions. The intent expires
with the cluster lazy-connect idle timeout, a repeated or remote intent is never
republished as new local activity, and the Agent excludes its configured UDP
peer-probe port from packet-flow activation.
Conntrack-backed detectors use only the initiating/original tuple, so inbound
reply tuples do not wake an otherwise idle peer.
Tailscale routing-bypass traffic marked `0x80000/0xff0000` is likewise counted
as `internal_control_traffic` and cannot trigger a path. The event detector also
uses `NETLINK_SOCK_DIAG` to recognize marked UDP source sockets when their
locally NATed conntrack entry itself remains unmarked.
Once an initiator establishes the authenticated WireGuard receive path, its
first valid wake-intent peer-probe request wakes a passive target without
waiting for the next heartbeat. The Agent emits wake intent only for recent
local application activity, sends it after a short endpoint-application bound,
and does not wait for pre-existing handshake evidence. Quality-only probes and
probes from a remotely activated peer do not extend either peer's idle timeout.

The generated Agent service uses conntrack NEW/UPDATE events plus a one-second
bounded counter reconciliation. Event delivery handles new flows immediately;
the counter pass catches traffic on a conntrack entry that existed before an
Agent restart. Its first snapshot is baseline-only, so an unchanged stale entry
does not wake a peer.

Before declaring failover ready, verify both public APIs report two active instances and `ipars_control_plane_ha_ready 1`. Stop `ipars-public-node.target` on one host, wait one lease TTL, and verify the survivor reports one instance, existing WireGuard traffic continues, and a fresh Agent can register using the previously minted HA token. Restart the target and require HA readiness to return to `1`.

Revoke a join token with the same trusted issuer key family used to mint it:

```bash
ipars token revoke \
  --control-plane-url https://203.0.113.10:8443 \
  --cluster-id <cluster-id> \
  --nonce <token-nonce> \
  --issuer-private-key-path ./issuer.key \
  --issuer-key-id root
```

The control plane accepts only fresh Ed25519-signed revocations from its configured issuer key ring. Keep overlapping old/new issuer public keys configured until tokens from the old key no longer need revocation. The nonce does not need to have joined before this command: the store persists a tombstone and rejects a later first admission. Redundant Control Planes serialize issue, admission, and revocation for each cluster/nonce with an SQLite writer transaction or PostgreSQL transaction advisory lock. A concurrent join is either recorded before revocation or rejected after it, and `RevokeTokenResponse.record` is absent until full token claims are observed.

Join-token signatures must be canonical standard Base64 encoding of exactly one 64-byte Ed25519 signature, which is 88 encoded bytes including padding. CLI, Agent, verifier, and Control Plane inputs reject malformed, non-canonical, wrong-length, and oversized signature envelopes before issuer lookup or verification. Cluster, issuer, key, role, nonce, claim-tag, and policy-tag identifiers are capped at 255 bytes and must use path-safe ASCII. Claim and policy tag sets are each capped at 64 entries. Policy route allowlists are capped at 256 safe canonical, unique, non-overlapping CIDRs. The validity window must be positive and cannot exceed the 30-day TTL plus the CLI's 5-second `not_before` skew allowance. Bootstrap lists are capped at 32 endpoints total and 8 per service kind; each URL is capped at 2048 bytes and must be an absolute typed endpoint without userinfo, query, fragment, control characters, unusable numeric addresses, or normalized duplicates. Agents cap each selected STUN set at 8 unique usable resolved socket addresses; publish multiple independent globally routable endpoints within these bounds for self-hosted discovery and failover.

The same 88-byte canonical signature envelope applies to heartbeat, WireGuard key rotation, node removal, token revocation, direct Control Plane node queries, and Signal upsert/path/hole-punch requests. A malformed or oversized envelope is rejected as an input-shape error rather than retried as an authentication failure; inspect the service response and correct the producer or transport encoding before retrying.

All Ed25519 identity/issuer and WireGuard private/public keys must be canonical standard Base64 encoding of exactly 32 bytes, or 44 encoded bytes including padding. Control Plane startup rejects malformed, oversized, non-canonical, wrong-length, or weak primary/trusted issuer public keys. Registration and rotation reject weak Ed25519 or low-order WireGuard public keys. Agent state load/save verifies both private-to-public derivations, the identity-derived node ID, and timestamp order; an inconsistent state file is not repaired automatically because choosing one conflicting key as authoritative could silently change node identity or data-plane credentials. Restore the complete state from backup or remove it and perform an intentional fresh join.

## Join Nodes

Before placing credentials or starting the service, validate the intended host runtime with the same data-plane flags:

```bash
iparsd agent \
  --preflight-only \
  --runtime-backend linux-command \
  --apply-peer-map \
  --wireguard-backend kernel-netlink \
  --route-backend kernel-netlink \
  --linux-netns edge-a
```

Preflight-only validates static settings plus required commands, capabilities, forwarding sysctls, netlink protocols, sockets, files, and namespace entries. It exits before reading join/API credentials, creating the Agent state file, contacting STUN/control/Signal, mutating the data plane, or binding a listener. Credential validity and service reachability are therefore still checked by normal startup.

Use file-backed tokens for agents:

```bash
iparsd agent \
  --join-token-path /etc/heteronetwork/join.token \
  --state-path /var/lib/heteronetwork/agent.json \
  --runtime-backend linux-command \
  --apply-peer-map
```

The Agent prefers globally routable STUN endpoints from its persisted service
directory and signed token. A directory containing only private or
`100.127.0.2/10` endpoints cannot reveal the Internet-facing address, so the
default binary falls back to these configurable public probes:

```bash
iparsd agent \
  --public-stun-url udp://stun.cloudflare.com:3478 \
  --public-stun-url udp://stun.cloudflare.com:53 \
  --join-token-path /etc/heteronetwork/join.token \
  --apply-peer-map
```

Set `HETERONETWORK_AGENT_PUBLIC_STUN_URL` to a comma-separated replacement.
Use `--disable-public-stun-fallback` only for an offline/private lab; such a
node can still report local candidates but cannot be classified as public.
Explicit `--stun-server IP:PORT` values override automatic source selection.
The Web UI shows `Private` rather than `Public` when a no-NAT observation uses
RFC1918, CGNAT/Tailscale, loopback, link-local, documentation, benchmarking, or
another special-purpose address.

Self-hosted public STUN services should set
`HETERONETWORK_STUN_ALTERNATE_LISTEN` and expose both UDP listeners. Agents use
the RFC 5780 `OTHER-ADDRESS` response to probe the alternate listener with the
same socket, so one reachable public service is sufficient to classify NAT
mapping and filtering behavior. Multiple public services remain necessary for
control-plane and STUN failover.

For one-shot CLI provisioning, persist the generated node credentials before
starting the Agent daemon:

```bash
ipars join "$(cat ./join.token)" \
  --state-path /var/lib/heteronetwork/agent.json
iparsd agent \
  --state-path /var/lib/heteronetwork/agent.json \
  --control-plane-url https://203.0.113.10:8443 \
  --apply-peer-map
```

`ipars join` never prints private keys. It persists the accepted NodeRecord and
bootstrap endpoints with the credentials, so a later `iparsd agent` startup
can resume the registration without reusing the single-use join token. It
rejects an existing state path instead of silently replacing another node
identity; use a new state path for a new node. `--dry-run` validates the token
and bootstrap selection but does not write state.

### Join desktop clients

Before issuing a client link, register at least one Linux node with role
`gateway` and a fresh reachable IPv6 or public UDP WireGuard
candidate. Two such nodes provide gateway failover. The gateway must forward
overlay traffic. Persist IPv4 forwarding on each possible gateway, then apply
the equivalent IPv6 setting if the overlay uses IPv6:

```bash
sudo install -m 0644 /dev/stdin /etc/sysctl.d/99-heteronetwork-client-gateway.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sudo sysctl --system
```

Allow forwarding from the managed WireGuard interface back to that interface
and to each advertised destination according to the host firewall policy. The
selected gateways receive the client's WireGuard peer configuration. Only the
preferred gateway is active on the desktop client; other nodes route the client host prefix
back through that gateway. Do not advertise a default route solely for client
access.

Install the native app on the Mac or Windows client and generate a registration
request. The app creates its Ed25519 identity and WireGuard keys locally, stores
the pending private keys in the device-only Keychain on macOS or a current-user
DPAPI blob on Windows, and displays a `heteronetwork://register?...` URI. Copy
that URI, SSH to any enrolled non-client node, and run:

```bash
sudo ipars client register 'heteronetwork://register?request=...'
```

The command reads that node's owner-only Agent state, sponsors the public-key
request, and prints one `heteronetwork://import?...` URI. Paste the import URI
into the same native app. Only public keys and signed registration data leave
the client; neither private key is included in either URI or sent to the
Control Plane. The app validates that the import matches its pending keys,
brings up WireGuard from the returned globally reachable gateway candidates,
and performs its first management-plane request only after the VPN is active.

The macOS installer uses `sudo` to install a root-owned userspace WireGuard
helper under `/Library/PrivilegedHelperTools`; **Connect** requests administrator
approval before that helper creates a `utun`. The Windows app includes the
pinned official WireGuard embeddable service and WireGuardNT runtime, and
requests administrator approval when its profile changes. No separate
WireGuard installation is required. Both refresh the gateway map every
five seconds while connected and switch to a cached standby after two failed
VPN-local health probes. The active gateway is reported in the signed peer-map
request. The shared control-plane store changes every node's return route for
that client and wakes long-polling Agent heartbeats so they apply the new map
without waiting for the 30-second background poll. The active gateway serves
the authenticated console only on its VPN address at
`http://console.heteronetwork.internal/ui/`; split DNS sends the complete
`heteronetwork.internal` private zone into the tunnel.
If another service already owns port 80, the rollout helper can install
`deploy/lighttpd/99-heteronetwork-console.conf` and the matching Agent systemd
drop-in. Lighttpd keeps serving every other Host and proxies only
`console.heteronetwork.internal` to the loopback Agent UI.
Control-only clients are intentionally absent from the normal node table; use
`ipars_control_plane_clients` or `client_count` to observe their allocation.

The Agent API listens on `127.0.0.1:9780` by default. To bind it to a non-loopback address, create a separate owner-only management token and pass `--api-bearer-token-path /etc/heteronetwork/agent-api.token`; startup rejects non-loopback listeners without a valid 32-512 byte printable ASCII token. All `/v1/*` routes and `/metrics` then require `Authorization: Bearer <token>`, while `/healthz` remains available for orchestration probes.

On the default loopback listener, open `http://127.0.0.1:9780/ui/` for the
failover-capable console. An enrolled Agent learns leased Web UI origins from
registration and heartbeat responses. On a fresh state file, enter one initial
IP address or URL in the connection form; the Agent validates `/ui/config`
before caching it. Enable **OAuth 2.0 Device Authorization Grant** on the
Keycloak public client; Agent-hosted consoles use that flow so neither localhost
nor changing public IPs need redirect-URI or Web-Origin wildcards. Direct
Control Plane consoles retain authorization-code PKCE. The local UI is
intentionally disabled when the Agent listener is bound to a non-loopback
address.

The generated node installer starts `heteronetwork-gateway.service` with a
checksum-pinned Caddy 2.11.4 binary. Keep inbound TCP 80 and 443 available on nodes
that may become public and allow outbound ACME traffic. The service starts with
no public listener and is a required dependency of the Agent on every installed
node, so a missing Gateway runtime is detected as installation drift instead of
silently removing a globally reachable node from the public pool. Fresh public
STUN classification causes the Agent to load
an `https://IP/` configuration through the protected Unix admin socket;
private/stale classification removes it. A failed readiness probe leaves that
configuration loaded while the classification remains fresh so certificate
issuance and transient upstream failures can recover without listener churn;
the Control Plane still withholds the `web_ui` lease until its external probe
passes. Inspect the current phase in the Web UI endpoint control or with
`ipars_agent_public_web_gateway_phase{phase="ready"}`. Control Plane
`ipars_control_plane_active_services{kind="web_ui"}` and the Node services view
show only gateways that passed an external TLS/config probe. Generated node
install commands include those active gateways and can fetch the
join-token-protected script and binary through a surviving gateway. Public
nodes use the shorter of `HETERONETWORK_AGENT_NAT_DISCOVERY_INTERVAL_SECONDS` and
`HETERONETWORK_AGENT_PUBLIC_NAT_DISCOVERY_INTERVAL_SECONDS`; non-public nodes
retain the general interval so repeated filtering probes do not destabilize
active paths. Tune the remaining convergence stages with
`HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_RECONCILE_INTERVAL_SECONDS`, and the
Control Plane `HETERONETWORK_DYNAMIC_WEB_GATEWAY_*` lease/probe settings.

Additional first-party services can share the managed TCP 443 listener without
editing Caddy's generated runtime configuration. Put complete Caddy site blocks
in a root-owned, non-symlink file below a non-writable directory and set
`HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_EXTRA_CADDYFILE` to its absolute path.
The Agent caps the file at 256 KiB, validates its ownership and permissions,
and reloads Caddy when the content digest changes. Extra sites are loaded only
while the node has a fresh public classification; they are withdrawn together
with the dynamic gateway when that classification becomes private or stale.
The Agent applies the classified public address as Caddy's `default_bind`, so
extra sites share the same managed listener without repeating a `bind`
directive.
The file is trusted configuration and must not be writable by an application
pod or service account.

To colocate a Keycloak replica behind the same dynamic IP certificate, bind
Keycloak only on loopback and set both
`HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_OIDC_UPSTREAM=127.0.0.1:18080` and
`HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_OIDC_PROBE_PATH=/realms/heteronetwork/.well-known/openid-configuration`.
The gateway exposes only `/realms/*`, `/resources/*`, and `/robots.txt`,
overwrites the forwarded host and scheme, and withdraws its Web UI lease if
either the UI or OIDC discovery probe fails. The public Agent response rewrites
Keycloak endpoint origins to the current gateway IP while preserving realm
paths. Control Plane reachability checks follow that discovery URL and verify
the returned issuer before renewing the gateway lease.

For a gateway without a colocated Keycloak process, install a loopback HA
upstream across at least two private replicas:

```bash
sudo env \
  HETERONETWORK_KEYCLOAK_EDGE_UPSTREAMS=10.250.0.4:18080,10.250.0.5:18080 \
  scripts/keycloak-ha-node.sh install-edge-proxy
```

Point `HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_OIDC_UPSTREAM` at
`127.0.0.1:18080`. To serve a stable provider hostname on the same dynamic
listener, set `HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_OIDC_HOST` to that exact
DNS name. The Caddy route exposes only the bounded Keycloak paths and preserves
the requested host and HTTPS forwarding headers; the loopback HAProxy accepts
no public traffic and follows the Agent lifecycle.

When a node has no local OIDC upstream, its public Web UI keeps the reachable
Keycloak origins learned from the HA Control Plane directory instead of
rewriting them to an OIDC route the node does not serve. Device authorization
and token polling still fail over across those provider origins. This lets the
same dormant Gateway runtime run on every node without assigning a permanent
identity-provider role to every node that temporarily gains a public address.
The Control Plane probes a cross-origin Keycloak issuer only when it exactly
matches its configured `HETERONETWORK_WEB_OIDC_ISSUER_URL`; arbitrary issuer
origins reported by a gateway are rejected.

If a public node also runs a Control Plane virtual host on the same TCP 443
address, set
`HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_CONTROL_PLANE_HOST` to its DNS hostname
and `HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_CONTROL_PLANE_UPSTREAM` to the local
HTTP listener. The Agent renders that exact hostname as a second Caddy site
beside the dynamic IP console, so no host-wide DNAT to a dedicated proxy VM is
required. Both options must be supplied together; ordinary nodes leave them
unset and retain no fixed Control Plane role.

Colocated public Signal and Relay services can use the dynamic IP console's
existing HTTPS listener instead of separate externally exposed HTTP ports. Set
`HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_SIGNAL_UPSTREAM` to the private Signal
listener and
`HETERONETWORK_AGENT_PUBLIC_WEB_GATEWAY_RELAY_ADMISSION_UPSTREAM` to the private
Relay HTTP listener. The gateway exposes only Signal's node registration/path
negotiation endpoints and Relay's authenticated session-admission endpoint.
Advertise the resulting `https://PUBLIC_IP` origin as the Signal and Relay
admission base URL. Private nodes then receive a usable TLS bootstrap route from
the standard enrollment script without host-specific port forwarding.

The standard node enrollment script installs the pinned Keycloak helper and
automatic placement timer. Do not copy another node's PostgreSQL bundle,
Keycloak passwords, or node identity. A node becomes an eligible candidate only
after its local database member, database proxy, and protected credentials are
ready. The Control Plane then selects at most five eligible replicas and every
node configures an edge proxy for the selected HeteroNetwork addresses.

```bash
sudo systemctl enable heteronetwork-keycloak-prepare.service
sudo systemctl enable --now heteronetwork-keycloak-autopilot.timer
sudo systemctl restart --no-block heteronetwork-keycloak-prepare.service
sudo systemctl start --no-block heteronetwork-keycloak-autopilot.service
```

The helper binds application HTTP to loopback, uses the local HeteroNetwork
address for JGroups, and stores runtime secrets in owner-restricted files.
Automatically promoted Control Planes validate OIDC tokens through their local
Keycloak edge proxy. The edge proxy follows the current five-replica placement,
so a replica promotion does not leave authentication pinned to stopped nodes.
Configured private backchannel URLs remain ordered fallbacks for the local edge
route.
Inspect placement through the Web UI or
`GET /v1/admin/keycloak-placement`. A healthy placement reports
`desired_replicas=5` and five entries with `ready=true`. An unassigned prepared
node remains an inactive standby while its edge proxy continues forwarding to
the selected replicas.

After changing placement, ingress, Keycloak, or OIDC configuration, run the
non-destructive HA E2E from a joined Linux node. A successful run requires the
public authorization start response and its final login page, protected OIDC
transaction cookie and PKCE parameters, login assets, private realm discovery,
device authorization, and both realms on every listed direct replica:

```bash
HETERONETWORK_KEYCLOAK_E2E_BACKEND_URLS='http://10.250.0.1:18080,http://10.250.0.2:18080,http://10.250.0.3:18080,http://10.250.0.4:18080,http://10.250.0.5:18080' \
HETERONETWORK_KEYCLOAK_E2E_REQUIRED_BACKENDS=5 \
HETERONETWORK_KEYCLOAK_E2E_ATTEMPTS=10 \
scripts/keycloak-ha-e2e.sh
```

The direct backend list must contain every currently selected replica; do not
silently lower `HETERONETWORK_KEYCLOAK_E2E_REQUIRED_BACKENDS` to pass a degraded
baseline. `scripts/two-node-chaos.sh` derives the surviving list for each fault
pair and records complete Keycloak E2E output with that case.

The check above stops at the rendered login form. After an OIDC or edge timeout
change, also run the credentialed Chromium check from a joined node without a
published ingress address. It starts at the homepage, follows the visible login
link, submits the Keycloak form, follows the authorization-code callback, and
verifies the authenticated HeteroCloud session before inspecting console pages:

```bash
HETEROCLOUD_BROWSER_E2E_USERNAME='browser-e2e@example.invalid' \
HETEROCLOUD_BROWSER_E2E_PASSWORD='<test-account-password>' \
HETEROCLOUD_BROWSER_E2E_ATTEMPTS=20 \
npm run test:heterocloud:e2e
```

Use a dedicated tenant test account with organization membership and read access;
owner-console accounts cannot cover tenant navigation. Inject credentials from an
operator-managed secret; existing `E2E_USERNAME` / `E2E_PASSWORD` aliases also work.
No signup, tenant create/update/delete, shell, or credential-generation actions
are performed. Browser requests attempting non-read methods under `/api/` are blocked.

Without credentials, explicitly run the real Chromium preflight:

```bash
npm run test:heterocloud:e2e -- --unauthenticated-diagnostic
```

This visits `/` and the rendered login flow only, never fills/submits credentials.
A homepage 503 is a failure, not a successful login-form test. Exit codes are
`0` for a complete authenticated sweep, `1` for failure, and `2` for a completed
unauthenticated diagnostic: **not a full pass**. Missing credentials without the
explicit diagnostic flag fail before browser navigation.

Authenticated sweeps inspect Overview, organizations, projects, IAM principals /
policies / bindings, Flow, Flash, Registry, Syouyu, audit and settings. Each route
must render its expected heading and load the actual UI's HTTP-200 JSON read models
after reload; merely rendering the application shell is insufficient. Existing
Flow/Flash/Syouyu details are discovered from that account's list responses and
visited read-only. Detail checks require the base service/bucket read model and
rendered resource heading; Ready Flow details also require HTTP-200 JSON from the
current metrics and project-scoped metrics history reads. The runner waits for
bounded network settling before reload and departure to avoid cancelling its own
page queries. Abort errors, settling timeouts and API errors still fail the run.
These checks do not certify metric correctness, credential operations,
provider health, or full backend functionality. Detail resources must nevertheless
report API state `ready`: provisioning or failed fixtures fail the sweep even
when their pages render successfully. Registry has no separate detail route. Detail navigation clicks
visible links where available, otherwise opens the discovered detail URL (including
resources outside the visible table page). Coverage follows the UI's selected
organization, falling back to the first membership in the fresh context, not
every organization. Empty detail lists or exceeding
`HETEROCLOUD_BROWSER_E2E_MAX_DETAILS_PER_SERVICE` (default 20, maximum 100) are
reported as incomplete rather than silently counted as full coverage.

Console errors, JavaScript exceptions, request failures, and HTTP errors including
API 4xx are captured. Only the expected pre-login session 401 is exempted and
recorded separately from application HTTP failures. The optional Cloudflare
analytics beacon being blocked by the application's deliberate `script-src`
CSP is recorded as a separate security warning, not an application failure.
Other blocked scripts, JavaScript exceptions and API failures remain fatal;
the test does not weaken the production CSP. Waits use
`HETEROCLOUD_BROWSER_E2E_TIMEOUT_MS` (default 30000,
range 5000..120000); attempts remain bounded by the existing attempts setting.
Start incident checks with `HETEROCLOUD_BROWSER_E2E_ATTEMPTS=1`.

Reports include UTC start/end timestamps and explicit blocked/unexecuted route
coverage when homepage, login, or session checks prevent authenticated navigation.
Every run creates a private random subdirectory under `artifacts/`, overridable
with `HETEROCLOUD_BROWSER_E2E_ARTIFACT_DIR`, with JSON evidence and screenshots.
Directories are mode 0700 and files 0600. URLs omit query strings, fragments and
userinfo, credential environment values are redacted from errors, and screenshot
inputs/textareas/pre/code are masked. No response bodies, HAR, cookies, storage
state or authentication traces are saved. Screenshots can still contain tenant
names and account information: treat the entire directory as private and never
commit it or attach it publicly without review.

### Restrict GitHub sign-in to one account

Register a private GitHub App with no repository, organization, account, or
webhook permissions. The authenticated `GET /user` endpoint exposes the durable
numeric user ID and login without additional GitHub App permissions. GitHub
must redirect the browser to Keycloak through the canonical VPN-only edge URL:

```text
http://console.heteronetwork.internal:18079/realms/heteronetwork/broker/github/endpoint
```

Add that exact value to the existing GitHub App's **Callback URLs** before
enabling the provider. Do not add public-node Keycloak callbacks; the canonical
edge follows the active HA placement inside HeteroNetwork. The manifest helper
always includes this managed callback, including when no additional
`--callback-url` option is supplied.

For a one-time registration, run the manifest helper on a trusted operator-only
address. It binds only the requested address, validates the expected GitHub App
owner, writes only the client ID and secret into an owner-only directory, and
exits after the callback. Complete the browser flow within one hour:

```bash
sudo install -d -o root -g root -m 0700 /var/lib/heteronetwork-github-bootstrap
sudo scripts/github-app-manifest-server.py \
  --listen 10.250.0.4:39090 \
  --public-base-url http://10.250.0.4:39090 \
  --output-dir /var/lib/heteronetwork-github-bootstrap \
  --expected-owner github-login \
  --homepage-url https://github.com/IPA-CyberLab/IPA-RS-HeteroNetwork \
  --keycloak-realm heteronetwork
```

Install the resulting files at
`/etc/heteronetwork/keycloak/github-client.id` and
`/etc/heteronetwork/keycloak/github-client.secret` with mode `0600` on each
Keycloak host. Reconcile the provider once against the shared Keycloak database,
then verify through every replica:

```bash
sudo env \
  HETERONETWORK_KEYCLOAK_GITHUB_ALLOWED_LOGIN=github-login \
  HETERONETWORK_KEYCLOAK_GITHUB_ALLOWED_USER_ID=12345678 \
  HETERONETWORK_KEYCLOAK_GITHUB_REALM_ROLES=heteronetwork-admin,heteronetwork-operator \
  scripts/keycloak-github-idp.sh configure

sudo env \
  HETERONETWORK_KEYCLOAK_GITHUB_ALLOWED_LOGIN=github-login \
  HETERONETWORK_KEYCLOAK_GITHUB_ALLOWED_USER_ID=12345678 \
  HETERONETWORK_KEYCLOAK_GITHUB_REALM_ROLES=heteronetwork-admin,heteronetwork-operator \
  scripts/keycloak-github-idp.sh verify
```

The reconciliation uses the generic OAuth v2 provider so a private email
permission is not required. It prelinks the immutable GitHub user ID to one
enabled realm user, removes links from every other realm user, and assigns a
first-broker-login flow that always denies unlinked identities. Destroy the
one-time bootstrap directory after every replica passes verification. Callback
URLs on public addresses must use HTTPS. The helper permits HTTP only for a
literal loopback, RFC1918, CGNAT, or link-local address on a trusted operator
network. `HETERONETWORK_KEYCLOAK_GITHUB_REALM_ROLES` is an optional
comma-separated allowlist of existing realm roles to ensure on the linked user;
it never removes unrelated role assignments.

When a Control Plane cannot reach the public Keycloak address through NAT
hairpinning, keep `HETERONETWORK_WEB_OIDC_ISSUER_URL` public and set
`HETERONETWORK_WEB_OIDC_BACKCHANNEL_BASE_URL` to the trusted private Keycloak
realm URL. Only server-side token exchange and userinfo validation use this
backchannel; browsers continue to use the public OIDC endpoints.
Use the comma-separated
`HETERONETWORK_WEB_OIDC_BACKCHANNEL_FALLBACK_BASE_URLS` for additional replicas;
network and server failures are retried in order. Agent-hosted device login
also learns all reachable Control Plane OIDC origins and retains alternate
token endpoints for an in-progress login. A Keycloak JWT issued through another
public gateway selects its signed issuer host on the private backchannel only
when scheme, realm path, and port match the configured issuer. Keycloak still
performs the authoritative token validation.

Keycloak data is stored in the PostgreSQL/Patroni service placed by
`heteronetwork-postgres-autopilot.service`; Keycloak cache replication is not
the durable data source. Standard Linux enrollment adds every eligible node as
a PostgreSQL replica (up to 32) and expands the DCS from three to five voters.
Keep synchronous mode and a local `heteronetwork-db-proxy.service` on every
Keycloak and Control Plane host. A database leader loss should promote a
synchronous replica, briefly reconnect Keycloak's connection pool, and let the
old leader rejoin on the new timeline.

Agent outbound HTTP uses a 5-second connect timeout and a 30-second whole-request timeout by default. Tune them with `--http-connect-timeout-seconds` / `HETERONETWORK_AGENT_HTTP_CONNECT_TIMEOUT_SECONDS` and `--http-request-timeout-seconds` / `HETERONETWORK_AGENT_HTTP_REQUEST_TIMEOUT_SECONDS`; both must be 1-3600 seconds and connect must not exceed request. The bounds apply per attempted endpoint to join, heartbeat, peer-map, Signal, Relay, lifecycle, Docker API, and Kubernetes API calls. `ipars docker install --agent-http-*-timeout-seconds` and `ipars k8s install --agent-http-*-timeout-seconds` propagate the same settings into Compose and Helm.

For a real `--apply-peer-map` runtime, keep `--stun-bind` and
`--wireguard-listen-port` on the same nonzero UDP port. The agent performs its
initial STUN probe before configuring the WireGuard interface, then configures
the interface to listen on that same port. For example, use
`--stun-bind 0.0.0.0:51820 --wireguard-listen-port 51820`. This preserves the
local-port relationship needed by port-preserving NATs; relay fallback remains
required where direct traversal is not possible. On restart, the Agent restores
the accepted candidates persisted in its registered-node state before
heartbeat and Signal registration, even when the surviving kernel WireGuard
interface already owns the shared port and the startup STUN bind cannot run.

### Bounded lazy-connect transit

A real peer-map runtime listens on the local VPN address for internal bounded
overlay transit UDP. `--overlay-transit-port` and
`HETERONETWORK_AGENT_OVERLAY_TRANSIT_PORT` default to `51822`. This listener
carries multi-hop opaque inner WireGuard datagrams only between the bounded
backbone neighbors; it is not a public bootstrap, Agent API, or Service port.

The transit port must be nonzero and must differ from
`--wireguard-listen-port`, from `--peer-probe-port` when peer probing is
enabled, and from `--overlay-dns-port` when overlay DNS is enabled. Existing
Compose uses `51823` for this listener because its peer probe uses `51822`. A
primary route that does not return an acknowledgement within its bounded
timeout is retried over the edge- or vertex-disjoint secondary route.
Topology-epoch, replay, and hop validation failures are dropped rather than
retried. Multi-hop frame v2 uses 16-bit hop counters and permits up to 512
intermediate relay nodes. Resolved non-neighbor paths are discarded after the
cluster idle timeout and resolved again on later traffic.

#### Dynamic group fanout and topology inspection

`ClusterPolicy.overlay_strict_hierarchy` enables bounded handling of policy
pins. It defaults to `false` for rolling-upgrade compatibility: deploy the
new control plane and Agent binaries to **every** eligible backbone node before
enabling it. Older Agents do not understand the strict mode. Verify the native
builds and health of every node, update the policy once all nodes are ready,
and confirm signed neighbor maps plus multi-hop connectivity. Disabling the
policy restores the legacy projection; it does not upgrade old Agents.
Registration, legacy peer-map reads, and key rotation also return a bounded
native peer projection in strict mode. A newly registered Agent initially
receives no native peers until its first compatible signed heartbeat; it then
obtains its backbone neighbors through the normal neighbor-map poll.
The new control plane rejects enabling strict mode unless every non-stopped
native node has reported a compatible signed Agent build within 90 seconds.
After activation, a native node without a current compatible heartbeat is
excluded from the backbone and gateway selection until it reports again.
This Agent check does not verify other control-plane replicas: upgrade and
verify every control-plane replica before changing the policy.

In strict mode, a policy pin gives an on-demand path retention priority; it
does not add an unbounded direct physical link. Traffic to a non-neighbor is
resolved over the backbone and the receiving Agent is awakened through the
existing signed connection-intent mechanism. The configured on-demand limit
still applies. Client-to-gateway sessions are a separate class and are not
included in the backbone degree bound.
Following a topology change, Agents retain previous backbone neighbors for up
to 120 seconds so existing traffic can migrate. During that interval the
total peer count can exceed the degree of the new topology. This grace period
is bounded; it is not a promise of uninterrupted traffic in every partition.
For clients without an existing selected gateway, strict mode uses stable
rendezvous hashing across up to four eligible gateways. Existing valid
selections are retained. If a gateway disappears, only clients assigned to it
need a new default. This reduces concentration but does not make a gateway's
client-session count independent of the number of clients.

The topology page permits operators to set a region and zone for each existing
node. The same settings are available through the full policy object as
`overlay_node_localities`, keyed by node ID, for example:

```json
{
  "node-0123456789abcdef": {"region": "east", "zone": "site-a"},
  "node-fedcba9876543210": {"region": "west", "zone": "site-b"}
}
```

An enrollment token may instead include `topology-region-east` and
`topology-zone-site-a` tags. Explicit per-node policy overrides take precedence
over tags. These are operator-provided hints, not verified geographic or power
separation. Unspecified nodes remain unknown; do not infer a failure domain
from an IP address. In strict mode the hierarchy groups matching hints and
prefers representatives in different known domains where capacity permits.
The routing path also uses fresh observed backbone RTT, jitter and loss, with
bounded cost quantization, a conservative cost for missing measurements, and
an alternate path. If metrics cannot be read, routing falls back to hop count.
Acknowledgement timeouts include a bounded estimate for long paths.
For the conntrack event detector, an unsuccessful table snapshot no longer
stops multicast event consumption. The Agent logs the failed snapshot and
retries it with a 30-second backoff. Events missed while the snapshot is
unavailable cannot be recovered until a later successful snapshot.
Signal registration and path-negotiation retries use a freshly signed nonce
for each advertised URL: the internal and public URLs can resolve to the same
Signal instance, and a response may be lost after a request is processed.
The server still rejects an actual replay; a 409 is not treated as success.

Run `scripts/strict-hierarchy-netns-e2e.sh` as root in an isolated Linux test
environment with the built `ipars` and `iparsd` binaries. It starts five real
Agents and WireGuard devices in disposable network namespaces, enables strict
mode, tests a non-neighbor path, blocks a physical first hop, and registers a
sixth Agent. CI also exercises automatic flow detection after a conntrack
snapshot failure. This is a logical-node test on one host, not a test of 1,000
physical machines or of independent regional power and connectivity.
The backbone degree bound does not apply to client-gateway sessions, and the
control-plane database and aggregate client routes still require their own
capacity and availability planning.

`ClusterPolicy.overlay_block_size` controls the maximum leaf membership and
child-group fanout in the recursive topology. Valid values are 4 through 64.
`overlay_max_degree` remains independently restricted to 4 or 6. The policy
endpoint replaces the complete `cluster_policy` object rather than applying a
partial patch, so fetch and preserve the current policy when changing one
field. For example, this changes the group fanout to 8:

```bash
CONTROL_PLANE=http://127.0.0.1:8443

curl -fsS \
  -H 'Authorization: Bearer <operator-token>' \
  "${CONTROL_PLANE}/v1/admin/policy" |
  jq '.cluster_policy.overlay_block_size = 8 | {cluster_policy}' |
  curl -fsS -X PUT \
    -H 'Authorization: Bearer <operator-token>' \
    -H 'Content-Type: application/json' \
    --data-binary @- \
    "${CONTROL_PLANE}/v1/admin/policy"
```

`ClusterPolicy.overlay_on_demand_peer_limit` independently bounds the logical
peer sessions that one routing node retains above its physical backbone. It
defaults to 4 and accepts 0 through 64. When the limit is reached, the Agent
evicts the least-recently-used session before resolving another one; pinned
sessions are preferred but cannot exceed the hard limit. Lowering the value is
applied by the next signed neighbor map without restarting the Agent. This
changes the limit to 8 while preserving every other policy field:

```bash
curl -fsS \
  -H 'Authorization: Bearer <operator-token>' \
  "${CONTROL_PLANE}/v1/admin/policy" |
  jq '.cluster_policy.overlay_on_demand_peer_limit = 8 | {cluster_policy}' |
  curl -fsS -X PUT \
    -H 'Authorization: Bearer <operator-token>' \
    -H 'Content-Type: application/json' \
    --data-binary @- \
    "${CONTROL_PLANE}/v1/admin/policy"
```

An accepted topology-policy change updates the content-derived
`topology_epoch`. Agents converge without restart on subsequent signed
neighbor-map and overlay-path refreshes. During rollout, inspect the active
group hierarchy, representative edges, node degrees, and graph statistics with:

```bash
curl -fsS \
  -H 'Authorization: Bearer <operator-token>' \
  "${CONTROL_PLANE}/v1/admin/topology" |
  jq .
```

The Web UI uses the same endpoint for its group hierarchy and nested Mermaid
export.
Confirm that `max_observed_degree` does not exceed `overlay_max_degree`, and
allow at least one normal neighbor/path refresh interval before diagnosing a
node as stale. Edge status is `connected` after fresh reachable reports from
both endpoints, `partial` after one endpoint, `unreachable` after only fresh
unreachable reports, `stale` when all reports exceed the path-state TTL, and
`unknown` before either endpoint has reported that edge. A group is not a
security or ACL boundary; continue to express traffic authorization through
cluster ACL rules.

The hierarchy contains only nodes with a fresh healthy/degraded heartbeat.
An unhealthy node or a heartbeat older than `relay_health_ttl_seconds` is
removed from active membership and its representatives are reassigned; a fresh
heartbeat adds it back with a new topology epoch. The degree shown here is the
direct bounded-overlay degree. Client-to-gateway sessions are separate, and
non-neighbor Kubernetes PodCIDR owners stay passive until traffic resolves a
path through the hierarchy. A routing node therefore retains at most
`overlay_max_degree + overlay_on_demand_peer_limit` steady-state routing peers,
apart from bounded topology-migration state and separately accounted client
sessions.

For clusters with many advertised routes, set
`ClusterPolicy.overlay_route_scopes` to the stable PodCIDR allocation ranges.
The list is limited to 64 canonical, non-overlapping CIDRs. Scopes must not
overlap the VPN pool or restricted address ranges, and every existing and
future advertised route must be fully contained by one scope. Preserve the
rest of the policy while setting the scopes:

```bash
curl -fsS \
  -H 'Authorization: Bearer <operator-token>' \
  "${CONTROL_PLANE}/v1/admin/policy" |
  jq '.cluster_policy.overlay_route_scopes = ["10.244.0.0/16"] | {cluster_policy}' |
  curl -fsS -X PUT \
    -H 'Authorization: Bearer <operator-token>' \
    -H 'Content-Type: application/json' \
    --data-binary @- \
    "${CONTROL_PLANE}/v1/admin/policy"
```

An empty list uses exact automatic aggregation. A registration or heartbeat
that would produce more than 64 scopes is rejected atomically; defensive
neighbor-map generation also fails if the store already contains such state.
The Control Plane does not route across holes by widening the result. Scopes
only trigger packet capture.
The destination owner is selected on demand from the exact longest-prefix
route index and remains subject to destination-specific ACL checks. Each Agent
keeps no more than `overlay_on_demand_peer_limit` active non-backbone logical
peer paths, 4,096 exact route leases, and 256 routes per owner. Logical paths
and route leases use least-recently-used eviction as new demand arrives. Node
identity, route, and policy changes atomically
advance a shared monotonic routing epoch and immediately discard existing route
leases on every Agent that receives the new map. Active-active policy and route
writes use transactional compare-and-swap guards; a concurrent stale write
returns HTTP `409` and is retried by normal Agent control loops.

The accepted policy is persisted under the cluster ID in the Control Plane
store. Active-active replicas sharing the same SQLite database or PostgreSQL
deployment refresh that record before serving policy-dependent responses, and
a replica restart loads it on the next such request. All replicas for one
cluster must therefore use the same store. Separate databases, including
independent in-memory stores, remain separate policy domains and can expose
alternating topology epochs if placed behind one failover endpoint.

With the default token or explicit STUN bootstrap, the Agent runs NAT discovery
before registration and refreshes non-public classifications every
`HETERONETWORK_AGENT_NAT_DISCOVERY_INTERVAL_SECONDS` seconds. A public
classification is refreshed at the shorter
`HETERONETWORK_AGENT_PUBLIC_NAT_DISCOVERY_INTERVAL_SECONDS` interval. The signed
join and heartbeat payloads carry mapping/filtering observations, confidence,
traversal strategy, and the derived connectivity state (`public`,
`mapped_public`, `private`, `nat`, `double_nat`, or `relay_only`).
`mapped_public` represents an explicitly configured static-DNAT address that
matches current STUN observations. Control Plane retains the latest result and
the WebConsole reads the same state for its node table, drawer, and topology. Run
`scripts/nat-discovery-smoke.sh` to verify the three-node overview and heartbeat
update contract without manually assigning NAT labels.

With a real `--apply-peer-map` backend, Signal candidates and successful UDP
hole-punch sends are provisional. The agent reads each WireGuard peer's current
endpoint, latest handshake, and RX/TX counters through generic netlink for the
kernel backend or bounded `wg show` field queries for command/userspace
backends. It promotes a path to `DIRECT_*` only after the candidate endpoint is
active and a post-switch handshake or transfer increase is observed. During a
relay-to-direct probe, the existing relay session and forwarder remain available;
an unverified path returns to `RELAY`, or `UNREACHABLE` when no relay is
admissible. `--direct-path-probe-timeout-seconds` defaults to 120 seconds and
must cover at least one peer-map poll plus two Signal intervals;
`--direct-handshake-max-age-seconds` defaults to 180 seconds and must be at least
the Signal interval. The corresponding environment variables are
`HETERONETWORK_AGENT_DIRECT_PATH_PROBE_TIMEOUT_SECONDS` and
`HETERONETWORK_AGENT_DIRECT_HANDSHAKE_MAX_AGE_SECONDS`. Docker and Kubernetes install
plans expose the same settings as `--agent-direct-path-probe-timeout-seconds`
and `--agent-direct-handshake-max-age-seconds`. Monitor
`ipars_agent_direct_path_probes_started_total`,
`ipars_agent_direct_path_probes_confirmed_total`, and
`ipars_agent_direct_path_probes_timeout_total`; a rising timeout ratio indicates
candidate reachability, NAT classification, firewall, or keepalive problems.

After a path is active, the agent measures its actual WireGuard data-plane
quality without operator input. A fixed 32-byte UDP challenge is sent to the
peer VPN IP on `--peer-probe-port` (default `51821`); the responder binds only
the local VPN IP, answers only source VPN IPs in the current peer map, returns
exactly one same-size response, validates nonce and sequence, and applies a
per-peer request rate limit. Only lazy-connect-active or pinned paths are
measured, with bounded concurrency, so this does not create a full-mesh probe
loop. Defaults are five samples every 30 seconds, a 500 ms response timeout, a
20 ms inter-sample delay, concurrency 32, and 100 responder requests per second
per peer. Configure these through `HETERONETWORK_AGENT_PEER_PROBE_*` or the matching
`--peer-probe-*` flags; `--disable-peer-probe` disables both measurement and the
responder. `ipars docker install` and `ipars k8s install` expose the same values
as `--agent-peer-probe-*` and `--disable-agent-peer-probe`. Install plans disable
the probe automatically for explicit dry-run agents or disabled peer-map sync,
where no real WireGuard data plane exists. The default rootless plan uses the
in-process BoringTun data plane and keeps the probe enabled unless explicitly
disabled.

Each completed round calculates mean RTT, loss in parts per million, mean
absolute RTT jitter, and a bounded stability value smoothed only across the
same path fingerprint. A path change during measurement discards the round.
The latest observation is included in the node-identity-signed Signal request;
Signal validates sample/loss consistency and applies it only when state,
candidate address or relay node, and freshness all match the selected path.
`--peer-probe-observation-max-age-seconds` and
`HETERONETWORK_SIGNAL_PATH_QUALITY_OBSERVATION_TTL_SECONDS` default to 120 seconds.
Docker install plans set the Agent observation age and bundled Signal TTL from
the same `--agent-peer-probe-observation-max-age-seconds` value. Kubernetes
installs must keep the external Signal service TTL at least as fresh as the
rendered Agent observation age.
Compose uses WireGuard `51821`, probe `51822`, and bounded overlay transit
`51823`. Helm uses WireGuard `51820`, probe `51821`, and bounded overlay transit
`51822`. Monitor
`ipars_agent_peer_probe_*`, `ipars_agent_path_quality_observations`, and
`ipars_signal_path_quality_observations_total{status=...}` in Prometheus, or the
equivalent OTLP instruments.

For rolling upgrades, deploy the new Signal service before enabling upgraded
agents: older Signal versions do not include the optional observation in their
signature payload and therefore reject requests that carry it. New Signal
versions continue to accept older agents because the absent field serializes
identically to the previous signed payload.

For validation without host route mutation:

```bash
iparsd agent \
  --join-token-path /etc/heteronetwork/join.token \
  --state-path /var/lib/heteronetwork/agent.json \
  --runtime-backend dry-run
```

## Docker

The base Compose stack starts PostgreSQL, control plane, signal, STUN, relay, and agent services. The agent continuously applies its peer map after joining so the selected WireGuard and route backends configure the data plane. Docker Engine API access is not mounted into the agent unless the discovery override is used; the override mounts the selected Docker socket read-only and does not create a missing host socket path.

The bundled agent uses `HETERONETWORK_AGENT_STUN_BIND=0.0.0.0:51821` and
`HETERONETWORK_AGENT_WIREGUARD_LISTEN_PORT=51821`, deliberately separate from the
bundled relay UDP listener on `51820`. Override the two variables together with
the same nonzero port for a real data-plane deployment. The Compose smoke uses
an ephemeral STUN bind only because its two host-network agents run with the
non-mutating `dry-run` backend.

Before starting the bundled stack, place the signed join token at
`docker/join.token` and create distinct Control Plane, Signal, STUN, Relay, and Agent management tokens plus a separate Relay admission token:

```bash
umask 077
head -c 32 /dev/urandom | base64 > docker/control-plane-operator-api.token
head -c 32 /dev/urandom | base64 > docker/signal-operator-api.token
head -c 32 /dev/urandom | base64 > docker/stun-operator-api.token
head -c 32 /dev/urandom | base64 > docker/relay-operator-api.token
head -c 32 /dev/urandom | base64 > docker/agent-api.token
head -c 32 /dev/urandom | base64 > docker/relay-admission.token
```

Set `HETERONETWORK_CONTROL_PLANE_OPERATOR_API_BEARER_TOKEN_FILE`,
`HETERONETWORK_SIGNAL_OPERATOR_API_BEARER_TOKEN_FILE`,
`HETERONETWORK_STUN_OPERATOR_API_BEARER_TOKEN_FILE`,
`HETERONETWORK_RELAY_OPERATOR_API_BEARER_TOKEN_FILE`,
`HETERONETWORK_RELAY_ADMISSION_BEARER_TOKEN_FILE`, or
`HETERONETWORK_AGENT_API_BEARER_TOKEN_FILE` when a token lives at a different host path.
Keep all six credentials distinct. Compose mounts the one Relay admission file into both Relay and Agent without copying its value into service environment variables.

```bash
docker compose -f docker/compose.yaml up -d --build --wait
```

For route discovery through Docker Engine bridge networks, use the install plan:

```bash
ipars docker install \
  --project-name ipars \
  --compose-file docker/compose.yaml \
  --relay-public-endpoint 203.0.113.10:51820 \
  --relay-admission-url https://relay.example.com:9580 \
  --relay-max-sessions 10000 \
  --relay-max-sessions-per-node 100 \
  --relay-max-mbps 1000 \
  --relay-session-ttl-seconds 300 \
  --relay-admission-rate-limit 4096 \
  --relay-admission-rate-limit-window-seconds 60 \
  --docker-discover-networks \
  --docker-network heteronetwork_default
```

Set `--agent-runtime-backend dry-run` for Compose validation that must not create
networking resources. Rootless installs default to the in-process BoringTun
backend and add `docker/compose.rootless-dataplane.yaml`; the rootless engine
must be able to pass `/dev/net/tun` and grant `CAP_NET_ADMIN` inside the agent's
user namespace. The agent fails preflight if that substrate is unavailable.
The default rootless plan keeps Docker route discovery and container-CIDR route
application disabled. Use the explicit shared-namespace route-provider contract
when workload reachability is required:

```bash
docker network create --driver bridge ipars_workload
ipars docker install \
  --rootless \
  --agent-runtime-backend linux-command \
  --rootless-workload-network ipars_workload \
  --docker-container-namespace compose-edge \
  --docker-container-cidr 172.30.251.0/24
```

This adds `docker/compose.rootless-route-provider.yaml`. It puts the agent on
the Compose default network and the existing external workload network, starts
the bundled STUN sidecar in the agent namespace, and applies routes there with
no iptables mutation. For Docker API discovery, add
`--docker-discover-networks` and one or more `--docker-network` filters; the
generated plan adds `docker/compose.rootless-docker-discovery.yaml`, mounts the host
Docker socket read-only at `/run/heteronetwork/docker.sock`, and reconciles discovered
CIDR changes without creating, disconnecting, or deleting Docker networks. For a
remote Engine, use `--docker-api-url https://docker.example:2376` instead; the
plan omits the socket bind and accepts an optional bounded PEM trust bundle via
`--docker-api-ca-cert-path`, mounted read-only inside the Agent. For example,
when the external workload network is the route provider:

The remote rootless workload-network preflight requires host `curl`, checks the
external network on the Docker Engine that will run Compose, and then queries
the configured remote Engine API before startup. When a CA path is supplied,
the remote check passes it as `curl --cacert`; it does not depend on Docker CLI
certificate directory conventions.

```bash
ipars docker install \
  --rootless \
  --agent-runtime-backend linux-command \
  --rootless-workload-network ipars_workload \
  --docker-discover-networks \
  --docker-network ipars_workload
```

The API filter is matched by Docker network name or ID. To attach arbitrary
services from an existing Compose application, first render the complete
rootless configuration and generate an override for each service that should
share an Agent namespace:

```bash
docker compose -p edge \
  -f docker/compose.yaml \
  -f docker/compose.rootless.yaml \
  -f docker/compose.rootless-dataplane.yaml \
  -f docker/compose.rootless-route-provider.yaml \
  config --format json >"$XDG_RUNTIME_DIR/edge.compose.json"

scripts/rootless-compose-attach.sh \
  --config-json "$XDG_RUNTIME_DIR/edge.compose.json" \
  --agent-service agent \
  --workload-service api \
  --workload-service worker \
  --output "$XDG_RUNTIME_DIR/edge.workloads.yaml"

docker compose -p edge \
  -f docker/compose.yaml \
  -f docker/compose.rootless.yaml \
  -f docker/compose.rootless-dataplane.yaml \
  -f docker/compose.rootless-route-provider.yaml \
  -f "$XDG_RUNTIME_DIR/edge.workloads.yaml" \
  up -d
```

The generator sets `network_mode: service:agent`, clears the workload
`networks` declaration, preserves the existing Agent health dependency, and
moves explicit TCP/UDP published ports to the Agent. This keeps rootlesskit's
host port forwarder at the namespace boundary, so host-to-workload service
requests continue to work after the workload joins the Agent namespace. It
rejects missing published ports, duplicate target ports, and duplicate
published ports. Use a separate generated override for a workload attached to
each different Agent. The generated override must be passed after all rootless
route-provider overlays.

This is service-level host-to-container return-path support through published
ports; it is not an arbitrary unprivileged L3 route from the outer host into a
slirp4netns network. Workloads that require raw host-to-container IP routing
still need a privileged route-provider boundary. Use the explicit `dry-run`
runtime when only management/control-plane validation is needed.

Run the repeatable Compose smoke with:

```bash
scripts/docker-smoke.sh
```

On a host configured for rootless Docker, run the rootless dataplane preflight
with:

```bash
scripts/rootless-docker-smoke.sh
```

This starts an isolated rootless daemon, renders the rootless Compose overrides,
and runs the real Agent container with in-process BoringTun, `/dev/net/tun`, and
user-namespace `CAP_NET_ADMIN`. It does not replace the multi-node traffic smoke;
Docker route discovery remains a separate route-provider concern for rootless
deployments.

The suite first validates the full management stack with non-mutating Agents, then starts a second stack with two concurrently initialized Control Planes sharing PostgreSQL, paired Signal/STUN services in the two Control Plane network namespaces, and two production `linux-command` Agents. The production phase discovers isolated IPv4 and dual-stack IPv6 workload bridge CIDRs before signing a multi-bootstrap route-authorized token, requires kernel WireGuard support, and verifies addresses, `AllowedIPs`/routes, handshakes, counters, and bidirectional workload HTTP. It stops the primary namespace, checks all three secondary service endpoints, repeats both address-family traffic checks, then changes a live Docker subnet through surviving heartbeat and peer-map reconciliation. Finally, it starts a third dry-run Agent only after failure and requires secondary STUN discovery, registration with a new VPN IP, Signal registration, heartbeat, peer-map sync, and an identity-signed peer-map query against the secondary Control Plane. The kernel Agents do not mount `/dev/net/tun`; that device is only needed when an operator deliberately selects a userspace WireGuard implementation that consumes TUN.

## Kubernetes

The Helm chart deploys a node-underlay VPN agent, not a CNI. It can advertise Kubernetes Service/API routes through a route-provider agent and optional RBAC-backed Service discovery.

Its production defaults set `agent.wireguardListenPort: 51820` and
`agent.stunBind: "0.0.0.0:51820"`. Helm rejects zero ports and mismatched values
before rendering the DaemonSet.

When relay advertisement and relay Service exposure are enabled, the DaemonSet
starts an `iparsd relay` sidecar in the same Pod. Its UDP target defaults to
`51830` so it does not collide with the Agent's `51820` WireGuard/STUN listener;
the relay Service exposes the advertised UDP port `51820` and HTTP port `9580`.
The sidecar reads the Agent Node ID from the shared `agent.json` state file and
waits for that file before serving, so relay admission responses use the same
identity that the Agent advertises. It exposes `/healthz` for startup, readiness,
and liveness checks. Use a different relay target if the Agent listener is
customized, and keep the Service's external endpoint aligned with the value
passed to `--relay-public-endpoint`.

`ipars k8s install` can override either side with
`--agent-wireguard-listen-port` or `--agent-stun-bind`; the omitted value is
derived from the supplied port, while conflicting explicit values are rejected
before Helm is invoked.

Every DaemonSet agent advertises its own discovered Service/API routes by default.
For a dedicated remote routing peer, set `agent.routeProvider=false` and
`serviceExposure.routeProviderNodeId=<node-id>` together; the chart rejects both
local-plus-remote ownership and a disabled local provider without a remote provider.
The CLI emits this pair automatically when `--route-provider-node-id` is used.
Kernel WireGuard needs kernel support plus `NET_ADMIN`/`NET_RAW`, but no
`/dev/net/tun` device mount.

Prepare separate join and Agent API token files. The install plan creates one
Kubernetes Secret with distinct keys and rejects key reuse:

```bash
kubectl -n heteronetwork-system create secret generic heteronetwork-join-token \
  --from-file=token=./join.token \
  --from-file=agent-api-token=./agent-api.token
```

```bash
ipars k8s install \
  --release heteronetwork \
  --namespace heteronetwork-system \
  --join-token-secret heteronetwork-join-token \
  --join-token-key token \
  --expose-relay \
  --relay-public-endpoint 203.0.113.10:51820 \
  --relay-admission-url https://relay.example.com:9580 \
  --relay-max-sessions 10000 \
  --relay-max-mbps 1000 \
  --allow-public-service-exposure \
  --relay-allow-source-cidr 203.0.113.0/24
```

Render and validate common chart modes with:

```bash
scripts/helm-smoke.sh
```

For a live Kubernetes cluster integration gate, provide an image that the cluster can
pull and run the disposable-namespace smoke. It verifies Helm's DaemonSet against real
control-plane, signal, and STUN services, signed token registration, namespace-scoped
Service discovery RBAC, agent peer-map synchronization, control-plane health metrics,
relay sidecar health and relay UDP/HTTP Service reachability through ClusterIP and
NodePort, relay-candidate publication, and, by default, a cross-agent WireGuard
handshake plus encrypted HTTP traffic:

```bash
HETERONETWORK_K8S_SMOKE_IMAGE_REPOSITORY=registry.example.com/heteronetwork \
HETERONETWORK_K8S_SMOKE_IMAGE_TAG=ci \
scripts/k8s-live-smoke.sh
```

The runner requires `kubectl`, `helm`, `jq`, and either `HETERONETWORK_K8S_SMOKE_HETERONETWORK_BIN`
or Cargo. It refuses an existing namespace, removes its generated namespace by default,
and never writes the signed token to command-line arguments. Set
`HETERONETWORK_K8S_SMOKE_KEEP_RESOURCES=1` only when retaining diagnostics is required.
Set `HETERONETWORK_K8S_SMOKE_AGENT_RUNTIME_BACKEND=dry-run` only for clusters where the
real WireGuard backend is intentionally unavailable; the default is `linux-command`.

For kind-based CI or a local disposable cluster, the wrapper creates a control-plane
and worker node, builds and loads a local image, invokes the same live smoke with the
production `linux-command` backend, then removes the cluster and generated image:

```bash
scripts/kind-k8s-smoke.sh
```

It requires `docker`, `kind`, `kubectl`, `helm`, `jq`, and Cargo or
`HETERONETWORK_K8S_SMOKE_HETERONETWORK_BIN`. Set `HETERONETWORK_KIND_K8S_SMOKE_KEEP_CLUSTER=1` to retain
the cluster and live-smoke namespace for diagnostics.

## Health Checks

Common probes:

```bash
export HETERONETWORK_AGENT_API_BEARER_TOKEN_PATH=/etc/heteronetwork/agent-api.token
ipars status --agent-url http://127.0.0.1:9780
ipars --control-plane-operator-api-bearer-token-path /etc/heteronetwork/control-plane-operator-api.token status --control-plane-url http://127.0.0.1:8443
ipars --agent-state-path /var/lib/heteronetwork/agent.json peers --control-plane-url http://127.0.0.1:8443 --node-id <node-id>
ipars --agent-state-path /var/lib/heteronetwork/agent.json routes --control-plane-url http://127.0.0.1:8443 --node-id <node-id>
ipars path status --agent-url http://127.0.0.1:9780
ipars --agent-state-path /var/lib/heteronetwork/agent.json path status --control-plane-url http://127.0.0.1:8443 --node-id <node-id>
ipars path events --agent-url http://127.0.0.1:9780
ipars relay status --relay-url http://127.0.0.1:9580
ipars relay probe --relay-url http://127.0.0.1:9580 --relay-udp 127.0.0.1:51820 --relay-admission-bearer-token <relay-secret> --send-invalid-credential
ipars stun probe --stun-server 127.0.0.1:3478
```

Prometheus-style metrics are exposed by control-plane, signal, STUN, relay, and agent HTTP services. Agent metrics use the same Bearer authentication as its `/v1/*` routes when configured. Control Plane, Signal, STUN, and Relay metrics require distinct operator Bearer credentials and are absent when those credentials are not configured. Relay `/v1/status` remains public for capability refresh, while relay admission uses its separate optional credential. Control-plane metrics include accepted/rejected WireGuard key-rotation and node-removal counters. OTLP HTTP/protobuf export is available with `--otel-enabled --otel-endpoint http://collector:4318`.

## Failure Behavior

- Existing WireGuard data-plane state and relay sessions continue when the control plane is unavailable.
- New joins, peer-map refreshes, policy changes, route changes, key rotations, and node removals require at least one reachable control plane.
- A successful peer-map refresh serializes application and inventories the live WireGuard interface plus its IPv4/IPv6 main-table routes before changing peers. It removes restart-surviving or rotated keys outside the active/pinned map directly by public key and removes stale HeteroNetwork protocol-240 routes by their live CIDR/metric/protocol identity. Shape-compatible direct `boot`/`static` routes on that dedicated interface are migrated from older releases. An unreachable control plane does not trigger cleanup; an inventory or stale-route deletion error leaves WireGuard peer state unchanged for that attempt and is retried on the next poll.
- Agents keep ordered control-plane and signal endpoint lists and retry failover endpoints without stopping the local data-plane loop. Connect and whole-request deadlines bound each endpoint attempt, including peers that accept TCP but never return HTTP.
- Signal failure prevents new path negotiation and hole-punch planning; existing selected paths remain in local runtime state until they expire or are replaced.
- Relay failure causes affected relay paths to renew or renegotiate. If direct candidates are available, path scoring can promote back to direct.
- Redundant control-plane instances can share durable SQL state. PostgreSQL schema initialization is transaction-locked so instances can start concurrently. Heartbeats commit candidates, relay capability, optional routes, health freshness, and local path state atomically after a per-node monotonic timestamp check; SQLite serializes the writer transaction and PostgreSQL locks the node row. Signal and STUN replicas must not share the primary's sole failure domain. The load harness verifies peer-map, path-state, relay-candidate, and existing relay dataplane survival after one process is stopped; the Docker gate additionally proves existing kernel-WireGuard IPv4/IPv6 traffic, post-failover route reconciliation, and a completely new Agent join through surviving Control Plane/Signal/STUN endpoints.

## Smoke Gates

Use these before publishing an operational change:

```bash
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
scripts/helm-smoke.sh
scripts/docker-smoke.sh
HETERONETWORK_LOAD_SMOKE_BUILD_DAEMON=1 scripts/load-smoke.sh
```

Privileged Linux hosts can also run:

```bash
scripts/netns-smoke.sh
```

That suite requires network namespace creation privileges, runs the actual `iparsd agent --preflight-only` path for kernel-netlink and (when `wg` is installed) command backends, proves that a restarted kernel-netlink backend can remove a pre-existing peer by public key without its lost Node ID cache, and proves that fresh command and netlink route managers can inventory and remove protocol-marked routes created by an earlier instance. It also runs the routed peer-quality UDP probe alongside route, WireGuard, hole-punch, and relay-fallback checks. Set `HETERONETWORK_NETNS_SMOKE_EBPF_OBJECT_PATH` to a built object to make real tracepoint attach and ring-buffer event delivery a required part of the suite; CI always sets it. The suite may require `wireguard-tools`, kernel WireGuard support, `iptables`, tracefs, BPF privileges, and forwarding sysctls.

`.github/workflows/ci.yml` runs the Rust/MSRV, 3/10/1000-node plus daemon-failover load, Helm, Docker Compose, privileged namespace, and two-node kind suites as independent CI jobs for every pull request and `master` push. The privileged namespace job installs pinned eBPF Rust and linker tools, builds the repository object, requires real syscall tracepoint attach plus `sendto(2)` delivery and cgroup-only IPv4/IPv6 TCP `connect(2)`, TCP established/closing sockops state, and UDP send-message delivery with kernel-derived endpoint metadata, and installs the matching Ubuntu kernel module package only when WireGuard is not already available. The Kubernetes job downloads fixed kind, kubectl, and Helm versions and verifies each binary archive against its pinned SHA-256 before creating the disposable cluster.

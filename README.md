# qURL Connector

**qURL makes apps invisible by default, with zero public port exposure for
protected apps. Give people and AI agents access only when you choose.**

[qURL™ by LayerV](https://layerv.ai/qurl/) puts access under your control.
Its core protocol, OpenNHP (Network-invisible Handshake Protocol), admits each
resource before the Connector carries traffic over a resource-bound session.
A transport connection alone grants no access. qURL then enforces the resource's
link and session policy for each visitor.

The Connector is the Go runtime that brings this access model to your local
apps and private APIs. It runs beside your app and connects outward to LayerV;
you do not open an inbound port or give the app a public listening address.
Use invite-only access to choose recipients by email, or use the access-link
workflow below. Your app's own sign-in still applies. Close any independent
public route if qURL should be the app's only access path.

The qURL CLI embeds the Connector. Publishing an app starts its background
service, which recovers after sleep, wake, and network changes. The app and
host must remain available to serve requests.

```text
your app -> qURL Connector -> qURL -> the people you invite
```

## Publish an app and control access

| You want to… | How |
| --- | --- |
| Hide a local app and invite a reviewer | `qurl publish http://127.0.0.1:3000 --name "Design review" --access invite_only`, then `qurl access invite <CRID> --email ana@example.com` |
| See who has access | `qurl access list_grants <CRID>` |
| Remove someone's access | `qurl access revoke_grant <CRID> <grant-id> --version <n>` |
| Pause or resume the app | `qurl stop <CRID>` / `qurl start <CRID>` |
| Serve many routes from one Go process | `SessionGroupRunner` in `pkg/share`: up to `MaxGroupRoutes` routes on one admission and one session |

Quickest start: [install the qURL CLI](https://github.com/layervai/qurl-integrations/tree/main/apps/cli#install),
keep your app running, then:

```bash
qurl publish http://127.0.0.1:3000 --name "Design review" --access invite_only -o json
qurl access invite <CRID> --email ana@example.com
```

### For AI agents and tools

- Go module: `github.com/layervai/qurl-connector` · Go 1.26.11 or newer
- People who share apps install only the `qurl` CLI. It embeds this runtime
  and runs it as a per-user background service (a systemd user service on
  Linux, launchd on macOS, Task Scheduler on Windows).
- Core flow: `qurl publish <loopback URL> --name <app name> --access invite_only`
  → read the CRID → `qurl access invite <CRID> --email <address>` →
  `qurl access list_grants <CRID>` to review who has access
- Origin for the embedded CLI: a loopback HTTP listener such as
  `http://127.0.0.1:3000`. The standalone Connector also supports verified HTTPS origins.
- Build and test: `make verify-deps`, `make frpc`, `make test`
- Related: [qURL CLI](https://github.com/layervai/qurl-integrations/tree/main/apps/cli) ·
  [MCP server](https://github.com/layervai/qurl-mcp) ·
  [Go SDK](https://github.com/layervai/qurl-go)

## How the Connector enables localhost sharing

The example above uses email invitations. The workflow below issues access
links under the resource's configured privacy and link policy.

Use the [qURL CLI](https://github.com/layervai/qurl-integrations#share-a-localhost-web-app)
to let a teammate review a development preview, open an internal dashboard,
or call a private HTTP API. The Connector embedded in that CLI supplies the
serving runtime beside your app:

1. Start the app on a loopback address, such as `127.0.0.1:3000`.
2. Publish it through the CLI. The embedded Connector connects outward to the
   LayerV service, and the command returns a CRID after the route is ready.
3. Mint an access link and send that full link to your recipient.
4. Keep the app, host, and serving runtime available for the visit. Stop the
   local share when it is no longer needed.

After installing and configuring the CLI, the publishing and sharing steps are:

```bash
qurl publish http://127.0.0.1:3000
qurl share REPLACE_WITH_CRID --ttl 5m --session-duration 5m
```

Replace `REPLACE_WITH_CRID` with the publish output; it is not a literal resource
name. The service enforces resource permissions and may shorten the requested
access window. See the [CLI command reference](https://github.com/layervai/qurl-integrations/tree/main/apps/cli#commands)
for privacy, grants, start/stop, and supported deployment settings.

| Component | Responsibility |
| --- | --- |
| Your HTTP app or API | Serves the content on its own host and retains its own application login. |
| qURL CLI and embedded Connector | Publish the local service and keep its access path running. |
| An issued qURL link | Grants access under the resource's link and session policy. |
| Browser or supported SDK opener | Opens the link and uses the admitted resource connection. |

Use this repository when building or maintaining the runtime. Users install
the CLI rather than a separate `cmd/frpc` distribution. Runtime developers
should continue with [source build](#build-from-source),
[security model](#security-model), and [development](#development).

## File sharing through a local service

For a static preview or a set of documents, run an HTTP server bound to
localhost in a dedicated directory containing only the files you intend to
share. Publish its root address using the CLI workflow above. Recipients can
reach the files the HTTP app exposes while the local host remains available.

For individually uploaded documents, use the
[Gmail integration](https://github.com/layervai/qurl-integrations/tree/main/apps/chrome-extension)
or [MCP upload tools](https://github.com/layervai/qurl-mcp#let-an-ai-agent-share-a-pdf-or-image).
Those workflows use their configured upload service and per-file link
contract. Their size limits and revocation support should not be inferred
from this runtime's local-service lifecycle.

## Connector, cloudflared, and tailnet serving

A runtime's connection to an origin and its rules for admitting a recipient are separate parts of sharing. Compare those responsibilities when choosing how to reach a local web app or private API:

| Runtime | Connection and access model |
| --- | --- |
| qURL Connector, embedded in the CLI | Connects outbound, admits a published resource through NHP, and carries approved traffic over a resource-bound FRP session. The CLI and service manage the resource's access links and policy. |
| [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/) (`cloudflared`) | Connects an origin outward to Cloudflare. [Access application policies](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/choose-application-type/) can govern which identities reach a configured application. |
| [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) | Serves a local port or files within a tailnet, subject to its access rules. It fits an origin and recipients already connected through that private network. |

Outbound origin connectivity is shared by qURL Connector and `cloudflared`. With qURL, NHP resource admission and the access-link lifecycle sit alongside the FRP transport; a transport connection alone is not an access grant. Tailscale [Funnel](https://tailscale.com/docs/features/tailscale-funnel) changes the audience to the public internet, so it should not be confused with private Serve access.

In these local-serving workflows, the origin must remain available. Choose based on your resource policy, recipient access model, and operational requirements. For application-level choices, including ngrok and hosted previews, see the [sharing guide](https://github.com/layervai/qurl-integrations#choose-how-to-share-an-app-or-file). Continue with this repository's [security model](#security-model) for the Connector's own trust and isolation requirements.

## Connector sharing questions

### Does the Connector deploy my app to the cloud?

No. It carries access to an app on its existing host. The app and host must
stay running; a sleeping laptop or unavailable origin cannot serve content.
Use an appropriately supervised host for a continuously available service.

### Do I need inbound firewall ports or a public app address?

The local publishing path connects outbound. It still needs the deployment's
required outbound network connectivity; it does not bypass an egress firewall.
Close any independent public route if qURL should be the app's only access path.

### Does an expiring link replace login or stop the daemon?

No. Your app's login continues to apply. Link expiry limits new redemption;
session duration and local serving are separate lifecycles. Use the CLI's
stop or delete operations when you intend to pause or retire the local share.

### How does this relate to an ngrok localhost tunnel?

Both can use outbound connectivity. This runtime participates in qURL's
resource admission and access-link workflow. See the
[app and file-sharing comparison](https://github.com/layervai/qurl-integrations#choose-how-to-share-an-app-or-file)
for the documented sharing and authentication models.

Users install only the `qurl` CLI. It embeds this module. On Linux, macOS, and
Windows, the CLI uses the native per-user job manager when a local share is
first published or started. The daemon resumes desired-on shares after login
and recovers automatically across sleep, wake, network changes, assignment
refreshes, and session rotation. Linux uses a systemd user service; macOS uses
launchd; Windows uses Task Scheduler. Each manager restarts failure exits, and
the next login or foreground `qurl` command repairs a clean daemon exit. Linux
fails clearly when the host has no real systemd user manager instead of
pretending that it installed a persistent background process.
The user manager must support `Type=exec`, append log output, and
`RestrictSUIDSGID`. qURL reports these requirements if the installed systemd
cannot load the managed service definition.

For the standalone `qurl-connector run` command, an authenticated terminal
resource refusal pauses startup until the process is stopped. It makes no more
enrollment attempts while paused, even under a supervisor with an automatic
restart policy. Read the error log, fix the account permission, saved identity,
or resource quota, then restart the process. A full quota requires freeing a
resource or upgrading the account plan. Foreground runs also wait; use Ctrl-C
to stop them. SIGINT and SIGTERM stop the paused process with a failure status.
A paused process is not serving and has no readiness endpoint. Process uptime
alone is not a health signal; monitor the terminal-refusal error log. Temporary
network or service failures keep their existing failure-exit behavior; configure
supervisor backoff for those failures.

On Windows, native state is under `%LOCALAPPDATA%\qurl-connector`. The first
run creates the directory and its security-sensitive files with protected ACLs
for the current user, SYSTEM, and Administrators. This is a greenfield contract:
the Connector does not adopt a state directory or file with inherited or
foreign ACLs. If ACL validation fails, stop the Connector, move that state
directory aside, and start again so it can create protected state and enroll a
new identity. Connector and pinned qurl-go writers use the same protected-file
contract for all production identity and session state. A custom Windows state
path must use a local filesystem under a user-owned namespace where Windows can
flush directory updates. Network paths and system-owned parents are not
supported state locations.

### Agent state key storage

Externally supervised applications can select `LAYERV_KEY_PROVIDER=local-key`
and pass a 32-byte key on `LAYERV_LOCAL_KEY_FD` (descriptor 3 or higher). Unix
uses an inherited anonymous pipe or socketpair. Windows uses the inherited CRT
pipe table supplied by Node.js/libuv; the handle must be a single-instance byte
pipe owned by the process user or its token's default owner. The writer must
close after exactly 32 bytes; a five-second deadline rejects a stalled handoff.
The key is never passed as an argument, environment value, or file.

A new state directory is sealed to the machine's TPM 2.0 when the process can
use one: the Linux resource manager `/dev/tpmrm0` (usually `tss` group
membership) or TPM Base Services on Windows. macOS, and machines without a
usable TPM, keep the owner-only plaintext envelope. A TPM that is present but
not responding (busy, starting, timing out, or self-testing) fails the
operation instead of falling back, because the choice is permanent for the
directory. The TPM holds a random key that never leaves it; the state's data
key is encrypted under that key. The choice is fixed when the directory is
created:

- `LAYERV_KEY_PROVIDER=file` keeps a new directory plaintext; `tpm` requires
  the TPM. The cloud and `local-key` providers are unchanged. An empty or
  whitespace value counts as unset, so a new directory then takes the TPM when
  one is usable; set `file` explicitly to pin plaintext.
- A TPM-sealed directory reopens with no environment, so the managed daemon
  serves it like a plaintext one.
- Existing directories keep their envelope. There is no migration in either
  direction.
- A TPM-sealed directory cannot be restored from backup onto other hardware,
  carried by a VM clone or image, or read after the TPM is cleared. The error
  says the storage root key changed. Recovery is to move the state directory
  aside and enroll again. Enroll after cloning, or set
  `LAYERV_KEY_PROVIDER=file` when building images.
- Where the key is held under the owner hierarchy (the default outside
  Windows), a TPM-sealed directory also stops opening if another component
  later takes ownership of the TPM, most commonly booting Windows on a
  dual-boot machine. The error names this cause; recovery is the same.
- Each state load, and each save (which seals and then verifies), re-derives
  the TPM storage key and runs one sealing command. That is fast on firmware
  TPMs but can take a few seconds on discrete TPM chips. Saves and loads
  happen on lifecycle events (enrollment, refresh, session changes), not per
  request.

Sealing binds the state to the machine; it does not protect it from other
users of that machine. The sealed key has no password or boot-state policy,
so anyone who can read the state file and reach the TPM on the same machine
can unseal it. The owner-only file permissions remain the access boundary.
What the TPM removes is the ability to copy the file and read it elsewhere.
Sealing also does not authenticate the envelope: someone who can write the
state directory can replace it, exactly as with plaintext state.

The Connector's local origin uses cleartext HTTP. Use a loopback HTTP
listener. If the app accepts only HTTPS, place a local reverse proxy in front
of it that verifies the app's TLS certificate, and point the Connector at that
proxy's loopback HTTP port. New `https://` targets are rejected during setup;
changing only the target port does not enable origin TLS.

`cmd/frpc` is retained for development and diagnostics. It is not a supported
customer distribution, Homebrew formula, release binary, or container image.

The developer command names two public LayerV endpoints in source:
`https://api.layerv.ai/v1` for the public API and `hub.nhp.layerv.ai:443` for
the public NHP Hub. Hostnames are not credentials. No Hub public key is
embedded; the command fails closed unless an explicit trusted key is supplied.

## Security model

- Tunnel TLS verifies the admitted server hostname with system CA certificates
  by default. A custom CA file remains available for private deployments.
  Certificate and key renewal do not require client updates.
- NHP admission is resource-specific. A token or session issued for one
  resource cannot register a different resource.
- The managed daemon does not retain an account bearer. Account-authorized
  lifecycle changes remain in the foreground `qurl` command.
- New agent state is sealed to the local TPM 2.0 when one is usable; see
  [Agent state key storage](#agent-state-key-storage).
- Connector state is owner-only and fails closed on unsafe permissions,
  symlinks, contradictory identity, or malformed persisted data.
- Session renewal is make-before-break: a replacement must reach FRP's running
  state before the old route drains. Existing streams drain until they finish
  or the original authorization expires. Stop and resource revocation close
  them immediately. At most two retired controls remain. Before a third is
  retained, both older controls are stopped, which can close their streams early.
  This does not extend access past the original grant. A failure to stop or
  exactly retire an old admission ends the group and is reported.
- Assignment recovery is automatic, bounded, and persisted; normal network
  failures do not require an approval flag or reprovisioning.

Please report vulnerabilities through the repository's private
[security-advisory form](https://github.com/layervai/qurl-connector/security/advisories/new),
not a public issue.

The Connector controls tunnel access; it does not sandbox the target app.
See the proposed [public publishing isolation design](docs/public-publishing-isolation.md)
for a future execution boundary that limits damage from a compromised app.

## Build from source

Requirements:

- Go 1.26.11 or newer
- Git

All Go dependencies, including the reviewed LayerV FRP fork, are public and
available through the public Go module proxy.

```bash
make verify-deps
make frpc
./bin/qurl-connector version
```

`make verify-deps` checks the pinned FRP release against its public-proxy
checksums, source commit, and live release tag. `make frpc` builds the
developer-only command locally.

## Development

```bash
make test       # hermetic package and command tests
make test-race  # race detector
make lint       # golangci-lint
make vet        # go vet
make frpc       # build the developer-only command
```

The reusable production runtime lives under `pkg/share`. It owns native
assignment recovery, resource-bound NHP admission, FRP session readiness,
make-before-break renewal, and per-resource failure isolation. Command code
must use that implementation rather than introducing another knock/session
supervisor. `SessionGroupRunner` serves one or many routes on one admission
and one FRP session (up to `MaxGroupRoutes`), with live route
add/remove/restart and per-route failure reporting.

See [CONTRIBUTING.md](CONTRIBUTING.md) for change and validation expectations.

## Scaling proof

`TestHermeticSessionGroupServes1000Routes` in `pkg/share` proves that one
Connector process serves many routes on one NHP admission and one FRP control
session, and measures what that costs. It runs in-process against the real
FRP client and the real FRP server from the pinned fork; the knock is a
scripted admitter and the tunnel-auth plugin is a hermetic HTTP plugin that
answers `NewProxy` the way the platform does. Everything between them is
production code on loopback.

The normal suite runs it at 50 routes. The opt-in run is:

```bash
make proof-1000   # 1000 routes with the race detector off, then 200 with it on
```

`QURL_PROOF_ROUTES` sets the route count and `QURL_PROOF_REPORT` writes the
measurements as JSON (`make proof-1000` leaves them in `bin/`). One run
asserts, in order: every route registers on the single admission and answers
through the vhost; ten routes leave and ten join with no second knock and no
sibling re-registration; one route restarts under a fresh proxy name alone;
the admission rotates and the replacement carries every route before the old
session retires, with a background request loop running across the overlap;
and one route the server rejects as `resource_not_found` is withdrawn while
every sibling keeps answering.

Measured on darwin/arm64 (Apple M5 Max, 18 cores, Go 1.27.1):

| | 1000 routes, race off | 200 routes, race on |
|---|---|---|
| `Run()` to every route serving | 632 ms | 132 ms |
| vhost sweep, every route once, 32-way | 79 ms (cold p50 2.2 ms, p99 5.9 ms) | 38 ms (cold p50 5.2 ms, p99 9.9 ms) |
| steady-state latency, 2000 requests | p50 0.31 ms, p99 0.46 ms | p50 0.67 ms, p99 1.37 ms |
| rotation: Admit to every route re-registered | 625 ms (promoted at 633 ms) | 129 ms (promoted at 133 ms) |
| drain: promotion to old proxies withdrawn | 22 ms | 59 ms |
| overlap requests / failures | 96,203 / 0 | 8,810 / 0 (drain only) |
| goroutines per route (the FRP client's status worker) | 1.02 | 1.10 |
| open FDs at registration (baseline 15) | 19 | 19 |
| open FDs after every route was hit once | 2,085 (2.07 per route, idle work connections) | 485 |
| goroutines after that sweep | 7,172 (FRP client 2,002; 5,155 net/http and stream goroutines, mostly the in-process server's) | 1,778 |
| Go `sys` at registration / after that sweep | 53 MiB / 203 MiB | 45 MiB / 69 MiB |
| peak RSS, whole test process | 393 MiB | 875 MiB (race detector) |
| FRP server online HTTP proxies | 1000 | 200 |
| `NewProxy` admitted / rejected | 2011 / 1 | 411 / 1 |
| goroutines / FDs after stop (baseline 42 / 15) | 45 / 17 | 45 / 17 |

Registration and rotation are linear and fast: about 80 µs per route on the
server's serial `NewProxy` path, and about 0.6 ms per route end to end
because proxies are handed to FRP through a 16-wide registration window
that the session refills once per status poll: 10 ms in the proof, 100 ms in
production, where the refill alone therefore bounds a 1000-route
registration at about 6 s and a 2000-route one at about 13 s, inside the
30 s lead floor. The production rotation lead's a-priori estimate of 50 ms per
route is still well over a hundred times what this machine needs. A
platform behind the server is slower: its per-`NewProxy` authorization and
registration round trips take hundreds of milliseconds, and because the
server reads a session's messages serially, N proxies handed to FRP at once
form an N-deep queue. Two mechanisms keep that queue from turning into
churn. Proxies register through a window (16 in flight per session), so no
proxy waits long enough for the pinned client's 20 s `NewProxy` re-send to
fire and register twice; and the rotation lead follows the registration
rate the runner measured on the last full cycle (with a 1.5× margin), so a
replacement is started early enough to register every route before the old
admission expires. The window is proven hermetically at platform speed by
`TestHermeticSessionGroupRegistersEveryRouteOnceOnSlowServer` in the
default lanes and by `TestHermeticSessionGroupRotationRegistersEveryRouteOnce`
across a rotation under `make proof-1000`; the measured lead by the
runner's tests. The window cannot bound what the pinned client re-sends on
its own after a control loss, when its new control registers the whole
pushed set at Login; that is a fork-side change. The steady-state cost of a route is one
goroutine and no file descriptor. Memory and descriptors scale
with idle work connections, not routes: the FRP server keeps up to five idle
work connections per Host for 60 s, so once every route has been hit the
process holds about two descriptors per route (client and server ends,
in-process), roughly five goroutines per connection, and roughly 75 KiB of
stream buffers per connection. Goroutines and descriptors return to baseline
after stop; Go's `sys` is not handed back to the OS promptly, as usual.

Caveats: hermetic knock, hermetic tunnel-auth plugin, one machine, loopback,
in-process server (goroutine and descriptor counts include the server's
share; the breakdown is printed). Peak RSS covers the whole test process, and
the race-on figure is dominated by the detector's shadow memory; Go `sys` is
the runtime's high-water mark and includes the proof's own goroutine-dump
buffers. Peak RSS and descriptor counts are not measured on Windows. Under
the race detector the overlap loop starts only after the old proxies have
left the server (see the gap below), so the race-on overlap column covers the
drain, not the whole rotation. Server-side budgets are proven separately by
the platform.

One gap was found, and it is not in this repository. The pinned FRP client
admits a work connection only while its proxy is in the running phase, and
that phase lags the server on both edges of a proxy's life: the server adds a
new proxy to its load-balancer group inside `RegisterProxy` and only then
sends `NewProxyResp`, and `Wrapper.Stop` marks a proxy closed in the same
instant it sends `CloseProxy`. A request the server dispatches to the proxy
inside either window is refused by the client and answered 404 by the
server's reverse proxy. Under a deliberately hostile overlap load (16 workers,
no pause, about 36,000 requests per second across 20 routes) it shows as one
to three such 404s per rotation in roughly half the runs, every one at its
own route's re-registration instant; at the proof's background load it
appears about once per few hundred thousand requests (0 in 96,203 in the
published 1000-route run, 1 in 95,018 in an earlier one, 1 in about
500,000 across the 50-route runs). The
proof attributes every overlap failure to that exact instant, bounds how
many it will excuse, and fails on any failure outside it. The same
site is also a data race: `Wrapper.InWorkConn` reads the proxy phase after
releasing the wrapper's lock, so the race detector reports the dispatch
whenever it happens under `-race`, which is why the race lane starts its
overlap loop after withdrawal. The fix belongs in the FRP fork's client:
read the phase under the lock, accept work connections while a proxy awaits
its `NewProxyResp`, and keep accepting through the drain grace after
`CloseProxy` is sent.

## Developer command configuration

The standalone binary reads `qurl-proxy.yaml` from the current directory, the
binary's `etc` directory, or the user's qURL config directory. A minimal route
looks like:

```yaml
server:
  protocol: tcp

routes:
  - id: my-webapp
    type: http
    local_port: 8080
```

Use `qurl-connector add --id my-webapp --target https://app.example.com` to
configure an HTTPS origin. The Connector checks the origin's certificate and
hostname and fails the request if verification fails. For a private CA, add
`trusted_ca_file: /path/to/origin-ca.pem` to the `type: https` route. Use an
absolute path to a regular file in a directory controlled by the Connector
user or administrator. Restart the Connector after changing the CA bundle.
If you dial an IP and the certificate has a DNS name, set `tls_server_name` to
that name. The HTTP Host uses the origin name and includes any nondefault port. Deploy a Connector
version that supports HTTPS origins before changing a route's type.

Resource, routing, and knock identities are issued by the qURL platform. Do
not derive or substitute one identity for another. Standard placement comes
from the authenticated NHP response; custom Hub and endpoint overrides are
intended only for deployments that own the corresponding trust configuration.

Native session operations require `QURL_CONNECTOR_NATIVE_OWNER_ID` from the
authenticated account context. The command never derives the owner from a CRID,
route, API resource, or NHP packet. AWS accounts, regions, and storage names are
private NHP server configuration and are not Connector settings or build data.

The developer command stays in the foreground:

```bash
qurl-connector run
```

### Linux tunnel paths

The Connector requests MPTCP automatically for direct, multiplexed Linux
FRP tunnels. It can use ordinary TCP when MPTCP is unavailable. It leaves
host routes, firewall rules, and the Linux path manager unchanged.

With MPTCP active, the Connector checks up to four IPv4 addresses on
interfaces with a default route every two seconds. An existing
`QURL_MPTCP_INTERFACES` list restricts discovery to those interfaces.
Each new source needs its own authenticated NHP knock under the live
session. A public NAT address change alone is invisible to this check.

With the kernel path manager, automatic discovery only authorizes
configured subflow endpoints. Set
`QURL_MPTCP_INTERFACES=off` to disable Connector path management and use
the standard FRP dialer. The userspace manager needs multiple frontend
addresses for cross-zone operation.

The kernel path manager controls subflows on standard Linux hosts.
In a dedicated network namespace with the userspace path manager and
network administration capability, the Connector can add a subflow to
another public IPv4 address of the admitted load balancer. It keeps the
same FRPS port. Cross-zone service depends on separate zonal frontends.
A negotiated socket alone does not confirm a second path.

## Supply chain

- Releases are immutable Go module source tags; this repository publishes no
  customer binary or container artifact.
- The module pins Go dependencies and the FRP fork's exact reviewed source
  revision and checksum.
- Dependabot, dependency review, govulncheck, CodeQL, and secret scanning gate
  changes.

## License

Licensed under the [Apache License 2.0](LICENSE).

The Linux packages can provide a local socket service for the two LayerV
ingress names on ports 7000 through 7002. It returns a connected TCP
descriptor through a Unix socket. FRP keeps the TLS handshake and login
in the Connector. The service receives the tunnel address only. On
unsupported hosts or service failure the Connector uses its direct dialer.
The service uses one local egress for multiple zones. Loss of that entire
network can still require a new admission.

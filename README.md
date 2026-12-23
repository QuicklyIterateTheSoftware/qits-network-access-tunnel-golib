# qits-network-access-tunnel-golib

The tunnel core of the Android app (`qits-landing-kotlinapp`, epic qits-2397): a userspace
WireGuard device (wireguard-go) on gVisor's netstack, with the private edge as its one peer, and an
HTTP proxy on `127.0.0.1` that dials platform names through it. There is no `VpnService` and no TUN
interface: only what the app sends to the proxy uses the tunnel, and only while the app holds it up.

It is bound for Android with gomobile and released as an `.aar`,
`eu.wohlben.qits:qits-network-access-tunnel:<version>`, in the platform's Maven repository
(`.config/qits/release.yml`, qits-release's `android-library` archetype). The `.aar` is not a Go
module: no Go version of this repository is published.

The app pins it in its Gradle version catalog (`gradle/libs.versions.toml`, `qitsTunnel`).
qits-maintenance reads that pin and bumps it after each release of this repository (qits-4977).

## API (package `tunnel`)

```go
func Start(tunnelJSON string, privateKey string) (*Tunnel, error)
func (t *Tunnel) ProxyPort() int            // HTTP proxy on 127.0.0.1
func (t *Tunnel) LastHandshakeUnix() int64  // 0 before the first handshake, and after Stop
func (t *Tunnel) Running() bool             // true from Start until Stop
func (t *Tunnel) Stop() error               // idempotent
func GenerateKeyPair() (*KeyPair, error)    // KeyPair{PrivateKey, PublicKey string}, base64
type Logger interface{ Log(line string) }
func SetLogger(l Logger)                    // off (nil) by default
```

- `Start` takes the network-access tunnel answer, the JSON of
  `GET /network-access/api/peers/{peerId}/tunnel` (and of the device redeem):
  `{peerId, tunnelIp, edge: {publicKey, publicAddress, listenPort, dnsAddress, tunnelCidr, mtu,
  domain, routedCidrs}}`, and the phone's base64 X25519 private key. It validates both, brings the
  device up with MTU `edge.mtu`, and listens on `127.0.0.1` at an ephemeral port. Every call makes a
  new tunnel, so stop the previous one first. It may block on resolving `edge.publicAddress`: call
  it off the main thread.
- `Stop` closes the proxy's port, every connection it dialled or took over (CONNECT tunnels,
  upgraded websockets, forwarded requests) and the device. A second call does nothing.
- Logging goes to the app's `Logger` and is off by default. No line carries a key.

In Java and Kotlin, gomobile prefixes the `-javapkg` to the Go package name, so the classes are in
`eu.wohlben.qits.tunnel`. The package-level functions are static methods of the class
`Tunnel`, and the `Tunnel` struct, whose name that class takes, is the class `Tunnel_`:

```kotlin
import eu.wohlben.qits.tunnel.Tunnel

val t = Tunnel.start(tunnelJson, privateKey)   // a Tunnel_
val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", t.proxyPort().toInt()))
t.stop()
```

## What the proxy does

- **CONNECT** for https and wss, and **absolute-form** requests (`GET http://host/...`) for http
  and ws, `Upgrade` included. Anything else is 400.
- **In the zone**: a name equal to `edge.domain` or ending in `.<edge.domain>` is resolved by DNS
  over the tunnel, an A query to `edge.dnsAddress:53` (qits-dns's tunnel view, through
  qits-gateway). Each attempt waits 2.5 s, and a timed-out attempt is retried once. The answer must
  lie in `edge.tunnelCidr` or an `edge.routedCidrs` entry, and is dialled through the tunnel; an
  answer outside them is refused with 403 and never dialled.
- **IP literals** in those networks go through the tunnel; any other goes direct.
- **Every other name** is resolved and dialled directly, outside the tunnel.
- The device's allowed IPs are the DNS address as a /32 and each routed network.
- **No keepalive.** `persistent_keepalive_interval` stays unset (qits-2398): the edge never starts
  a connection, and a phone in the background stays silent. `LastHandshakeUnix` is therefore when
  the edge last answered, not proof that it answers now.

The proxy listens on loopback only, but every app on the phone can reach loopback. It reaches no
more than the phone's own tunnel peer is allowed by the edge.

## Layout

- `tunnel/`: the bound package, and the only one gomobile sees. Its exported surface uses only
  types gomobile binds (strings, ints, bools, errors, pointers to exported structs, a callback
  interface). Keep it that way: everything else lives under `internal/`.
- `internal/answer`: the tunnel answer and its validation.
- `internal/wgkey`: WireGuard keys.
- `internal/uapi`: the UAPI text for `IpcSet`, and the last handshake from `IpcGet`.
- `internal/tunneldns`: the DNS resolver over the tunnel.
- `internal/proxy`: the proxy and its split rule.

These re-implement the small parts of `qits-network-access-service/access-client` they need
(its packages are internal to that module) and follow the same wireguard-go and gvisor versions.

## Build

    go vet ./... && go test ./...

`tunnel/tunnel_test.go` runs an in-process WireGuard peer, a second wireguard-go device on netstack
over loopback UDP, which serves DNS for the zone, HTTPS with a websocket echo, and plain HTTP. It
needs no root. `TestNoKeepaliveIsSentWhileIdle` idles for 45 s, in parallel with the rest.

The `.aar`, with ci-slot's Android SDK and NDK:

    gomobile bind -target android -androidapi 29 -javapkg eu.wohlben.qits \
      -o target/qits-network-access-tunnel.aar ./tunnel

`go.mod` names `golang.org/x/mobile/cmd/gobind` as a tool, so the module graph holds the
`golang.org/x/mobile` that gomobile's generated code imports. It is the version ci-slot's
gomobile is built from. `go tool gobind -lang=go,java -javapkg eu.wohlben.qits -outdir
<dir> ./tunnel` checks the bindings without an NDK.

The `go` directive follows the platform's ci-slot Go. Raise it when ci-slot moves, and never above it.

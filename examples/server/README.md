# Native OpenVPN server example

This command embeds the native Go OpenVPN server with the optional Linux TUN
packet adapter. It is an embedding demonstration, not a panel or a production
service. Certificate-only authentication is the default; password or account
policy belongs in application code through `server.Config.Authenticate` and
`SessionPolicy`.

The command reads an explicit certificate, private key and client CA file,
binds an explicit numeric listen address, creates a fresh nonpersistent TUN
interface and starts forwarding. It does not configure TUN addresses, link
state, MTU, routes, DNS, forwarding, NAT or firewall rules.

```sh
go run ./examples/server \
  -network udp \
  -listen 127.0.0.1:1194 \
  -cert /path/to/server.crt \
  -key /path/to/server.key \
  -ca /path/to/ca.crt \
  -gateway 10.49.0.1/24 \
  -tun ovpn-test0 \
  -mtu 1500
```

Optional flags: `-network tcp`, `-gateway6 fd49::1/64`, `-sessions N`.
`-sessions` defaults to 64, matching a `/24` dynamic pool; configure a smaller
gateway prefix with an explicit smaller `-sessions` value. The example is
certificate-only by default and binds loopback unless `-listen` is explicitly
changed. It never enables UDP Float or Internet NAT. Use a
protected key file and generated test credentials; do not commit private keys.

## Isolated Linux lab run

Use a disposable network **and mount** namespace with private mount propagation
and a writable private `/run/netns`, plus test credentials generated for the
experiment. The example creates only the requested TUN name; configure the
owned interface in that namespace and remove resources when finished:

```sh
go build -o /tmp/ovpn-server-demo ./examples/server
sudo unshare --net --mount --propagation private bash -c '
  set -euo pipefail
  mount --make-rprivate / &&
  mount -t tmpfs tmpfs /run && mkdir -p /run/netns &&
  ip link set lo up
  /tmp/ovpn-server-demo -network udp -listen 127.0.0.1:1194 \
    -cert ./test-server.crt -key ./test-server.key -ca ./test-ca.crt \
    -gateway 10.49.0.1/24 -gateway6 fd49::1/64 -tun ovpn-test0 -mtu 1500 &
  pid=$!
  cleanup() {
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  }
  trap cleanup EXIT
  ready=0
  for _ in $(seq 1 50); do
    kill -0 "$pid" 2>/dev/null || { echo "example server exited" >&2; exit 1; }
    if ip link show dev ovpn-test0 >/dev/null 2>&1; then ready=1; break; fi
    sleep 0.1
  done
  [ "$ready" -eq 1 ] || { echo "owned TUN did not appear" >&2; exit 1; }
  ip addr add 10.49.0.1/24 dev ovpn-test0
  ip link set dev ovpn-test0 mtu 1500 up
  ip route add 10.49.0.2/32 dev ovpn-test0
  ip -6 addr add fd49::1/64 dev ovpn-test0 nodad
  ip -6 route add fd49::2/128 dev ovpn-test0
  # Optional, namespace-scoped only:
  # sysctl -w net.ipv4.ip_forward=1
  # iptables -t nat -A POSTROUTING -s 10.49.0.0/24 -j MASQUERADE
  # ... use the isolated lab client, then clean shutdown:
  kill -TERM "$pid"
  wait "$pid"
  trap - EXIT
'
```

The interface exists only while the opened descriptor (and therefore the
command) is alive. Exit with Ctrl-C/SIGTERM and delete the disposable
namespace/resources; never flush routes or reset global firewall rules on a
production host. Bind a test service to `10.49.0.1`/`fd49::1` only after
assigning the gateway addresses to the owned TUN. Passing `-gateway6` is
required when configuring or testing the IPv6 example.

For a password-enabled embedding, provide an application-owned context-aware
`Authenticate` callback and set `AuthMode` to `CertificateAndPassword`,
`OptionalCertificateAndPassword` or `PasswordOnly`; use an application-owned
`SessionPolicy` for disabled/expired/quota/revoked accounts and call
`DisconnectUser`/`DisconnectSession` when policy changes. See
[`docs/INTEGRATIONS.md`](../../docs/INTEGRATIONS.md) for the full embedding
contract and accounting guidance.

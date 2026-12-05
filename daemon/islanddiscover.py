#!/usr/bin/env python3
"""Tahsin Island discovery (island-discover) v0.1 - prototype.

Reads this host's own view of the network it is on - interfaces, addresses,
routes, the ARP neighbour table, DNS resolvers, established TCP peers - and
prints the topology as JSON in the shape the network simulator imports
(schema "tahsin-topology/1": nodes and links, plus provenance and notes).

What it does not do: it does not scan anything. It sends no packets, probes
no other device, and needs no root. Everything it reports was already known
to this host. A host's view of its neighbours is not a map of the network:
devices that have not talked to this host recently are absent, other subnets'
internals are invisible, and switch-level links (LLDP/CDP) need access this
script does not have. The emitted "notes" list says exactly what could not
be seen on this run.

Python standard library only.

Usage:
  island-discover.py              print the topology JSON to stdout
  island-discover.py --serve      answer the simulator's "read the network"
                                  button over HTTP (default 127.0.0.1:8770,
                                  this machine only - the page running on this
                                  same host reaches it). --bind 0.0.0.0 exposes
                                  this host's view to the LAN; that is your call.
"""
import argparse, ipaddress, json, os, platform, socket, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCHEMA = "tahsin-topology/1"
MAX_ARP = 60          # neighbour nodes at most
MAX_PEERS = 25        # established external TCP peers at most


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def hex4(h):  # /proc little-endian hex IPv4
    return str(ipaddress.IPv4Address(bytes.fromhex(h)[::-1]))


def mask_bits(hexmask):
    return bin(int(hexmask, 16)).count("1")


# ---------------------------------------------------------------- sources
def interfaces():
    """name -> {mac, state, mtu} from /sys."""
    out = {}
    base = "/sys/class/net"
    try:
        names = os.listdir(base)
    except OSError:
        return out
    for n in names:
        out[n] = {"mac": read(os.path.join(base, n, "address")).strip(),
                  "state": read(os.path.join(base, n, "operstate")).strip(),
                  "mtu": read(os.path.join(base, n, "mtu")).strip()}
    return out


def local_ips():
    """IPv4 addresses that are local to this host, from /proc/net/fib_trie."""
    ips = []
    prev = None
    for line in read("/proc/net/fib_trie").splitlines():
        s = line.strip()
        if s.startswith("|--") or s.startswith("+--"):
            addr = s.split()[-1]
            if addr.count(".") == 3:
                prev = addr
        elif "host LOCAL" in s and prev:
            ips.append(prev)
    return sorted(set(ips), key=lambda a: tuple(int(p) for p in a.split(".")))


def routes4():
    """/proc/net/route -> (subnets per iface, gateways per iface)."""
    subnets, gateways = [], []
    for line in read("/proc/net/route").splitlines()[1:]:
        f = line.split()
        if len(f) < 8:
            continue
        iface, dest, gw, mask = f[0], f[1], f[2], f[7]
        if dest == "00000000":
            if gw != "00000000" and iface != "lo":
                gateways.append((iface, hex4(gw)))
        elif mask != "FFFFFFFF" and iface != "lo":  # host routes carry no topology
            cidr = "%s/%d" % (ipaddress.IPv4Address(int.from_bytes(bytes.fromhex(dest)[::-1], "big")), mask_bits(mask))
            if not cidr.startswith("169.254."):  # link-local is not a real subnet
                subnets.append((iface, cidr))
    return subnets, gateways


def ips6():
    out = []
    for line in read("/proc/net/if_inet6").splitlines():
        f = line.split()
        if len(f) >= 6 and f[5] != "lo":
            a = ipaddress.IPv6Address(int(f[0], 16))
            if not a.is_loopback and not a.is_link_local:
                out.append((f[5], "%s/%s" % (a, f[2]), a))
    return out


def arp():
    out = []
    for line in read("/proc/net/arp").splitlines()[1:]:
        f = line.split()
        if len(f) >= 6 and f[2] != "0x0" and f[3] != "00:00:00:00:00:00":
            out.append({"ip": f[0], "mac": f[3], "iface": f[5]})
    return out


def resolvers():
    out = []
    for line in read("/etc/resolv.conf").splitlines():
        f = line.split()
        if f[:1] == ["nameserver"] and len(f) > 1:
            out.append(f[1])
    return out


def tcp_peers(nets):
    """Established TCP peers (this host's own table), external ones only."""
    out = []
    for fn in ("net/tcp", "net/tcp6"):
        for line in read("/proc/net/" + fn).splitlines()[1:]:
            f = line.split()
            if len(f) < 4 or f[3] != "01":
                continue
            raw = f[2].split(":")[0]
            try:
                if len(raw) == 8:
                    a = ipaddress.IPv4Address(bytes.fromhex(raw)[::-1])
                else:
                    b = bytes.fromhex(raw)
                    b = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
                    a = ipaddress.IPv6Address(b)
            except ValueError:
                continue
            if a.is_loopback or any(a.version == n.version and a in n for n in nets):
                continue
            out.append(str(a))
    return out


# ---------------------------------------------------------------- discovery
def discover():
    hostname = socket.gethostname()
    ifaces = interfaces()
    notes = []
    nodes, links = [], []
    lids = set()

    def node(nid, label, kind, cidr="", ip=""):
        if nid in lids:
            return
        lids.add(nid)
        nodes.append({"id": nid, "label": label, "kind": kind, "cidr": cidr, "ip": ip})

    def link(a, b):
        if {"a": a, "b": b} not in links and {"a": b, "b": a} not in links:
            links.append({"a": a, "b": b})

    node("host", hostname, "host")

    # subnets this host sits on, from its own routing table
    subnets, gateways = routes4()
    for iface, cidr in subnets:
        node("net:" + iface, "%s (%s)" % (cidr, iface), "subnet", cidr=cidr)
        link("host", "net:" + iface)
    for iface, cidr, _a in ips6():
        if _a.is_link_local:
            continue
        node("net6:" + iface, "%s (%s)" % (cidr, iface), "subnet", cidr=cidr)
        link("host", "net6:" + iface)
    if not subnets and not ips6():
        notes.append("No IPv4 routes or IPv6 addresses were readable; "
                     "the host's own subnets could not be determined on this system.")

    # default gateways
    for iface, gw in gateways:
        node("gw:" + gw, gw, "gateway", ip=gw)
        target = "net:" + iface if ("net:" + iface) in lids else "host"
        link("gw:" + gw, target)

    # neighbour table (ARP): only devices this host has talked to recently
    gwips = {gw for _i, gw in gateways}
    arp_n = [e for e in arp() if e["ip"] not in gwips]  # gateways already have their own node
    shown = arp_n[:MAX_ARP]
    for e in shown:
        node("nb:" + e["ip"], e["ip"], "neighbour", ip=e["ip"])
        target = "net:" + e["iface"] if ("net:" + e["iface"]) in lids else "host"
        link("nb:" + e["ip"], target)
    if len(arp_n) > MAX_ARP:
        notes.append("ARP table had %d entries; only the first %d are shown."
                     % (len(arp_n), MAX_ARP))
    notes.append("The neighbour (ARP) table only shows devices this host has "
                 "exchanged packets with recently. Devices that stay silent "
                 "toward this host are not in it.")

    # DNS resolvers this host is configured to use
    for ip in resolvers():
        node("dns:" + ip, ip, "dns", ip=ip)
        target = "host"
        try:
            a = ipaddress.ip_address(ip)
            for iface, cidr in subnets:
                if a in ipaddress.ip_network(cidr, strict=False):
                    target = "net:" + iface
                    break
        except ValueError:
            pass
        link("dns:" + ip, target)

    # established TCP peers outside the local subnets
    nets = [ipaddress.ip_network(c, strict=False) for _i, c in subnets]
    peers = tcp_peers(nets)
    for ip in peers[:MAX_PEERS]:
        node("peer:" + ip, ip, "peer", ip=ip)
        link("peer:" + ip, "host")
    if len(peers) > MAX_PEERS:
        notes.append("%d established external TCP peers; only the first %d are shown."
                     % (len(peers), MAX_PEERS))

    notes.append("No root and no switch access on this run: other hosts' interfaces, "
                 "switch-to-switch links (LLDP/CDP) and anything beyond this host's own "
                 "tables are not visible. This is one host's vantage point, "
                 "not a map of the whole network.")
    down = [n for n, m in ifaces.items() if m["state"] == "down" and n != "lo"]
    if down:
        notes.append("Interfaces present but down, not in the topology: " + ", ".join(down))

    return {
        "schema": SCHEMA,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "host": {"hostname": hostname, "os": platform.platform()},
        "source": "host",
        "nodes": nodes,
        "links": links,
        "notes": notes,
    }


# ---------------------------------------------------------------- serving
# The one foreign origin that may read the endpoint: the published site. Compared as an exact string, never a pattern:
# no wildcard, no suffix match, no http. Host must still be this endpoint, so a rebinding name is refused either way.
SITE_ORIGIN = "https://tahsin-pqc.github.io"


class Handler(BaseHTTPRequestHandler):
    payload = b"{}"
    allowed_hosts = frozenset()
    page = None            # optional simulator page served from this very endpoint (same origin)

    def deny(self):
        # 403, no body, no CORS headers: nothing here tells a hostile page anything beyond "no"
        self.send_response(403)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def same_origin_only(self):
        """Answer only a request that addresses this endpoint by its own name and, if the browser says where it came
        from, came from this endpoint. This is what stops (a) a page on another origin reading the map and
        (b) DNS rebinding (a foreign hostname resolving to this address): Host must be one of ours."""
        host = self.headers.get("Host", "")
        if host not in self.allowed_hosts:
            return False
        origin = self.headers.get("Origin")
        if origin == SITE_ORIGIN:
            self.cors_origin = origin       # echoed back below, exact string; the browser sends cross-site for it
            return True
        if origin is not None and origin != "http://" + host:     # also rejects "null" (file://, sandboxed frames)
            return False
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site not in ("same-origin", "none"):
            return False
        return True

    cors_origin = None

    def do_OPTIONS(self):          # a preflight is approved only for the site origin (and Chrome's private-network preflight)
        if self.headers.get("Origin") == SITE_ORIGIN and self.same_origin_only():
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", SITE_ORIGIN)
            self.send_header("Access-Control-Allow-Methods", "GET")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "60")
            self.send_header("Vary", "Origin")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.deny()

    def do_POST(self):
        self.deny()

    do_PUT = do_DELETE = do_PATCH = do_POST

    def do_GET(self):
        if not self.same_origin_only():
            return self.deny()
        path = self.path.split("?")[0]
        if path == "/" and self.page:
            body, ctype = self.page, "text/html; charset=utf-8"
        elif path in ("/topology", "/"):
            body, ctype = json.dumps(discover()).encode(), "application/json"
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Vary", "Origin")
        if self.cors_origin:
            self.send_header("Access-Control-Allow-Origin", self.cors_origin)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(prog="island-discover", description=__doc__.split("\n")[0])
    ap.add_argument("--serve", action="store_true",
                    help="answer the simulator over HTTP instead of printing once")
    ap.add_argument("--bind", default="127.0.0.1",
                    help="address to listen on with --serve (default 127.0.0.1: this machine only)")
    ap.add_argument("--port", type=int, default=8770)
    ap.add_argument("--page", metavar="FILE", help="serve this simulator page at / from the endpoint itself. Needed because only a same-origin page may read /topology")
    args = ap.parse_args(argv)
    if not args.serve:
        print(json.dumps(discover(), indent=1, ensure_ascii=False))
        return
    Handler.allowed_hosts = frozenset(["localhost:%d" % args.port, "%s:%d" % (args.bind if ":" not in args.bind else "[%s]" % args.bind, args.port)]
                                      + (["127.0.0.1:%d" % args.port] if args.bind in ("127.0.0.1", "localhost") else []))
    if args.page:
        with open(args.page, "rb") as f:
            Handler.page = f.read()
    srv = ThreadingHTTPServer((args.bind, args.port), Handler)
    print("Serving this host's live view at http://%s:%d/topology" % (args.bind, args.port))
    print("Only a page served from this same address may read it (no CORS header is sent)."
          + (" Simulator page at http://%s:%d/" % (args.bind, args.port) if args.page else " Use --page FILE to serve the simulator from here.") + " Ctrl-C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

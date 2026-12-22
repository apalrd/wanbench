#!/usr/bin/python3
# Network namespace management, common to all methods
#
# wanbench runs the simulated ISP in its own network namespace (wanbench<N>):
#
#   default namespace                          | wanbench<N> namespace
#                                              |
#   uplink <-- eth_wanbench<N> (fe80::a) <---veth---> eth_wan (fe80::b)    eth_cpe --> device under test
#     (NAT)      routes to ipv4.prefix,        |        default routes      (the -i interface)
#                ipv6.prefix, ipv6.onlink      |        via fe80::a
#                via fe80::b                   |
#
# IPv4 routes use the IPv6 link-local nexthops, so the veth needs no IPv4 addresses.
#
# teardown() (which also runs at exit) removes the nft table, restores sysctls, and
# removes the namespace. The kernel cleans up the rest: the veth pair and its routes
# are deleted, and a physical -i interface returns to the default namespace (still
# named eth_cpe, with the profile's MTU). A virtual -i interface is deleted.
import os
import errno
import shutil
import socket
import atexit
import subprocess
from contextlib import contextmanager
from pyroute2 import IPRoute, NetNS, netns

NS_PREFIX = "wanbench"
HOST_IF_PREFIX = "eth_wanbench"
# Interface names inside the namespace
CPE_IFNAME = "eth_cpe"
WAN_IFNAME = "eth_wan"
# Fixed link-local addresses on the veth pair
HOST_LL = "fe80::a"
NS_LL = "fe80::b"
# Highest instance number tried when picking a name (keeps eth_wanbench<N> within 15 chars)
MAX_INSTANCE = 99
# Addresses used to find the default route interface for NAT (nothing is sent to them)
ROUTE_PROBE = {socket.AF_INET: "1.1.1.1", socket.AF_INET6: "2606:4700:4700::1111"}
IFA_F_NODAD = 0x02


class NamespaceError(Exception):
    pass


def _sysctl(path, value=None):
    # Read (and optionally write) a sysctl in the current namespace, e.g. 'net/ipv4/ip_forward'
    with open(f"/proc/sys/{path}") as f:
        old = f.read().strip()
    if value is not None and old != str(value):
        with open(f"/proc/sys/{path}", "w") as f:
            f.write(str(value))
    return old


def _nft(script):
    nft = shutil.which("nft") or "/usr/sbin/nft"
    result = subprocess.run([nft, "-f", "-"], input=script, text=True, capture_output=True)
    if result.returncode != 0:
        raise NamespaceError(f"nft failed: {result.stderr.strip()}")


class Namespace:
    def __init__(self, args):
        self.debug = args.debug
        self.ifname = args.interface
        self.upstream = args.upstream
        self.mtu = args.profile.link.mtu
        self.ipr = IPRoute()      # default namespace
        self.ns = None            # NetNS handle for the wanbench namespace
        self.name = None          # wanbench<N>
        self.host_ifname = None   # eth_wanbench<N>
        self._undo = []           # cleanup steps, run in reverse order by teardown()

    def log(self, msg):
        if self.debug: print(f"[netns] {msg}")

    def validate(self):
        """Check the -i interface can be moved into the namespace. Returns False (after printing why) if not."""
        if os.geteuid() != 0:
            print("wanbench must be run as root to create network namespaces")
            return False
        idx = self.ipr.link_lookup(ifname=self.ifname)
        if not idx:
            print("Invalid interface", self.ifname)
            return False
        if self.ifname == "lo" or self.ifname.startswith(HOST_IF_PREFIX):
            print(f"Interface {self.ifname} cannot be used for the device under test")
            return False
        # Refuse to take the uplink away from the host
        for family in ROUTE_PROBE:
            if self._default_oif(family) == idx[0]:
                print(f"Interface {self.ifname} carries the default route, it cannot be used for the device under test")
                return False
        return True

    def setup(self):
        """Create the namespace, move the interface into it, and connect it to the default namespace.

        Raises NamespaceError (after undoing any partial setup) on failure.
        """
        atexit.register(self.teardown)
        try:
            self._create_ns()
            self._move_cpe()
            self._create_veth()
            self._forwarding()
            self._routes()
            self._nat()
        except Exception as e:
            self.teardown()
            if isinstance(e, NamespaceError):
                raise
            raise NamespaceError(f"Failed to set up namespace: {e}") from e
        print(f"Namespace {self.name} ready: {self.ifname} is {CPE_IFNAME}, uplink via {self.host_ifname}")

    def teardown(self):
        """Undo everything setup() did (safe to call more than once)."""
        while self._undo:
            desc, step = self._undo.pop()
            try:
                self.log(f"undo: {desc}")
                step()
            except Exception as e:
                print(f"Failed to {desc}: {e}")

    @contextmanager
    def enter(self):
        """Run the enclosed code (and sockets it opens) inside the namespace."""
        netns.pushns(self.name)
        try:
            yield
        finally:
            netns.popns()

    #### Setup steps

    def _create_ns(self):
        # First wanbench<N> where neither the namespace nor eth_wanbench<N> exist
        existing = set(netns.listnetns())
        for n in range(MAX_INSTANCE + 1):
            name, host_ifname = f"{NS_PREFIX}{n}", f"{HOST_IF_PREFIX}{n}"
            if name in existing or self.ipr.link_lookup(ifname=host_ifname):
                continue
            try:
                netns.create(name)
            except OSError as e:
                if e.errno == errno.EEXIST:
                    continue   # created by another instance in the meantime
                raise
            self.name, self.host_ifname = name, host_ifname
            self._undo.append((f"remove namespace {name}", lambda: netns.remove(name)))
            self.ns = NetNS(name)
            self._undo.append(("close namespace handle", self.ns.close))
            self.log(f"created namespace {name}")
            # Loopback up inside the namespace
            self.ns.link("set", index=self.ns.link_lookup(ifname="lo")[0], state="up")
            return
        raise NamespaceError(f"No free namespace name ({NS_PREFIX}0 to {NS_PREFIX}{MAX_INSTANCE} are all in use)")

    def _move_cpe(self):
        # Move the -i interface into the namespace, renamed to eth_cpe
        idx = self.ipr.link_lookup(ifname=self.ifname)[0]
        self.ipr.link("set", index=idx, state="down")
        self.ipr.link("set", index=idx, net_ns_fd=self.name)
        nidx = self.ns.link_lookup(ifname=self.ifname)[0]
        self.ns.link("set", index=nidx, ifname=CPE_IFNAME, mtu=self.mtu)
        self.ns.link("set", index=nidx, state="up")
        self.log(f"moved {self.ifname} into {self.name} as {CPE_IFNAME} (mtu {self.mtu})")

    def _create_veth(self):
        # veth pair: eth_wanbench<N> (default namespace) <-> eth_wan (namespace)
        self.ipr.link("add", ifname=self.host_ifname, kind="veth",
                      peer={"ifname": WAN_IFNAME, "net_ns_fd": self.name})
        # Removing the namespace deletes eth_wan, which deletes this end and the routes through it
        hidx = self.ipr.link_lookup(ifname=self.host_ifname)[0]
        self.ipr.addr("add", index=hidx, address=HOST_LL, prefixlen=64, flags=IFA_F_NODAD)
        self.ipr.link("set", index=hidx, state="up")
        widx = self.ns.link_lookup(ifname=WAN_IFNAME)[0]
        self.ns.addr("add", index=widx, address=NS_LL, prefixlen=64, flags=IFA_F_NODAD)
        self.ns.link("set", index=widx, state="up")
        self.log(f"created veth {self.host_ifname} ({HOST_LL}) <-> {WAN_IFNAME} ({NS_LL})")

    def _forwarding(self):
        # Forwarding inside the namespace (discarded with it)
        with self.enter():
            _sysctl("net/ipv4/ip_forward", 1)
            _sysctl("net/ipv6/conf/all/forwarding", 1)
        # Forwarding in the default namespace. With forwarding on, the kernel ignores RAs on
        # interfaces with accept_ra=1, so the IPv6 uplink is switched to accept_ra=2
        changed = {}
        v6_oif = self._default_oif(socket.AF_INET6)
        if v6_oif is not None:
            uplink = self.ipr.get_links(v6_oif)[0].get_attr("IFLA_IFNAME")
            path = f"net/ipv6/conf/{uplink}/accept_ra"
            if _sysctl(path) == "1":
                changed[path] = _sysctl(path, 2)
        for path in ("net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"):
            old = _sysctl(path, 1)
            if old != "1":
                changed[path] = old
        if changed:
            self.log(f"changed sysctls (old values): {changed}")
            self._undo.append(("restore sysctls", lambda: self._restore_sysctls(changed)))

    def _restore_sysctls(self, changed):
        # Leave them alone while another instance still needs them
        others = [n for n in netns.listnetns() if n.startswith(NS_PREFIX) and n != self.name]
        if others:
            print(f"Leaving forwarding enabled for {', '.join(others)}")
            return
        # Forwarding first, then accept_ra
        for path in sorted(changed, key=lambda p: "accept_ra" in p):
            _sysctl(path, changed[path])

    def _routes(self):
        up = self.upstream
        hidx = self.ipr.link_lookup(ifname=self.host_ifname)[0]
        # Default namespace: the client's ranges via the namespace
        nets = [up.ipv4.prefix.network, up.ipv6.prefix, up.ipv6.onlink]
        for net in (n for n in nets if n is not None):
            try:
                self._route(self.ipr, str(net), hidx, NS_LL)
            except Exception as e:
                raise NamespaceError(f"Failed to add route to {net} via {self.host_ifname}: {e} "
                                     f"(is another instance using the same upstream config?)")
            self.log(f"route {net} via {NS_LL} dev {self.host_ifname}")
        # Namespace: default routes via the default namespace
        widx = self.ns.link_lookup(ifname=WAN_IFNAME)[0]
        self._route(self.ns, "0.0.0.0/0", widx, HOST_LL)
        self._route(self.ns, "::/0", widx, HOST_LL)
        self.log(f"default routes via {HOST_LL} dev {WAN_IFNAME} in {self.name}")

    @staticmethod
    def _route(ipr, dst, oif, via6):
        # IPv6 destinations use a normal gateway, IPv4 an IPv6 nexthop (RTA_VIA)
        if ":" in dst:
            ipr.route("add", dst=dst, oif=oif, gateway=via6)
        else:
            ipr.route("add", dst=dst, oif=oif, via={"family": socket.AF_INET6, "addr": via6})

    def _default_oif(self, family):
        # Interface index the default route of this family leaves through, or None
        try:
            routes = self.ipr.route("get", dst=ROUTE_PROBE[family], family=family)
        except Exception:
            return None
        return routes[0].get_attr("RTA_OIF") if routes else None

    def _nat(self):
        # Masquerade the client's ranges out of the default route interface (per family)
        up = self.upstream
        rules = []
        for family, enabled, nets, match in (
            (socket.AF_INET, up.ipv4.nat, [up.ipv4.prefix.network], "ip"),
            (socket.AF_INET6, up.ipv6.nat, [up.ipv6.prefix, up.ipv6.onlink], "ip6"),
        ):
            if not enabled:
                continue
            oif = self._default_oif(family)
            if oif is None:
                print(f"No IPv{4 if family == socket.AF_INET else 6} default route, not adding NAT for it")
                continue
            uplink = self.ipr.get_links(oif)[0].get_attr("IFLA_IFNAME")
            for net in (n for n in nets if n is not None):
                rules.append(f'oifname "{uplink}" {match} saddr {net} masquerade')
        if not rules:
            return
        table = f"inet {self.name}"
        # Create and delete first, to clear out a table left behind by an earlier crashed run
        _nft(f"table {table} {{}}\ndelete table {table}\n"
             f"table {table} {{\n  chain postrouting {{\n"
             f"    type nat hook postrouting priority srcnat; policy accept;\n"
             + "".join(f"    {r}\n" for r in rules) + "  }\n}\n")
        self._undo.append((f"delete nft table {table}", lambda: _nft(f"delete table {table}\n")))
        for r in rules:
            self.log(f"nft {table}: {r}")

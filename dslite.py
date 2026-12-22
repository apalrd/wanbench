#!/usr/bin/python3
#Simulation for DS-Lite
#
# We are the AFTR (RFC 6333), inside the wanbench namespace:
#
#   CPE (B4) ==IPv4-in-IPv6==> tnl_aftr (192.0.0.1/29) --forward--> eth_wan
#                              local aftr, remote B4                  SNAT to nat_address
#
# - The AFTR address is on lo, so packets to it are delivered locally (to the tunnel)
# - tnl_aftr is an ip6tnl (ipip6) tunnel with local = AFTR address, remote = B4 address
# - IPv4 from the tunnel is source NATed to the method's single public address. The B4
#   does no NAT of its own, so the client's LAN addresses (RFC 1918) and the B4 address
#   (192.0.0.2) arrive as is. Conntrack reverses the NAT of the replies, but they still
#   need a route back into the tunnel, so the RFC 1918 ranges are routed to it.
#
# Learning the B4 address: the B4 may use any of its IPv6 addresses (IA_NA, SLAAC, an
# address from the delegated prefix), so it is learned from the packets it sends:
# - An ip6tnl with 'remote any' receives from any source, but cannot transmit IPv4 (there
#   is no outer destination), so the tunnel's remote has to be set to the real address
# - A raw IPPROTO_IPIP socket gets a copy of every IPv4-in-IPv6 packet delivered locally.
#   The source of the first one is the B4 address: the tunnel's remote is set to it, and
#   the socket is closed (the B4 address is assumed not to change once discovered)
# - The tunnel starts with 'remote any', so the first packets are forwarded, but their
#   replies are dropped until the remote is set (one round trip, for the first flow)
# Rewriting the B4 address to a fixed one with nftables NAT instead does not survive the
# B4 changing address: the new flow's reply tuple clashes with the old conntrack entry,
# and its packets are dropped until that entry times out.
from utils import wan_type
from scapy.layers.dhcp6 import DHCP6OptUnknown
from pyroute2 import IPRoute
from netns import WAN_IFNAME, _nft
import ipaddress
import socket

# DHCPv6 OPTION_AFTR_NAME (RFC 6334)
OPTION_AFTR_NAME = 64

TNL_IFNAME = "tnl_aftr"
# B4 / AFTR addresses on the tunnel (RFC 6333 section 5.7)
TNL_AFTR_ADDR = "192.0.0.1/29"
# Routed into the tunnel: client LAN addresses, which the B4 does not NAT
TNL_ROUTES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
IPV6_HDR_LEN = 40
NFT_TABLE = "ip dslite"

# ip6tnl
IP6_TNL_F_IGN_ENCAP_LIMIT = 0x1
TNL_HOPLIMIT = 64

# Bytes of each packet read while learning (only the source address is used)
LEARN_SNAPLEN = 64


def dns_name(name):
    # DNS wire format of a name
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"



class dslite(wan_type):
    name = "dslite"

    # Validate arguments (options are already validated by the profile parser)
    def __new__(cls, args, opts):
        #Validation successful
        return super().__new__(cls)

    # Init DS-Lite object from args / profile options
    def __init__(self, args, opts):
        self.debug = args.debug
        self.iface = args.interface
        self.upstream = args.upstream
        self.aftr = args.upstream.ipv6.aftr
        self.aftr_name = args.upstream.ipv6.aftr_name or str(self.aftr)
        # Public address the AFTR NATs to
        self.nat_address = opts.nat_address
        # Tunnel MTU: the most the link to the CPE carries, less the outer IPv6 header
        pppoe = args.profile.link.pppoe
        self.mtu = (pppoe.mru if pppoe is not None else args.profile.link.mtu) - IPV6_HDR_LEN
        self.ipr = None
        self.idx = None
        self.sock = None
        # Learned B4 address (tunnel remote), None until the B4 sends something
        self.b4 = None
        if self.debug: print(f"DS-Lite AFTR IP is {self.aftr}, NAT to {self.nat_address}")

    def log(self, msg):
        if self.debug: print(f"[dslite] {msg}")

    def dhcp6_request(self, req):
        # AFTR-Name, when the client asks for it (or -f). Without an upstream aftr_name, the
        # name is the AFTR address itself as a string (a single label), which clients that
        # resolve it with getaddrinfo (e.g. OpenWrt) accept as a literal
        if not req.wants(OPTION_AFTR_NAME):
            return []
        return [DHCP6OptUnknown(optcode=OPTION_AFTR_NAME, data=dns_name(self.aftr_name))]

    def setup(self):
        """Set up the AFTR (call inside the namespace). Everything goes with the namespace."""
        self.ipr = IPRoute()
        lo = self.ipr.link_lookup(ifname="lo")[0]
        self.ipr.addr("add", index=lo, address=str(self.aftr), prefixlen=128)
        # Tunnel, remote any until the B4 is learned
        self.ipr.link("add", ifname=TNL_IFNAME, **self._tnl_parms(ipaddress.IPv6Address("::")))
        self.idx = self.ipr.link_lookup(ifname=TNL_IFNAME)[0]
        self.ipr.link("set", index=self.idx, mtu=self.mtu, state="up")
        aftr4 = ipaddress.ip_interface(TNL_AFTR_ADDR)
        self.ipr.addr("add", index=self.idx, address=str(aftr4.ip), prefixlen=aftr4.network.prefixlen)
        for dst in TNL_ROUTES:
            self.ipr.route("add", dst=dst, oif=self.idx)
        # Nothing behind the NAT address but conntrack: anything else to it is not bounced
        # back to the default namespace (whose route to the public pool points here)
        self.ipr.route("add", dst=f"{self.nat_address}/32", type="unreachable")
        # Source NAT for everything from the tunnel (create and delete first, in case it exists)
        _nft(f"table {NFT_TABLE} {{}}\ndelete table {NFT_TABLE}\n"
             f"table {NFT_TABLE} {{\n  chain postrouting {{\n"
             f"    type nat hook postrouting priority srcnat; policy accept;\n"
             f'    iifname "{TNL_IFNAME}" oifname != "{TNL_IFNAME}" snat to {self.nat_address}\n'
             f"  }}\n}}\n")
        # Learn the B4 address from the IPv4-in-IPv6 packets it sends
        self.sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_IPIP)
        self.sock.setblocking(False)
        print(f"DS-Lite AFTR {self.aftr} on {TNL_IFNAME} ({aftr4}, MTU {self.mtu}), "
              f"NAT to {self.nat_address} via {WAN_IFNAME}, waiting for the B4")

    def _tnl_parms(self, remote):
        # Every parameter: a change resets the ones not given
        return dict(kind="ip6tnl", ip6tnl_local=str(self.aftr), ip6tnl_remote=str(remote),
                    ip6tnl_proto=socket.IPPROTO_IPIP, ip6tnl_ttl=TNL_HOPLIMIT,
                    ip6tnl_flags=IP6_TNL_F_IGN_ENCAP_LIMIT)

    def handlers(self):
        return {self.sock: self._learn} if self.sock else {}

    def _learn(self):
        try:
            _, addr = self.sock.recvfrom(LEARN_SNAPLEN)
        except BlockingIOError:
            return
        src = ipaddress.IPv6Address(addr[0].split("%")[0])
        if src.is_link_local or src.is_multicast or src.is_unspecified:
            self.log(f"ignoring IPv4-in-IPv6 from {src}")
            return
        up = self.upstream.ipv6
        if not any(net is not None and src in net for net in (up.prefix, up.onlink)):
            print(f"[dslite] Warning: B4 address {src} is not within ipv6.prefix or ipv6.onlink, "
                  f"replies to it will not reach the CPE")
        self.b4 = src
        self.ipr.link("set", index=self.idx, **self._tnl_parms(src))
        self.ipr.link("set", index=self.idx, mtu=self.mtu)
        # Static from here on: stop copying tunnel packets to userspace
        self.sock.close()
        self.sock = None
        print(f"DS-Lite B4 is {src}")

    # Teardown DS-Lite tunnel
    def __del__(self):
        # The tunnel, addresses, routes and nft table go with the namespace
        if self.sock is not None:
            self.sock.close()

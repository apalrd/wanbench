#!/usr/bin/python3
#Simulation for Softwire types (MAP-E, MAP-T, Lightweight4over6)
#
# We are the BR / lwAFTR, inside the wanbench namespace, for a single CPE which has the
# whole shared IPv4 address to itself (but must only use its port set):
#
#   MAP-E, lw4o6 (encapsulation, RFC 7597 / RFC 7596):
#     CPE ==IPv4-in-IPv6==> tun_br (ip6tnl) --forward--> eth_wan
#         local br, remote CPE address
#   MAP-T (translation, RFC 7599):
#     CPE --IPv6 to DMR--> nat_br (tun) --Tayga--> IPv4 --forward--> eth_wan
#
# - The CPE's IPv6 address (tunnel remote, translated address) is its MAP IPv6 address
#   (RFC 7597 section 5.2 / 6): the first /64 of the end-user prefix (the delegated
#   prefix: the BMR's rule prefix plus the EA bits, which are just the PSID), with the
#   interface identifier 0:<IPv4 address>:<PSID>. lw4o6 builds it the same way from its
#   binding prefix (RFC 7596 section 5.1), which is also the delegated prefix
# - MAP-E / lw4o6: the BR address is on lo, so packets to it are delivered locally (to
#   the tunnel). The tunnel only accepts packets from the CPE address
# - MAP-T: Tayga maps the DMR prefix to IPv4 (RFC 6052), and maps the shared IPv4 address
#   1:1 to the CPE address. With no dynamic pool, IPv6 from any other source is dropped
# - The shared IPv4 address is routed into the tunnel / tun. Its packets are not NATed
#   here: the default namespace routes (or NATs) ipv4.prefix as for native
# - nftables (table ip softwire) only lets the CPE's port set (RFC 7597 section 5.1)
#   through: to the CPE by destination port, from the CPE by source port (and the
#   source address must be the shared address, rp_filter is off on the interface so that
#   this is the one place that checks it). ICMP echo uses the identifier as the
#   port, ICMP errors are let through (their embedded ports are not checked), and
#   non-first fragments are let through (they carry no ports)
# - Fragmentation Needed for packets to the CPE, which Tayga (MAP-T) or the kernel
#   (MAP-E / lw4o6, as the namespace has no IPv4 address) sends from 192.0.0.8, has its
#   source rewritten to the shared address so that it can leave the namespace. Other
#   ICMPv4 errors from the BR (e.g. Time Exceeded) keep 192.0.0.8, and do not get out
from utils import wan_type
from scapy.layers.dhcp6 import DHCP6OptUnknown
from pyroute2 import IPRoute
from netns import WAN_IFNAME, _nft, _sysctl
from dslite import IP6_TNL_F_IGN_ENCAP_LIMIT, TNL_HOPLIMIT, IPV6_HDR_LEN
from tayga import Tayga
import ipaddress
import socket
import errno
import struct

# DHCPv6 softwire options (RFC 7598)
OPTION_S46_RULE = 89
OPTION_S46_BR = 90
OPTION_S46_DMR = 91
OPTION_S46_V4V6BIND = 92
OPTION_S46_PORTPARAMS = 93
OPTION_S46_CONT_MAPE = 94
OPTION_S46_CONT_MAPT = 95
OPTION_S46_CONT_LW = 96

# Source of ICMPv4 errors from Tayga, and from the kernel when the namespace has no IPv4
# address to send them from (RFC 7600 dummy address)
DUMMY_ADDR = "192.0.0.8"

# Encapsulation tunnel (MAP-E, lw4o6) and Tayga's tun (MAP-T)
TNL_IFNAME = "tun_br"
TUN_IFNAME = "nat_br"
NFT_TABLE = "ip softwire"
# Protocols with 16 bit source / destination ports at the start of their header
PORT_PROTOS = "tcp, udp, udplite, sctp, dccp"
ICMP_ERRORS = "destination-unreachable, time-exceeded, parameter-problem"


def _opt(code, payload):
    return struct.pack("!HH", code, len(payload)) + payload


def _prefix6(net):
    # prefix6-len followed by only the significant octets of the prefix
    return bytes([net.prefixlen]) + net.network_address.packed[:(net.prefixlen + 7) // 8]


class softwire(wan_type):
    # Container option this method answers, set by each subclass
    container = None

    # Validate arguments (options are already validated by the profile parser)
    def __new__(cls, args, opts):
        #Validation successful
        return super().__new__(cls)

    # Init softwire from args / profile options
    # opts has reuse, mapinv, address (the shared IPv4 address), psid, psid_len,
    # psid_offset, and rule_prefix for MAP-E / MAP-T (the MAP rule IPv6 prefix).
    # The DMR (MAP-T) and border relay (MAP-E / lw4o6) are in args.upstream.ipv6
    def __init__(self, args, opts):
        self.debug = args.debug
        self.iface = args.interface
        self.opts = opts
        self.upstream = args.upstream
        # Most the link to the CPE carries
        pppoe = args.profile.link.pppoe
        self.link_mtu = pppoe.mru if pppoe is not None else args.profile.link.mtu
        # The CPE's MAP IPv6 address
        self.cpe = self.cpe_address()
        if self.debug: print(f"{type(self).__name__} options: {vars(opts)}, CPE address {self.cpe}")

    def log(self, msg):
        if self.debug: print(f"[{self.name}] {msg}")

    def cpe_address(self):
        # MAP IPv6 address (RFC 7597 section 6): subnet ID 0 of the end-user prefix, and
        # interface identifier 16 bits 0, the IPv4 address, the PSID (right aligned)
        o = self.opts
        prefix = int(self.upstream.ipv6.prefix.network_address) & ~((1 << 64) - 1)
        psid = o.psid if o.psid_len else 0
        return ipaddress.IPv6Address(prefix | (int(o.address) << 16) | psid)

    def port_match(self, field):
        # nft conditions on field (e.g. 'th dport') matching the port set: the PSID bits
        # (k bits after the first a bits) equal the PSID, and the first a bits are not all
        # 0 (RFC 7597 section 5.1: ports 0 to 2^(16-a)-1 are excluded)
        o = self.opts
        a, k = o.psid_offset, o.psid_len
        m = 16 - a - k
        conds = [f"{field} >= {1 << (16 - a)}"]
        if k:
            conds.append(f"{field} & {((1 << k) - 1) << m:#06x} == {o.psid << m:#06x}")
        return " ".join(conds)

    def port_ranges(self):
        # Description of the port set: count, and the first few ranges
        o = self.opts
        a, k = o.psid_offset, o.psid_len
        m = 16 - a - k
        size = 1 << m
        if not k:
            return f"{65536 - size} ports: {size}-65535"
        starts = [(A << (16 - a)) | (o.psid << m) for A in range(1, 1 << a)]
        shown = ", ".join(f"{s}-{s + size - 1}" for s in starts[:3])
        return f"{len(starts) * size} ports: {shown}{', ...' if len(starts) > 3 else ''}"

    def portparams(self):
        # OPTION_S46_PORTPARAMS: offset, PSID length, PSID (left aligned in 16 bits)
        o = self.opts
        psid = (o.psid << (16 - o.psid_len)) & 0xffff if o.psid_len else 0
        return _opt(OPTION_S46_PORTPARAMS, struct.pack("!BBH", o.psid_offset, o.psid_len, psid))

    def map_rule(self):
        # OPTION_S46_RULE: the rule IPv4 prefix is the single shared address, so the EA bits
        # are just the PSID. Flags 0: not also a forwarding mapping rule
        o = self.opts
        return _opt(OPTION_S46_RULE, struct.pack("!BBB", 0, o.psid_len, 32) + o.address.packed +
                    _prefix6(o.rule_prefix) + self.portparams())

    def container_data(self):
        return b""

    def dhcp6_request(self, req):
        # Only sent when the client requests this container (or -f)
        if not req.wants(self.container):
            return []
        return [DHCP6OptUnknown(optcode=self.container, data=self.container_data())]

    def setup(self):
        """Set up the BR data path (call inside the namespace). Call close() to stop it."""
        ifname = self.setup_path()
        self.setup_filter(ifname)

    def setup_path(self):
        """Set up the tunnel / translator and route the shared address to it. Returns its name."""
        raise NotImplementedError

    def setup_filter(self, ifname):
        # Port set filter for packets to / from the CPE on ifname (create and delete first,
        # in case it exists)
        o = self.opts
        frag = "ip frag-off & 0x1fff != 0 accept"
        def ports(field):
            return (f"    meta l4proto {{ {PORT_PROTOS} }} {self.port_match(f'th {field}')} accept\n"
                    f"    icmp type {{ echo-request, echo-reply }} {self.port_match('icmp id')} accept\n"
                    f"    icmp type {{ {ICMP_ERRORS} }} accept\n")
        # The interface has no IPv4 address, so the kernel's reverse path filter (if on)
        # would also drop other sources: leave that to the filter, so it does not depend
        # on the host's defaults (and the drops are counted)
        _sysctl(f"net/ipv4/conf/{ifname}/rp_filter", 0)
        # Fragmentation Needed for packets to the CPE, from Tayga (MAP-T) or the kernel
        # (MAP-E / lw4o6), comes from DUMMY_ADDR, which cannot leave the namespace. Without it
        # path MTU discovery fails, so its source is rewritten to the shared address (the
        # packet's destination in the embedded header, which starts 64 bits into the ICMP
        # header, is at bit 192), before conntrack sees it
        fn = (f"ip saddr {DUMMY_ADDR} icmp type destination-unreachable icmp code frag-needed "
              f"@th,192,32 {int(o.address):#010x} ip saddr set {o.address}")
        raw = (f"  chain prerouting {{\n    type filter hook prerouting priority raw; policy accept;\n"
               f'    iifname "{ifname}" {fn}\n  }}\n'
               f"  chain output_raw {{\n    type filter hook output priority raw; policy accept;\n"
               f"    {fn}\n  }}\n")
        _nft(f"table {NFT_TABLE} {{}}\ndelete table {NFT_TABLE}\n"
             f"table {NFT_TABLE} {{\n{raw}"
             # To the CPE: destination port in the port set
             f"  chain to_cpe {{\n    {frag}\n{ports('dport')}    counter drop\n  }}\n"
             # From the CPE: its shared address, and source port in the port set
             f"  chain from_cpe {{\n    ip saddr != {o.address} counter drop\n    {frag}\n"
             f"{ports('sport')}    counter drop\n  }}\n"
             f"  chain forward {{\n    type filter hook forward priority filter; policy accept;\n"
             f'    oifname "{ifname}" jump to_cpe\n    iifname "{ifname}" jump from_cpe\n  }}\n'
             f"  chain input {{\n    type filter hook input priority filter; policy accept;\n"
             f'    iifname "{ifname}" jump from_cpe\n  }}\n'
             f"  chain output {{\n    type filter hook output priority filter; policy accept;\n"
             f'    oifname "{ifname}" jump to_cpe\n  }}\n'
             f"}}\n")
        self.log(f"nft {NFT_TABLE}: to {ifname} {self.port_match('dport')}, "
                 f"from {ifname} saddr {o.address} {self.port_match('sport')}")

    def describe(self):
        o = self.opts
        return (f"{o.address} PSID {o.psid} (length {o.psid_len}, offset {o.psid_offset}), "
                f"{self.port_ranges()}, CPE {self.cpe}")

    # Teardown softwire
    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


class encap(softwire):
    """MAP-E / lw4o6 BR: IPv4-in-IPv6 between the BR address and the CPE address."""

    def setup_path(self):
        br = self.upstream.ipv6.br
        # Tunnel MTU: the link to the CPE, less the outer IPv6 header
        mtu = self.link_mtu - IPV6_HDR_LEN
        with IPRoute() as ipr:
            lo = ipr.link_lookup(ifname="lo")[0]
            try:
                ipr.addr("add", index=lo, address=str(br), prefixlen=128)
            except Exception as e:
                # Already there (e.g. DS-Lite with the same AFTR address)
                if getattr(e, "code", None) != errno.EEXIST:
                    raise
            ipr.link("add", ifname=TNL_IFNAME, kind="ip6tnl", ip6tnl_local=str(br),
                     ip6tnl_remote=str(self.cpe), ip6tnl_proto=socket.IPPROTO_IPIP,
                     ip6tnl_ttl=TNL_HOPLIMIT, ip6tnl_flags=IP6_TNL_F_IGN_ENCAP_LIMIT)
            idx = ipr.link_lookup(ifname=TNL_IFNAME)[0]
            ipr.link("set", index=idx, mtu=mtu, state="up")
            ipr.route("add", dst=f"{self.opts.address}/32", oif=idx)
        print(f"{self.name} BR {br} on {TNL_IFNAME} (MTU {mtu}) via {WAN_IFNAME}: {self.describe()}")
        return TNL_IFNAME


class mape(encap):
    name = "mape"
    container = OPTION_S46_CONT_MAPE

    def container_data(self):
        return self.map_rule() + _opt(OPTION_S46_BR, self.upstream.ipv6.br.packed)

class mapt(softwire):
    """MAP-T BR: Tayga translates between the DMR prefix + shared address and the CPE address."""
    name = "mapt"
    container = OPTION_S46_CONT_MAPT

    def __init__(self, args, opts):
        super().__init__(args, opts)
        dmr = self.upstream.ipv6.dmr
        # The tun has the MTU of the link to the CPE: Tayga sends Fragmentation Needed for
        # IPv4 that would not fit once translated
        self.tayga = Tayga(TUN_IFNAME, dmr, maps=[(self.opts.address, self.cpe)],
                           routes=[str(dmr), f"{self.opts.address}/32"], mtu=self.link_mtu, debug=self.debug)

    def setup_path(self):
        self.tayga.start()
        print(f"{self.name} BR DMR {self.upstream.ipv6.dmr} on {TUN_IFNAME} (Tayga pid {self.tayga.proc.pid}, "
              f"MTU {self.link_mtu}) via {WAN_IFNAME}: {self.describe()}")
        return TUN_IFNAME

    def handlers(self):
        return self.tayga.handlers()

    def close(self):
        self.tayga.close()

    def container_data(self):
        return self.map_rule() + _opt(OPTION_S46_DMR, _prefix6(self.upstream.ipv6.dmr))

class lw4o6(encap):
    name = "lw4o6"
    container = OPTION_S46_CONT_LW

    def container_data(self):
        # Binding of the shared address and port set to the delegated prefix
        o = self.opts
        bind = o.address.packed + _prefix6(self.upstream.ipv6.prefix) + self.portparams()
        return _opt(OPTION_S46_BR, self.upstream.ipv6.br.packed) + _opt(OPTION_S46_V4V6BIND, bind)

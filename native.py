#!/usr/bin/python3
#Simulation for native IPv4 (Dual Stack and CGNAT)
#
# Plain routing, by the kernel, inside the wanbench namespace:
#
#   CPE --> eth_cpe / ppp_cpe --forward--> eth_wan --> default namespace
#           gateway address                 (cgnat: SNAT to nat_address)
#
# The link (pppoe.CpeLink) configures the addressing from ipv4_gateway():
# - IPoE: the gateway (the pool's first address, or fargw) on eth_cpe with the client's
#   prefix length, so the client is reached by the connected route. A far gateway is a /32,
#   with a /32 route to the client: each side answers ARP for its own address, from an
#   address outside its subnet.
# - PPPoE: the gateway as the local address, the client as the /32 peer address.
#
# The default namespace routes ipv4.prefix into the namespace, and masquerades it if
# ipv4.nat is set (netns.py), so a native client needs nothing more. CGNAT is source NATed
# here to its address from ipv4.prefix, so the cgnat pool is never seen outside.
from utils import wan_type
from scapy.layers.dhcp import BOOTP, DHCP
from pyroute2 import IPRoute
from netns import CPE_IFNAME, WAN_IFNAME, _sysctl, _nft
import ipaddress

# DHCPv4 lease
LEASE_TIME = 3600
RENEWAL_TIME = 1800
REBINDING_TIME = 3150

OPT_DNS = 6

# nftables table for the CGNAT source NAT (inside the namespace)
NFT_TABLE = "ip cgnat"

DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = 1, 2, 3, 4, 5, 6, 7, 8


class native(wan_type):
    # Validate arguments
    def __new__(cls, args, opts):
        #Validation successful
        return super().__new__(cls)

    # Init
    def __init__(self, args, opts):
        self.debug = args.debug
        self.pppoe = args.profile.link.pppoe is not None
        self.dns = args.upstream.ipv4.dns
        # The one client served over DHCPv4 (MAC address), the first to ask
        self.dhcp4_client = None
        self.ipr = None

    def setup(self):
        """Set up forwarding for the client (call inside the namespace, after the link).

        The addresses and routes to the client are configured by pppoe.CpeLink.
        Everything here goes with the namespace.
        """
        self.ipr = IPRoute()
        if not self.pppoe:
            # Answer ARP for the gateway whoever asks: with a far gateway the client's
            # address is outside the gateway's /32, which arp_ignore 2 would not answer.
            # The highest of 'all' and the interface's value is used (and IPv4 settings
            # may be inherited from the host's), so both are set
            for dev in ("all", CPE_IFNAME):
                _sysctl(f"net/ipv4/conf/{dev}/arp_ignore", 0)
        self.setup_nat()
        client = f"{self.net.ip}/32" if self.pppoe else str(self.net)
        print(f"{self.name}: client {client} via {self.gw.ip}"
              f"{' (far gateway)' if not self.pppoe and self.net.ip not in self.gw.network else ''}, {self.nat_desc()}")

    def setup_nat(self):
        pass

    def nat_desc(self):
        return ""

    def close(self):
        if self.ipr is not None:
            self.ipr.close()
            self.ipr = None

    def ipv4_gateway(self):
        return self.gw, self.net

    def dhcp4_request(self, req):
        """Answer DHCPv4 with the client address, subnet mask and gateway from the profile."""
        if self.pppoe:
            return None
        if self.dhcp4_client is not None and req.mac != self.dhcp4_client:
            print(f"[dhcp4] ignoring {req.msgname} from {req.mac}: already serving {self.dhcp4_client}")
            return None
        t = req.msgtype
        client = str(self.net.ip)
        server = str(self.gw.ip)
        if t == DISCOVER:
            self.dhcp4_client = req.mac
            return self._reply(req, OFFER, client)
        if t == REQUEST:
            # SELECTING (server_id) / INIT-REBOOT (requested_addr) / RENEWING, REBINDING (ciaddr)
            sid = req.options.get("server_id")
            if sid is not None and sid != server:
                return None   # chose another server
            want = req.options.get("requested_addr") or req.pkt.ciaddr
            if want != client:
                print(f"[dhcp4] {req.mac} requested {want}, but its address is {client}")
                return self._reply(req, NAK, None)
            self.dhcp4_client = req.mac
            return self._reply(req, ACK, client)
        if t == INFORM:
            return self._reply(req, ACK, None)
        if t == RELEASE:
            print(f"[dhcp4] {req.mac} released {req.pkt.ciaddr}")
            self.dhcp4_client = None
        elif t == DECLINE:
            print(f"[dhcp4] {req.mac} declined {req.options.get('requested_addr')} (address in use on its link?)")
        return None

    def _reply(self, req, mtype, yiaddr):
        p = req.pkt
        opts = [("message-type", mtype), ("server_id", str(self.gw.ip))]
        if mtype != NAK:
            if yiaddr is not None:
                opts += [("lease_time", LEASE_TIME), ("renewal_time", RENEWAL_TIME),
                         ("rebinding_time", REBINDING_TIME)]
            # Subnet mask from the profile (a far gateway is outside of it)
            opts += [("subnet_mask", str(self.net.netmask)), ("router", str(self.opts.gateway))]
            if self.dns is not None and req.wants(OPT_DNS):
                opts.append(("name_server", str(self.dns)))
        opts.append("end")
        return BOOTP(op=2, htype=p.htype, hlen=p.hlen, xid=p.xid, flags=p.flags,
                     ciaddr=p.ciaddr if mtype != NAK else "0.0.0.0",
                     yiaddr=yiaddr or "0.0.0.0", giaddr=p.giaddr, chaddr=p.chaddr) / DHCP(options=opts)


# Gateway address (with prefix length) to configure on the interface:
# within the client's subnet, or a /32 for a far gateway (out of subnet)
def gw_interface(opts):
    if opts.gateway in opts.client.network and opts.client.network.prefixlen <= 30:
        return ipaddress.ip_interface(f"{opts.gateway}/{opts.client.network.prefixlen}")
    return ipaddress.ip_interface(f"{opts.gateway}/32")


# Dual Stack class
# The client is given an address from the upstream public pool
# (client address, subnet mask and gateway are resolved by the profile parser)
class dualstack(native):
    name = "native"

    # Init
    def __init__(self, args, opts):
        # Masquerade (upstream ipv4.nat) is in the default namespace, set up by netns.py
        self.masq = args.upstream.ipv4.nat
        self.opts = opts
        self.net = opts.client
        self.gw = gw_interface(opts)
        if args.debug: print(f"DualStack Net={self.net} gw={self.gw}")
        super().__init__(args, opts)

    def nat_desc(self):
        return "masqueraded by the host (ipv4.nat)" if self.masq else "routed, not NATed (ipv4.nat is off)"


# CGNAT Class
# The client is given an address from the upstream cgnat pool
# (client address, subnet mask, gateway and NAT address are resolved by the profile parser)
class cgnat(native):
    name = "cgnat"

    # Init
    def __init__(self, args, opts):
        # CGNAT is always NATed internally to the public range
        self.masq = True
        self.opts = opts
        # Public address the CGNAT range is NATed to
        self.nat_address = opts.nat_address
        self.net = opts.client
        self.gw = gw_interface(opts)
        # Source addresses NATed: the whole pool (only the client is given one of them)
        self.pool = args.upstream.ipv4.cgnat.network
        if args.debug: print(f"CGNAT Net={self.net} gw={self.gw}")
        super().__init__(args, opts)

    def setup_nat(self):
        # Nothing behind the NAT address but conntrack: anything else to it is not bounced
        # back to the default namespace (whose route to the public pool points here)
        self.ipr.route("add", dst=f"{self.nat_address}/32", type="unreachable")
        # Source NAT from the pool out of the namespace (create and delete first, in case it exists)
        _nft(f"table {NFT_TABLE} {{}}\ndelete table {NFT_TABLE}\n"
             f"table {NFT_TABLE} {{\n  chain postrouting {{\n"
             f"    type nat hook postrouting priority srcnat; policy accept;\n"
             f'    oifname "{WAN_IFNAME}" ip saddr {self.pool} snat to {self.nat_address}\n'
             f"  }}\n}}\n")

    def nat_desc(self):
        return f"NAT to {self.nat_address} via {WAN_IFNAME}"

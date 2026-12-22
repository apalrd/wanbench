#!/usr/bin/python3
#Simulation for native IPv4 (Dual Stack and CGNAT)
from utils import wan_type
from scapy.layers.dhcp import BOOTP, DHCP
import ipaddress

# DHCPv4 lease
LEASE_TIME = 3600
RENEWAL_TIME = 1800
REBINDING_TIME = 3150

OPT_DNS = 6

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

    def setup(self):
        # The gateway address is configured on the link by pppoe.CpeLink (from ipv4_gateway())
        if self.masq:
            if self.debug: print(f"{self.name} IPv4 needs Masquerade")
            # TODO nft masquerade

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
        self.masq = args.upstream.ipv4.nat
        self.opts = opts
        self.net = opts.client
        self.gw = gw_interface(opts)
        if args.debug: print(f"DualStack Net={self.net} gw={self.gw}")
        super().__init__(args, opts)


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
        if args.debug: print(f"CGNAT Net={self.net} gw={self.gw}")
        super().__init__(args, opts)

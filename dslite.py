#!/usr/bin/python3
#Simulation for DS-Lite
from utils import wan_type
from scapy.layers.dhcp6 import DHCP6OptUnknown
import ipaddress

# DHCPv6 OPTION_AFTR_NAME (RFC 6334)
OPTION_AFTR_NAME = 64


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
        self.aftr = args.upstream.ipv6.aftr
        self.aftr_name = args.upstream.ipv6.aftr_name or str(self.aftr)
        # Public address the AFTR NATs to
        self.nat_address = opts.nat_address
        if self.debug: print(f"DS-Lite AFTR IP is {self.aftr}, NAT to {self.nat_address}")

    def dhcp6_request(self, req):
        # AFTR-Name, when the client asks for it (or -f). Without an upstream aftr_name, the
        # name is the AFTR address itself as a string (a single label), which clients that
        # resolve it with getaddrinfo (e.g. OpenWrt) accept as a literal
        if not req.wants(OPTION_AFTR_NAME):
            return []
        return [DHCP6OptUnknown(optcode=OPTION_AFTR_NAME, data=dns_name(self.aftr_name))]

    def setup(self):
        # TODO not yet implemented
        print("dslite is not yet implemented")
        # Create a netns for the AFTR
        # Create a veth pair for the AFTR
        # Add IPs on the local side of the AFTR (LLA)
        # Assign remote side to netns
        # Add IPs on the remote side of the AFTR (LLA + AFTR IP + 169.254.255.254)
        # Add DS-Lite tunnel (ipip6) with outer IP of client's IP / AFTR IP
        # Add IPv4 to tunnel iface (192.0.0.1)
        # Add IPv4 route to rfc1918 ranges + dslite range (192.0.0.0/29) to tunnel iface
        # Add IPv4 default route via ipv6 next-hop on veth
        # Add nftables masquerade egress on veth

    # Teardown DS-Lite tunnel
    def __del__(self):
        #In general everything should clean itself up if we've written good Python code
        return
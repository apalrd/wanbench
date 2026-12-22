#!/usr/bin/python3
#Simulation for DS-Lite
from utils import wan_type, route, addr
import ipaddress

class dslite(wan_type):
    # Validate arguments (options are already validated by the profile parser)
    def __new__(cls, args, opts):
        #Validation successful
        return super().__new__(cls)

    # Init DS-Lite object from args / profile options
    def __init__(self, args, opts):
        self.debug = args.debug
        self.iface = args.interface
        self.aftr = args.upstream.ipv6.aftr
        # Public address the AFTR NATs to
        self.nat_address = opts.nat_address
        if self.debug: print(f"DS-Lite AFTR IP is {self.aftr}, NAT to {self.nat_address}")

    def setup(self):
        # Create a netns for the AFTR
        self.ipr_ns = IPRoute(netns="aftr")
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
        print("Del DS-Lite")
        #In general everything should clean itself up if we've written good Python code
        return super().__del__()
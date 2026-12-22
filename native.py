#!/usr/bin/python3
#Simulation for native IPv4 (Dual Stack and CGNAT)
from utils import wan_type, route, addr
import ipaddress

class native(wan_type):
    # Validate arguments
    def __new__(cls, args, opts):
        #Validation successful
        return super().__new__(cls)

    # Init
    def __init__(self, args, opts):
        self.iface = args.interface
        self.debug = args.debug

    def setup(self):
        # Print the gateway
        if self.debug: print(f"Native GW is {self.gw}")
        # Add address to gateway
        self.laddr = addr(self.gw,self.iface)
        # Add iptables masquerade rule
        if self.masq:
            if self.debug: print("Native IPv4 needs Masquerade")
            # TODO iptables -t nat .... add masquerade

    # Teardown DS-Lite tunnel
    def __del__(self):
        # TODO iptables -t nat ... del masquerade
        if self.debug: print("Del Native")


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
    # Init
    def __init__(self, args, opts):
        self.masq = args.upstream.ipv4.nat
        self.net = opts.client
        self.gw = gw_interface(opts)
        if args.debug: print(f"DualStack Net={self.net} gw={self.gw}")
        super().__init__(args, opts)


# CGNAT Class
# The client is given an address from the upstream cgnat pool
# (client address, subnet mask, gateway and NAT address are resolved by the profile parser)
class cgnat(native):
    # Init
    def __init__(self, args, opts):
        # CGNAT is always NATed internally to the public range
        self.masq = True
        # Public address the CGNAT range is NATed to
        self.nat_address = opts.nat_address
        self.net = opts.client
        self.gw = gw_interface(opts)
        if args.debug: print(f"CGNAT Net={self.net} gw={self.gw}")
        super().__init__(args, opts)

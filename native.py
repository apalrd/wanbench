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


# Dual Stack class
# The client is given an address from the upstream public IPv4 prefix
class dualstack(native):
    # Validate arguments
    def __new__(cls, args, opts):
        # DS requires either a subnet large enough for gateway + client (/30) or fargw set
        if opts.fargw is None and args.upstream.ipv4.prefix.prefixlen > 30:
            print("Dual Stack requires sufficient (/30 or larger) upstream IPv4 prefix or Far Gateway")
            return None
        #Validation successful
        return super().__new__(cls, args, opts)

    # Init
    def __init__(self, args, opts):
        prefix = args.upstream.ipv4.prefix
        self.masq = args.upstream.ipv4.nat
        # Client gets the address after the gateway, or the only address of a /31-/32
        if prefix.prefixlen <= 30:
            self.net = ipaddress.ip_interface(f"{str(prefix.network_address+2)}/{prefix.netmask}")
        else:
            self.net = ipaddress.ip_interface(f"{str(prefix.network_address)}/{prefix.netmask}")
        if opts.fargw is None:
            self.gw = ipaddress.ip_interface(f"{str(prefix.network_address+1)}/{prefix.netmask}")
        else:
            self.gw = ipaddress.ip_interface(f"{opts.fargw}/32")
        if args.debug: print(f"DualStack Net={self.net} gw={self.gw}")
        super().__init__(args, opts)


# CGNAT Class
# The client is given an address from the upstream cgnat prefix
# (upstream config validation ensures it is at least a /30)
class cgnat(native):
    # Validate arguments
    def __new__(cls, args, opts):
        #Validation successful
        return super().__new__(cls, args, opts)

    # Init
    def __init__(self, args, opts):
        prefix = args.upstream.ipv4.cgnat
        # CGNAT is always NATed internally to the public range
        self.masq = True
        self.net = ipaddress.ip_interface(f"{str(prefix.network_address+2)}/{prefix.netmask}")
        self.gw = ipaddress.ip_interface(f"{str(prefix.network_address+1)}/{prefix.netmask}")
        if args.debug: print(f"CGNAT Net={self.net} gw={self.gw}")
        super().__init__(args, opts)

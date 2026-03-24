#!/usr/bin/python3
#Simulation for DS-Lite
from utils import wan_type, route, ipr, addr
import ipaddress

class dslite(wan_type):
    # Validate arguments
    def __new__(cls, args):
        # Validate that it is an IP
        if args.aftr is not None:
            try:
                ipaddress.ip_address(args.aftr)
            except:
                return None
        #Validation successful
        return super().__new__(cls)

    # Init DS-Lite object from args
    def __init__(self,args):
        self.debug = args.debug
        self.iface = args.interface
        #Validate arguments, return None on error
        if args.aftr is None:
            self.aftr = ipaddress.ip_address("2001:db8:d00d::")
        else:
            self.aftr = ipaddress.ip_address(args.aftr)
        if self.debug: print(f"DS-Lite AFTR IP is {self.aftr}")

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
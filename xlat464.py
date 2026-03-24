#!/usr/bin/python3
#Simulation for 464xlat
from utils import wan_type, route, ipr, addr
import ipaddress


class xlat464(wan_type):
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
        # Create a netns for the NAT64
        self.ipr_ns = IPRoute(netns="nat64")
        # Create a veth pair for the nat64
        # Add IPs on the local side of the veth (LLA)
        # Assign remote side to netns
        # Add IPs on the remote side of the veth (LLA + 169.254.255.253)
        # Add routes on local side to pref64 and ipv4
        # Add default routes in netns
        # Add nftables masquerade egress on veth
        # Write out Tayga config for use in the netns
            # dynamic-pool 169.254.0.0/20
        # Start Tayga in the netns (it will bring up its own routes / ips)

    # Teardown netns
    def __del__(self):
        #Stop Tayga
        # Del netns (should cleanup everything else)
        print("Del 464xlat")
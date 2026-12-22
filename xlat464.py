#!/usr/bin/python3
#Simulation for 464xlat
from utils import wan_type, route, addr
import ipaddress


class xlat464(wan_type):
    # Validate arguments (options are already validated by the profile parser)
    def __new__(cls, args, opts):
        #Validation successful
        return super().__new__(cls)

    # Init 464xlat object from args / profile options
    def __init__(self, args, opts):
        self.debug = args.debug
        self.iface = args.interface
        self.pref64 = args.upstream.ipv6.pref64
        self.ra_pref64 = args.upstream.ipv6.ra_pref64
        # Public address the NAT64 NATs to
        self.nat_address = opts.nat_address
        if self.debug: print(f"464XLAT Pref64 is {self.pref64}, in RA: {self.ra_pref64}, NAT to {self.nat_address}")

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
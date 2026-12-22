#!/usr/bin/python3
#Simulation for 464xlat
from utils import wan_type
from scapy.layers.inet6 import ICMPv6NDOptPREF64
import ipaddress

# PREF64 option prefix length codes (RFC 8781)
PREF64_PLC = {96: 0, 64: 1, 56: 2, 48: 3, 40: 4, 32: 5}


class xlat464(wan_type):
    name = "464xlat"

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

    def ra_options(self, lifetime):
        # NAT64 prefix in RAs (RFC 8781). There is no DHCPv6 option for it, so dhcp6_request
        # adds nothing
        if not self.ra_pref64 or self.pref64.prefixlen not in PREF64_PLC:
            return []
        # Lifetime in units of 8 seconds, at most 8191
        return [ICMPv6NDOptPREF64(scaledlifetime=min(lifetime // 8, 8191), plc=PREF64_PLC[self.pref64.prefixlen],
                                  prefix=str(self.pref64.network_address))]

    def setup(self):
        # TODO not yet implemented
        print("464xlat is not yet implemented")
        # Create a netns for the NAT64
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
        return
#!/usr/bin/python3
#Simulation for 464xlat
#
# We are the PLAT (NAT64, RFC 6877), inside the wanbench namespace, translating with Tayga:
#
#   CPE (CLAT) --IPv6 to pref64--> nat64 (tun) --Tayga--> IPv4 from 169.254.64.0/20 --forward--> eth_wan
#                                                                                SNAT to nat_address
#
# - Tayga translates statelessly: each IPv6 source gets an address from its dynamic pool
#   (169.254.64.0/20), and IPv4 destinations are embedded in pref64 (RFC 6052)
# - The translated IPv4 comes back out of nat64 and is source NATed to the method's single
#   public address. Conntrack reverses the NAT of the replies, which are then routed back
#   into nat64 (by the pool route) for Tayga to translate back to IPv6
# - Tayga itself is run by tayga.py
from utils import wan_type
from scapy.layers.inet6 import ICMPv6NDOptPREF64
from pyroute2 import IPRoute
from netns import WAN_IFNAME, NamespaceError, _nft
from tayga import Tayga, TAYGA_ADDR

# PREF64 option prefix length codes (RFC 8781)
PREF64_PLC = {96: 0, 64: 1, 56: 2, 48: 3, 40: 4, 32: 5}

TUN_IFNAME = "nat64"
# Addresses Tayga maps IPv6 hosts (CLATs) to
DYNAMIC_POOL = "169.254.64.0/20"
NFT_TABLE = "ip xlat464"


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
        self.tayga = Tayga(TUN_IFNAME, self.pref64, dynamic_pool=DYNAMIC_POOL,
                           routes=[str(self.pref64), DYNAMIC_POOL, f"{TAYGA_ADDR}/32"], debug=self.debug)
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
        """Set up the NAT64 (call inside the namespace). Call close() to stop Tayga."""
        if self.tayga.tayga is None:
            raise NamespaceError("tayga not found on PATH, it is needed for 464xlat")
        self.tayga.start()
        with IPRoute() as ipr:
            # Nothing behind the NAT address but conntrack: anything else to it is not bounced
            # back to the default namespace (whose route to the public pool points here)
            ipr.route("add", dst=f"{self.nat_address}/32", type="unreachable")

        # Source NAT for everything from Tayga: the translated IPv4 from the pool, and ICMP
        # errors from TAYGA_ADDR (create and delete first, in case it exists)
        _nft(f"table {NFT_TABLE} {{}}\ndelete table {NFT_TABLE}\n"
             f"table {NFT_TABLE} {{\n  chain postrouting {{\n"
             f"    type nat hook postrouting priority srcnat; policy accept;\n"
             f'    iifname "{TUN_IFNAME}" oifname != "{TUN_IFNAME}" snat to {self.nat_address}\n'
             f"  }}\n}}\n")
        print(f"464XLAT NAT64 {self.pref64} on {TUN_IFNAME} (Tayga pid {self.tayga.proc.pid}), "
              f"pool {DYNAMIC_POOL} NAT to {self.nat_address} via {WAN_IFNAME}")

    def handlers(self):
        return self.tayga.handlers()

    def close(self):
        """Stop Tayga (before the namespace is removed). Safe to call more than once."""
        self.tayga.close()

    # Teardown NAT64
    def __del__(self):
        # The tun, routes and nft table go with the namespace
        try:
            self.close()
        except Exception:
            pass

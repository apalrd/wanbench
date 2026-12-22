#!/usr/bin/python3
#Simulation for Softwire types (MAP-E, MAP-T, Lightweight4over6)
from utils import wan_type, route, addr
import ipaddress

class softwire(wan_type):
    # Validate arguments (options are already validated by the profile parser)
    def __new__(cls, args, opts):
        #Validation successful
        return super().__new__(cls)

    # Init softwire from args / profile options
    # opts has reuse, mapinv, address (the shared IPv4 address), psid, psid_len,
    # psid_offset, and rule_prefix for MAP-E / MAP-T (the MAP rule IPv6 prefix).
    # The DMR (MAP-T) and border relay (MAP-E / lw4o6) are in args.upstream.ipv6
    def __init__(self, args, opts):
        self.debug = args.debug
        self.iface = args.interface
        self.opts = opts
        if self.debug: print(f"{type(self).__name__} options: {vars(opts)}")

    def setup(self):
        # TODO not yet implemented
        print(f"{type(self).__name__} is not yet implemented")

    # Teardown softwire
    def __del__(self):
        return

class mape(softwire):
    pass

class mapt(softwire):
    pass

class lw4o6(softwire):
    pass

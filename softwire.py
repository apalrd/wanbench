#!/usr/bin/python3
#Simulation for Softwire types (MAP-E, MAP-T, Lightweight4over6)
from utils import wan_type, route, addr
import ipaddress

class softwire(wan_type):
    # Validate arguments
    # Not yet implemented, so always fails validation
    def __new__(cls, args, opts):
        print(f"{cls.__name__} is not yet implemented")
        return None

    # Init softwire from args / profile options
    # opts has reuse, mapinv, index (and dmr for MAP-T)
    def __init__(self, args, opts):
        return

    def setup(self):
        return

    # Teardown softwire
    def __del__(self):
        return

class mape(softwire):
    pass

class mapt(softwire):
    pass

class lw4o6(softwire):
    pass

#!/usr/bin/python3
#Simulation for Softwire types (DS-Lite, MAP-E, MAP-T)
from utils import wan_type, route, ipr, addr
import ipaddress

class softwire(wan_type):
    # Validate arguments
    def __new__(cls, args):
        return

    # Init software from args
    def __init__(self,args):
        return

    def setup(self):
        return

    # Teardown DS-Lite tunnel
    def __del__(self):
        return

class mape(softwire):
    pass

class mapt(softwire):
    pass

class lw4o6(softwire):
    pass
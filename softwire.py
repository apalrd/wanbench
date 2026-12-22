#!/usr/bin/python3
#Simulation for Softwire types (MAP-E, MAP-T, Lightweight4over6)
from utils import wan_type
from scapy.layers.dhcp6 import DHCP6OptUnknown
import ipaddress
import struct

# DHCPv6 softwire options (RFC 7598)
OPTION_S46_RULE = 89
OPTION_S46_BR = 90
OPTION_S46_DMR = 91
OPTION_S46_V4V6BIND = 92
OPTION_S46_PORTPARAMS = 93
OPTION_S46_CONT_MAPE = 94
OPTION_S46_CONT_MAPT = 95
OPTION_S46_CONT_LW = 96


def _opt(code, payload):
    return struct.pack("!HH", code, len(payload)) + payload


def _prefix6(net):
    # prefix6-len followed by only the significant octets of the prefix
    return bytes([net.prefixlen]) + net.network_address.packed[:(net.prefixlen + 7) // 8]


class softwire(wan_type):
    # Container option this method answers, set by each subclass
    container = None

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
        self.upstream = args.upstream
        if self.debug: print(f"{type(self).__name__} options: {vars(opts)}")

    def portparams(self):
        # OPTION_S46_PORTPARAMS: offset, PSID length, PSID (left aligned in 16 bits)
        o = self.opts
        psid = (o.psid << (16 - o.psid_len)) & 0xffff if o.psid_len else 0
        return _opt(OPTION_S46_PORTPARAMS, struct.pack("!BBH", o.psid_offset, o.psid_len, psid))

    def map_rule(self):
        # OPTION_S46_RULE: the rule IPv4 prefix is the single shared address, so the EA bits
        # are just the PSID. Flags 0: not also a forwarding mapping rule
        o = self.opts
        return _opt(OPTION_S46_RULE, struct.pack("!BBB", 0, o.psid_len, 32) + o.address.packed +
                    _prefix6(o.rule_prefix) + self.portparams())

    def container_data(self):
        return b""

    def dhcp6_request(self, req):
        # Only sent when the client requests this container (or -f)
        if not req.wants(self.container):
            return []
        return [DHCP6OptUnknown(optcode=self.container, data=self.container_data())]

    def setup(self):
        # TODO not yet implemented
        print(f"{type(self).__name__} is not yet implemented")

    # Teardown softwire
    def __del__(self):
        return

class mape(softwire):
    name = "mape"
    container = OPTION_S46_CONT_MAPE

    def container_data(self):
        return self.map_rule() + _opt(OPTION_S46_BR, self.upstream.ipv6.br.packed)

class mapt(softwire):
    name = "mapt"
    container = OPTION_S46_CONT_MAPT

    def container_data(self):
        return self.map_rule() + _opt(OPTION_S46_DMR, _prefix6(self.upstream.ipv6.dmr))

class lw4o6(softwire):
    name = "lw4o6"
    container = OPTION_S46_CONT_LW

    def container_data(self):
        # Binding of the shared address and port set to the delegated prefix
        o = self.opts
        bind = o.address.packed + _prefix6(self.upstream.ipv6.prefix) + self.portparams()
        return _opt(OPTION_S46_BR, self.upstream.ipv6.br.packed) + _opt(OPTION_S46_V4V6BIND, bind)

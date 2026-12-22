#!/usr/bin/python3
# Setup simulated WAN interfaces (including DHCPv6)
import os
import argparse
import ipaddress
from types import SimpleNamespace
import yaml
from softwire import mapt, mape, lw4o6
from dslite import dslite
from native import dualstack, cgnat
from utils import ipr_glob as ipr
from dhcp import dhcp_srv
import xlat464
import upstream

# Directory that test profiles are looked up in by name
PROFILE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profiles")


#### Profile parser
# A profile (see profiles/profile.yaml for every option) describes the
# connection to simulate: link layer (IPoE / PPPoE), IPv6 delegation, and the
# methods (wan types) to run. Missing keys take their defaults.

class ProfileError(Exception):
    pass

# Field validators: each takes (name, value) and returns the parsed value
def _bool(name, value):
    if not isinstance(value, bool):
        raise ProfileError(f"{name}: '{value}' must be true or false")
    return value

def _str(name, value):
    if not isinstance(value, str):
        raise ProfileError(f"{name}: '{value}' must be a string (quote it)")
    return value

def _int(lo, hi):
    def check(name, value):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ProfileError(f"{name}: '{value}' must be an integer")
        if value < lo or value > hi:
            raise ProfileError(f"{name}: {value} must be between {lo} and {hi}")
        return value
    return check

def _pow2(lo, hi):
    in_range = _int(lo, hi)
    def check(name, value):
        value = in_range(name, value)
        if value & (value - 1):
            raise ProfileError(f"{name}: {value} must be a power of two")
        return value
    return check

def _enum(*choices):
    def check(name, value):
        if value not in choices:
            raise ProfileError(f"{name}: '{value}' must be one of {', '.join(choices)}")
        return value
    return check

def _optional(check):
    # Allow null (None) in addition to whatever check accepts
    def wrapped(name, value):
        return None if value is None else check(name, value)
    return wrapped

def _addr(version):
    def check(name, value):
        try:
            a = ipaddress.ip_address(_str(name, value))
        except ValueError as e:
            raise ProfileError(f"{name}: {e}")
        if a.version != version:
            raise ProfileError(f"{name}: '{value}' is not an IPv{version} address")
        return a
    return check

def _rfc6052(name, value):
    # RFC6052 translation prefix (pref64 / MAP-T DMR)
    try:
        net = ipaddress.ip_network(_str(name, value))
    except ValueError as e:
        raise ProfileError(f"{name}: {e}")
    if net.version != 6 or net.prefixlen not in (32, 40, 48, 56, 64, 96):
        raise ProfileError(f"{name}: '{value}' must be an IPv6 /32, /40, /48, /56, /64 or /96")
    return net

# Schemas: key -> (default, validator). Defaults are passed through the validator.
LINK = {
    # Ethernet MTU of the interface to the device under test
    "mtu": (1500, _int(1280, 9216)),
}
PPPOE = {
    # Allow PPP MRU above 1492 using the PPP-Max-Payload tag (needs mtu >= mru + 8)
    "rfc4638": (False, _bool),
    # PPP MRU, defaults to the largest that the link (and rfc4638 setting) allows
    "mru": (None, _optional(_int(1280, 9208))),
    "ac_name": ("wanbench", _str),
    # Service name to offer, empty matches any
    "service_name": ("", _str),
    "auth": ("chap", _enum("none", "pap", "chap")),
    "username": ("wanbench", _str),
    "password": ("wanbench", _str),
}
IPV6 = {
    # Prefix length delegated to the client using DHCPv6-PD
    "pd_size": (56, _int(1, 64)),
    # Allow SLAAC ('Autonomous' flag) in the RA in addition to DHCPv6
    "slaac": (False, _bool),
}
# Address + Port (A+P) options shared by the softwire methods
AP = {
    # Number of subscribers sharing each IPv4 address
    "reuse": (8, _pow2(1, 32768)),
    # Number of invalid / unallocated ports (e.g. 1024 excludes ports 0-1023)
    "mapinv": (1024, _pow2(1, 32768)),
    # Subscriber index (valid range is addresses in upstream ipv4.prefix * reuse)
    "index": (0, _int(0, 2**32)),
}
# Border relay / AFTR address, defaults to an address in upstream ipv6.provider
BR = {"br": (None, _optional(_addr(6)))}
# Prefix length of the IPv4 subnet given to the client
# (default /24 for IPoE, PPPoE always uses /32)
MASK = {"mask": (None, _optional(_int(0, 32)))}
METHODS = {
    "mapt": {**AP, "dmr": ("64:ff9b:1::/64", _rfc6052)},
    "mape": {**AP, **BR},
    "lw4o6": {**AP, **BR},
    "dslite": {"aftr": (None, _optional(_addr(6)))},
    "464xlat": {"pref64": ("64:ff9b::/96", _rfc6052), "ra_pref64": (False, _bool)},
    "native": {**MASK, "fargw": (None, _optional(_addr(4)))},
    "cgnat": {**MASK},
}
# Default offsets into upstream ipv6.provider for provider services
PROVIDER_ADDR = {"aftr": 1, "br": 2}
# Class for each method, in the order they are set up
METHOD_CLASS = {
    "mapt": mapt,
    "mape": mape,
    "lw4o6": lw4o6,
    "dslite": dslite,
    "464xlat": xlat464.xlat464,
    "native": dualstack,
    "cgnat": cgnat,
}
# At most one method from each group may be used. dslite and 464xlat may be combined with anything.
EXCLUSIVE = [("mapt", "mape", "lw4o6"), ("native", "cgnat")]
TOP_LEVEL = {"description", "link", "ipv6", "methods"}


def _section(name, data, schema):
    # Merge data over schema defaults and validate, returning a SimpleNamespace
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ProfileError(f"'{name}' must be a mapping")
    unknown = set(data) - set(schema)
    if unknown:
        raise ProfileError(f"Unknown keys in '{name}': {', '.join(sorted(map(str, unknown)))}")
    out = SimpleNamespace()
    for key, (default, check) in schema.items():
        setattr(out, key, check(f"{name}.{key}", data.get(key, default)))
    return out


def parse_profile(data, up):
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ProfileError("Top level of the profile must be a mapping")
    unknown = set(data) - TOP_LEVEL
    if unknown:
        raise ProfileError(f"Unknown sections: {', '.join(sorted(map(str, unknown)))}")

    prof = SimpleNamespace()
    prof.description = _str("description", data.get("description", ""))

    # Link: a 'pppoe' key (even if empty) enables PPPoE, otherwise IPoE
    link = data.get("link")
    if link is None:
        link = {}
    if not isinstance(link, dict):
        raise ProfileError("'link' must be a mapping")
    pppoe = link.get("pppoe")
    prof.link = _section("link", {k: v for k, v in link.items() if k != "pppoe"}, LINK)
    prof.link.pppoe = None
    if "pppoe" in link:
        p = _section("link.pppoe", pppoe, PPPOE)
        max_mru = prof.link.mtu - 8
        if not p.rfc4638:
            max_mru = min(max_mru, 1492)
        if p.mru is None:
            p.mru = max_mru
        elif p.mru > max_mru:
            hint = "" if p.rfc4638 else " (enable rfc4638 for more than 1492)"
            raise ProfileError(f"link.pppoe.mru {p.mru} exceeds the maximum of {max_mru}{hint}")
        if p.auth != "none" and (not p.username or not p.password):
            raise ProfileError(f"link.pppoe: auth {p.auth} needs a username and password")
        prof.link.pppoe = p

    prof.ipv6 = _section("ipv6", data.get("ipv6"), IPV6)
    if prof.ipv6.pd_size < up.ipv6.prefix.prefixlen:
        raise ProfileError(f"ipv6.pd_size /{prof.ipv6.pd_size} is larger than upstream ipv6.prefix {up.ipv6.prefix}")

    # Methods: presence of a key enables the method, its value holds the options
    methods = data.get("methods")
    if not isinstance(methods, dict) or len(methods) == 0:
        raise ProfileError(f"'methods' must list at least one of: {', '.join(METHODS)}")
    unknown = set(methods) - set(METHODS)
    if unknown:
        raise ProfileError(f"Unknown methods: {', '.join(sorted(map(str, unknown)))}")
    for group in EXCLUSIVE:
        used = [m for m in group if m in methods]
        if len(used) > 1:
            raise ProfileError(f"Methods {' and '.join(used)} cannot be combined (only one of {', '.join(group)})")
    prof.methods = {}
    for name in METHODS:
        if name in methods:
            prof.methods[name] = _section(f"methods.{name}", methods[name], METHODS[name])

    pppoe = prof.link.pppoe is not None
    for name, opts in prof.methods.items():
        # Provider service addresses (AFTR, BR): default from, and must be within, upstream ipv6.provider
        for key, offset in PROVIDER_ADDR.items():
            if hasattr(opts, key):
                if getattr(opts, key) is None:
                    setattr(opts, key, up.ipv6.provider.network_address + offset)
                elif getattr(opts, key) not in up.ipv6.provider:
                    raise ProfileError(f"methods.{name}.{key} {getattr(opts, key)} is not within upstream ipv6.provider {up.ipv6.provider}")
        # Native IPv4 (native / cgnat): resolve the client address and gateway
        if hasattr(opts, "mask"):
            _resolve_v4(name, opts, up.ipv4.prefix if name == "native" else up.ipv4.cgnat, pppoe)
        # A+P: subscriber index must fall within the shared address space,
        # and psid offset (a) + psid length (k) must fit in 16 bits (reuse <= mapinv)
        if hasattr(opts, "index"):
            limit = up.ipv4.prefix.num_addresses * opts.reuse
            if opts.index >= limit:
                raise ProfileError(f"methods.{name}.index {opts.index} must be less than {limit} "
                                   f"(addresses in {up.ipv4.prefix} * reuse {opts.reuse})")
            if opts.reuse > opts.mapinv:
                raise ProfileError(f"methods.{name}: reuse {opts.reuse} must not be more than mapinv {opts.mapinv}")
            # IPv4 address shared by this subscriber
            opts.address = up.ipv4.prefix.network_address + (opts.index // opts.reuse)
        # MAP (not lw4o6) embeds the EA bits (IPv4 suffix + PSID) in the delegated prefix,
        # so the MAP rule prefix (pd_size - EA bits) must fit within upstream ipv6.prefix
        if name in ("mapt", "mape"):
            ea_bits = (32 - up.ipv4.prefix.prefixlen) + (opts.reuse.bit_length() - 1)
            rule_len = prof.ipv6.pd_size - ea_bits
            if rule_len < up.ipv6.prefix.prefixlen:
                raise ProfileError(f"methods.{name}: {ea_bits} EA bits with ipv6.pd_size /{prof.ipv6.pd_size} needs a MAP rule prefix "
                                   f"of /{rule_len}, larger than upstream ipv6.prefix {up.ipv6.prefix}")

    # Native fallback alongside A+P must not hand out the same IPv4 address
    if "native" in prof.methods:
        native = prof.methods["native"]
        for name in ("mapt", "mape", "lw4o6"):
            if name in prof.methods and prof.methods[name].address == native.client.ip:
                raise ProfileError(f"methods.{name}.index {prof.methods[name].index} uses {native.client.ip}, "
                                   f"which is also the native client address")
    return prof


def _resolve_v4(name, opts, prefix, pppoe):
    # Work out the client address (opts.client, with the subnet mask sent to the client)
    # and gateway (opts.gateway) for native / cgnat from the upstream range
    if pppoe:
        # IPCP always assigns a /32, the gateway is the PPP peer address
        if opts.mask is not None and opts.mask != 32:
            raise ProfileError(f"methods.{name}.mask must be 32 (or unset) with PPPoE")
        opts.mask = 32
    elif opts.mask is None:
        opts.mask = 24
    if opts.mask < prefix.prefixlen:
        raise ProfileError(f"methods.{name}.mask /{opts.mask} is larger than the upstream range {prefix}")
    # Client gets the address after the gateway, or the only address of a /31-/32
    client = prefix.network_address + (2 if prefix.prefixlen <= 30 else 0)
    opts.client = ipaddress.ip_interface(f"{client}/{opts.mask}")
    fargw = getattr(opts, "fargw", None)
    if fargw is not None:
        if fargw == client:
            raise ProfileError(f"methods.{name}.fargw {fargw} is the client's own address")
        opts.gateway = fargw
    elif opts.mask <= 30:
        # First address in the client's subnet
        opts.gateway = opts.client.network.network_address + 1
    elif pppoe and prefix.prefixlen <= 30:
        # PPP peer address from the upstream range
        opts.gateway = prefix.network_address + 1
    else:
        hint = " or set fargw" if name == "native" else ""
        raise ProfileError(f"methods.{name}: a /{opts.mask} subnet has no room for a gateway (use a /30 or larger mask{hint})")


def load_profile(name, up):
    """Load a profile by path, or by name from the profiles directory.

    Returns the parsed profile, or None (after printing the reason) on failure.
    """
    path = name
    if not os.path.isfile(path):
        path = os.path.join(PROFILE_DIR, name if name.endswith((".yaml", ".yml")) else f"{name}.yaml")
    try:
        with open(path) as f:
            data = yaml.safe_load(f)
    except OSError as e:
        print(f"Unable to read profile {name}: {e}")
        return None
    except yaml.YAMLError as e:
        print(f"Unable to parse profile {path}: {e}")
        return None
    try:
        return parse_profile(data, up)
    except ProfileError as e:
        print(f"Invalid profile {path}: {e}")
        return None


#### Main
parser = argparse.ArgumentParser(prog='wanbench',description='A tool for setting up simulated WAN interfaces for router testing')
parser.add_argument("-u","--upstream",help="Upstream config yaml (deployment IP address ranges); defaults are used if not given")
parser.add_argument("-i","--interface",help="Linux device name of the interface to the device under test",required=True)
parser.add_argument("-p","--profile",help=f"Test profile to run: a yaml file, or the name of a profile in {PROFILE_DIR}",required=True)
parser.add_argument("-d","--debug",help="Print out debug information",action="store_true")
args = parser.parse_args()

# Globals
gwan = []
will_exit = False

# Load upstream config (defaults if -u is not given)
# Exit immediately on failure, as everything below depends on it
args.upstream = upstream.load(args.upstream)
if args.upstream is None:
    parser.print_help()
    exit(1)

# Load test profile
args.profile = load_profile(args.profile, args.upstream)
if args.profile is None:
    parser.print_help()
    exit(1)
if args.debug: print("Profile:", args.profile)

# Validate interface exists
oif=ipr.link_lookup(ifname=args.interface)
if len(oif) < 1 or oif[0] is None:
    print("Invalid interface",args.interface)
    will_exit = True
else:
    # Take interface down (to start)
    ipr.link('set', index=oif[0], state='down')

# Create each method in the profile (validation failures return None)
for name, opts in args.profile.methods.items():
    print("Type", name)
    gwan.append(METHOD_CLASS[name](args, opts))

# Validate DHCP Server
dhcp = dhcp_srv(args)

# Ensure all wans are valid
for wan in gwan:
    if wan is None: will_exit = True

# Error, print help and exit
if will_exit or len(gwan) == 0 or dhcp is None:
    parser.print_help()
    exit(1)

# Bring interface up
ipr.link('set', index=oif[0], state='up')

# Start DHCP Server (will return on error)
dhcp.setup(gwan)

# Exit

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
from dhcp import dhcp_srv
from pppoe import CpeLink
import xlat464
import upstream
import netns
import sys
import time
import traceback
import select
import signal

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
# Address + Port (A+P) options shared by the softwire methods
AP = {
    # Number of subscribers sharing each IPv4 address (2^psid length)
    "reuse": (8, _pow2(1, 32768)),
    # Number of invalid / unallocated ports (e.g. 1024 excludes ports 0-1023), sets the psid offset
    "mapinv": (1024, _pow2(1, 32768)),
}
# Prefix length of the IPv4 subnet given to the client
# (default is the pool's prefix length for IPoE, PPPoE always uses /32)
MASK = {"mask": (None, _optional(_int(0, 32)))}
METHODS = {
    "mapt": AP,
    "mape": AP,
    # lw4o6 is not derived from the delegated prefix, so the port set is chosen here
    "lw4o6": {**AP, "psid": (0, _int(0, 32767))},
    "dslite": {},
    "464xlat": {},
    "native": {**MASK, "fargw": (None, _optional(_addr(4)))},
    "cgnat": {**MASK},
}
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
# Order IPv4 addresses are allocated from the upstream pools in, so the client
# address is the same whichever other methods are used
ALLOC_ORDER = ["native", "cgnat", "mapt", "mape", "lw4o6", "dslite", "464xlat"]
# At most one method from each group may be used. dslite and 464xlat may be combined with anything.
EXCLUSIVE = [("mapt", "mape", "lw4o6"), ("native", "cgnat")]
TOP_LEVEL = {"description", "link", "methods"}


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
    # Parse and validate a profile against the upstream config, allocating the
    # IPv4 addresses each method needs from the upstream pools
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ProfileError("Top level of the profile must be a mapping")
    if "ipv6" in data:
        raise ProfileError("'ipv6' is no longer a profile section, IPv6 settings are in the upstream config (-u)")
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
    public = up.ipv4.prefix
    try:
        for name in ALLOC_ORDER:
            if name not in prof.methods:
                continue
            opts = prof.methods[name]
            if name == "native":
                # Client address from the public pool
                _resolve_v4(name, opts, public, up, pppoe)
            elif name == "cgnat":
                # Client address from the CGNAT pool, NATed to an address from the public pool
                _resolve_v4(name, opts, up.ipv4.cgnat, up, pppoe)
                opts.nat_address = public.allocate()
            elif name in ("mapt", "mape", "lw4o6"):
                # Shared IPv4 address from the public pool (the MAP rule IPv4 prefix is this /32)
                _resolve_ap(name, opts, up)
                opts.address = public.allocate()
            else:
                # dslite (AFTR) and 464xlat (NAT64) NAT to an address from the public pool
                opts.nat_address = public.allocate()
    except upstream.UpstreamError as e:
        raise ProfileError(f"Not enough IPv4 addresses for these methods: {e}")
    return prof


def _resolve_ap(name, opts, up):
    # Work out the port set for an A+P method:
    #   psid_len (k) = log2(reuse), psid_offset (a) = 16 - log2(mapinv)
    # and a + k must fit in 16 bits
    if opts.reuse > opts.mapinv:
        raise ProfileError(f"methods.{name}: reuse {opts.reuse} must not be more than mapinv {opts.mapinv}")
    opts.psid_len = opts.reuse.bit_length() - 1
    opts.psid_offset = 16 - (opts.mapinv.bit_length() - 1)
    if name in ("mapt", "mape"):
        # MAP embeds the EA bits (just the PSID, as the rule IPv4 prefix is a single
        # address) at the end of the delegated prefix, so the PSID is taken from the
        # upstream ipv6.prefix, and the MAP rule IPv6 prefix is the delegated prefix
        # shortened by the PSID length
        prefix = up.ipv6.prefix
        opts.psid = (int(prefix.network_address) >> (128 - prefix.prefixlen)) & (opts.reuse - 1)
        opts.rule_prefix = prefix.supernet(new_prefix=prefix.prefixlen - opts.psid_len)
    elif opts.psid >= opts.reuse:
        raise ProfileError(f"methods.{name}.psid {opts.psid} must be less than reuse {opts.reuse}")


def _resolve_v4(name, opts, pool, up, pppoe):
    # Allocate the client address from pool (opts.client, with the subnet mask sent
    # to the client) and work out its gateway (opts.gateway) for native / cgnat
    if pppoe:
        # IPCP always assigns a /32, the gateway is the PPP peer address
        if opts.mask is not None and opts.mask != 32:
            raise ProfileError(f"methods.{name}.mask must be 32 (or unset) with PPPoE")
        opts.mask = 32
    elif opts.mask is None:
        opts.mask = pool.network.prefixlen
    if opts.mask < pool.network.prefixlen:
        raise ProfileError(f"methods.{name}.mask /{opts.mask} is larger than the upstream pool {pool.network}")
    opts.client = ipaddress.ip_interface(f"{pool.allocate()}/{opts.mask}")
    fargw = getattr(opts, "fargw", None)
    if fargw is not None:
        # Far gateway, must not be an address that could be handed out
        for p in (up.ipv4.prefix, up.ipv4.cgnat):
            if fargw in p.network and fargw != p.gateway:
                raise ProfileError(f"methods.{name}.fargw {fargw} is within upstream ipv4.{p.name} {p.network} "
                                   f"(only its gateway {p.gateway} may be used)")
        opts.gateway = fargw
        return
    # Otherwise the pool's gateway, which must be within the client's subnet for IPoE
    # (for PPPoE it is the PPP peer address)
    opts.gateway = pool.gateway
    if not pppoe:
        net = opts.client.network
        if opts.mask > 30 or opts.gateway not in net:
            hint = " or set fargw" if name == "native" else ""
            raise ProfileError(f"methods.{name}: client subnet {net} does not contain the gateway {opts.gateway} "
                               f"(use a larger mask{hint})")
        if opts.client.ip in (net.network_address, net.broadcast_address):
            raise ProfileError(f"methods.{name}: client address {opts.client.ip} is the network or broadcast address of {net} "
                               f"(use a larger mask)")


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


#### Main loop

def _handlers(link, dhcp, gwan):
    # fd -> callback for everything the main loop waits on
    out = {**link.handlers(), **dhcp.handlers()}
    for wan in gwan:
        out.update(wan.handlers())
    return out

def run(link, dhcp, gwan):
    """Serve the CPE until interrupted: the DHCP server follows the link (PPPoE session) state."""
    while True:
        ifname = link.ready()
        if ifname != dhcp.ifname:
            if dhcp.running:
                # Session went down, its interface is gone
                dhcp.stop(withdraw=False)
            if ifname is not None:
                dhcp.start(ifname, link.mac, link.mtu(), dhcp4=link.pppoe is None)
        now = time.monotonic()
        deadlines = [d for d in (link.tick(now), dhcp.tick(now)) if d is not None]
        timeout = max(0, min(deadlines) - time.monotonic()) if deadlines else 1.0
        handlers = _handlers(link, dhcp, gwan)
        ready, _, _ = select.select(list(handlers), [], [], min(timeout, 1.0))
        for fd in ready:
            # A handler may have ended the session (closing other fds) since select returned
            current = _handlers(link, dhcp, gwan)
            if fd not in current:
                continue
            try:
                current[fd]()
            except Exception:
                # A malformed packet (or a bug) should not take the whole run down
                traceback.print_exc()


#### Main
parser = argparse.ArgumentParser(prog='wanbench',description='A tool for setting up simulated WAN interfaces for router testing')
parser.add_argument("-u","--upstream",help="Upstream config yaml (deployment IP address ranges); defaults are used if not given")
parser.add_argument("-i","--interface",help="Linux device name of the interface to the device under test",required=True)
parser.add_argument("-p","--profile",help=f"Test profile to run: a yaml file, or the name of a profile in {PROFILE_DIR}",required=True)
parser.add_argument("-f","--force-options",help="Send every DHCP option the profile's methods support, even if the client did not request it",action="store_true")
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

# Validate the interface can be moved into the namespace
ns = netns.Namespace(args)
if not ns.validate():
    will_exit = True

# Create each method in the profile (validation failures return None)
for name, opts in args.profile.methods.items():
    print("Type", name)
    gwan.append(METHOD_CLASS[name](args, opts))

# Link to the CPE (IPoE / PPPoE) and DHCP Server
link = CpeLink(args, gwan)
dhcp = dhcp_srv(args, gwan)

# Ensure all wans are valid
for wan in gwan:
    if wan is None: will_exit = True

# Error, print help and exit
if will_exit or len(gwan) == 0 or dhcp is None:
    parser.print_help()
    exit(1)

# Exit cleanly (running the namespace teardown) on SIGTERM / SIGHUP as well as Ctrl-C
def _exit(signum, frame):
    sys.exit(0)
signal.signal(signal.SIGTERM, _exit)
signal.signal(signal.SIGHUP, _exit)

# Create the namespace, move the interface into it and connect it to the default namespace
try:
    ns.setup()
except netns.NamespaceError as e:
    print(e)
    exit(1)
args.netns = ns

try:
    # Set up the link and serve the CPE inside the namespace
    with ns.enter():
        try:
            link.setup()
            for wan in gwan:
                wan.setup()
            run(link, dhcp, gwan)
        except KeyboardInterrupt:
            pass
        finally:
            # Withdraw the RA, then end the PPPoE session
            dhcp.stop(withdraw=True)
            link.close()
            # Stop the methods' daemons (e.g. Tayga) while the namespace still exists
            for wan in gwan:
                try:
                    wan.close()
                except Exception:
                    traceback.print_exc()
finally:
    ns.teardown()

# Exit

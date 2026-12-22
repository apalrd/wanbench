#!/usr/bin/python3
# Upstream configuration (the operator's addressing for this circuit)
#
# Reads an upstream config yaml (see upstream.yaml.example for an annotated example),
# fills in defaults for anything not specified, validates it, and returns an
# Upstream object for the rest of the code to use.
#
# The upstream config defines the exact IPv6 addresses given to the client
# (delegated prefix, on-link prefix), the operator's own addresses (AFTR, BR,
# NAT64 / DMR prefixes), and its standard IPv6 / RA configuration. IPv4 is
# allocated from the public and CGNAT pools as methods need addresses.
#
# Any key that is missing takes its default. The defaults mirror
# upstream.yaml.example, except that the optional keys (ipv6.onlink,
# ipv6.ra_rdnss) default to none, and ipv6.ra_slaac (which needs onlink)
# defaults to false.
import ipaddress
from dataclasses import dataclass
from typing import Optional
import yaml


class UpstreamError(Exception):
    pass


class Pool:
    """An IPv4 pool that addresses are allocated from.

    The first address after the network address is the operator's gateway.
    allocate() hands out the next free address that is not the network,
    gateway or broadcast address.
    """
    def __init__(self, name, network):
        self.name = name
        self.network = network
        self.gateway = network.network_address + 1
        self.allocated = []

    def allocate(self):
        for addr in self.network.hosts():
            if addr != self.gateway and addr not in self.allocated:
                self.allocated.append(addr)
                return addr
        raise UpstreamError(f"ipv4.{self.name} {self.network} has no free addresses left")

    def reserved(self, addr):
        # Network, gateway or broadcast address of this pool
        return addr in (self.network.network_address, self.gateway, self.network.broadcast_address)

    def __repr__(self):
        return f"Pool({self.network}, gateway={self.gateway}, allocated={[str(a) for a in self.allocated]})"


@dataclass
class UpstreamIPv4:
    # Pool of 'public' addresses
    prefix: Pool
    # Pool of CGNAT addresses (always NATed internally to the public pool)
    cgnat: Pool
    # DNS server given to the client (DHCPv4, IPCP), or None
    dns: Optional[ipaddress.IPv4Address]
    # Set up NAT in the default netns for the public pool
    nat: bool


@dataclass
class UpstreamIPv6:
    # Prefix delegated to the client using DHCPv6-PD (its length is the delegation size)
    prefix: ipaddress.IPv6Network
    # On-link (WAN) prefix, or None for link-local only
    onlink: Optional[ipaddress.IPv6Network]
    # RA: allow SLAAC on the on-link prefix
    ra_slaac: bool
    # RA: RDNSS (DNS server) to advertise, or None
    ra_rdnss: Optional[ipaddress.IPv6Address]
    # RA: include the Pref64 option (only when 464xlat is enabled)
    ra_pref64: bool
    # NAT64 prefix (464xlat)
    pref64: ipaddress.IPv6Network
    # Default mapping rule prefix (MAP-T)
    dmr: ipaddress.IPv6Network
    # AFTR address (DS-Lite)
    aftr: ipaddress.IPv6Address
    # AFTR name sent in DHCPv6 (AFTR-Name), or None to send the aftr address as a string
    aftr_name: Optional[str]
    # Border relay / lwAFTR address (MAP-E, lw4o6)
    br: ipaddress.IPv6Address
    # Set up NAT in the default netns for prefix and onlink
    nat: bool


@dataclass
class Upstream:
    ipv4: UpstreamIPv4
    ipv6: UpstreamIPv6


# Defaults (keep in step with upstream.yaml.example)
DEFAULTS = {
    "ipv4": {
        "prefix": "203.0.113.0/24",
        "cgnat": "100.64.69.0/24",
        "dns": None,
        "nat": True,
    },
    "ipv6": {
        "prefix": "2001:db8:1000::/56",
        "onlink": None,
        "ra_slaac": False,
        "ra_rdnss": None,
        "ra_pref64": True,
        "pref64": "64:ff9b::/96",
        "dmr": "2001:db8:64::/64",
        "aftr": "2001:db8::af",
        "aftr_name": None,
        "br": "2001:db8::b0",
        "nat": True,
    },
}

# Keys which may be null (None)
NULLABLE = {("ipv4", "dns"), ("ipv6", "onlink"), ("ipv6", "ra_rdnss"), ("ipv6", "aftr_name")}


def _null(section, key, value):
    if value is None:
        if (section, key) in NULLABLE:
            return True
        raise UpstreamError(f"{section}.{key} must not be empty")
    return False


def _network(section, key, value, version):
    if _null(section, key, value):
        return None
    try:
        net = ipaddress.ip_network(str(value))
    except ValueError as e:
        raise UpstreamError(f"{section}.{key}: invalid network '{value}': {e}")
    if net.version != version:
        raise UpstreamError(f"{section}.{key}: '{value}' is not an IPv{version} network")
    return net


def _address(section, key, value, version):
    if _null(section, key, value):
        return None
    try:
        addr = ipaddress.ip_address(str(value))
    except ValueError as e:
        raise UpstreamError(f"{section}.{key}: invalid address '{value}': {e}")
    if addr.version != version:
        raise UpstreamError(f"{section}.{key}: '{value}' is not an IPv{version} address")
    return addr


def _rfc6052(section, key, value):
    net = _network(section, key, value, 6)
    if net.prefixlen not in (32, 40, 48, 56, 64, 96):
        raise UpstreamError(f"{section}.{key}: '{value}' must be an IPv6 /32, /40, /48, /56, /64 or /96")
    return net


def _pool(section, key, value):
    net = _network(section, key, value, 4)
    if net.prefixlen > 30:
        raise UpstreamError(f"{section}.{key} {net} must be a /30 or larger (network, gateway, broadcast and at least one free address)")
    return Pool(key, net)


def _hostname(section, key, value):
    # A DNS name: dot separated labels of letters, digits and hyphens
    if _null(section, key, value):
        return None
    if not isinstance(value, str):
        raise UpstreamError(f"{section}.{key}: '{value}' must be a host name")
    name = value[:-1] if value.endswith(".") else value
    labels = name.split(".")
    if not name or len(name) > 253 or any(
            not 1 <= len(l) <= 63 or l[0] == "-" or l[-1] == "-" or
            not all(c.isascii() and (c.isalnum() or c == "-") for c in l) for l in labels):
        raise UpstreamError(f"{section}.{key}: '{value}' is not a valid host name")
    return name


def _bool(section, key, value):
    if not isinstance(value, bool):
        raise UpstreamError(f"{section}.{key}: '{value}' must be true or false")
    return value


def _merge(data):
    # Merge the user's config over the defaults, rejecting unknown keys
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise UpstreamError("Top level of the upstream config must be a mapping")
    merged = {}
    for section, defaults in DEFAULTS.items():
        user = data.get(section)
        if user is None:
            user = {}
        if not isinstance(user, dict):
            raise UpstreamError(f"Section '{section}' must be a mapping")
        unknown = set(user) - set(defaults)
        if unknown:
            raise UpstreamError(f"Unknown keys in '{section}': {', '.join(sorted(map(str, unknown)))}")
        merged[section] = {**defaults, **user}
    unknown = set(data) - set(DEFAULTS)
    if unknown:
        raise UpstreamError(f"Unknown sections: {', '.join(sorted(map(str, unknown)))}")
    return merged


def _build(data):
    cfg = _merge(data)
    v4 = cfg["ipv4"]
    v6 = cfg["ipv6"]
    up = Upstream(
        ipv4=UpstreamIPv4(
            prefix=_pool("ipv4", "prefix", v4["prefix"]),
            cgnat=_pool("ipv4", "cgnat", v4["cgnat"]),
            dns=_address("ipv4", "dns", v4["dns"], 4),
            nat=_bool("ipv4", "nat", v4["nat"]),
        ),
        ipv6=UpstreamIPv6(
            prefix=_network("ipv6", "prefix", v6["prefix"], 6),
            onlink=_network("ipv6", "onlink", v6["onlink"], 6),
            ra_slaac=_bool("ipv6", "ra_slaac", v6["ra_slaac"]),
            ra_rdnss=_address("ipv6", "ra_rdnss", v6["ra_rdnss"], 6),
            ra_pref64=_bool("ipv6", "ra_pref64", v6["ra_pref64"]),
            pref64=_rfc6052("ipv6", "pref64", v6["pref64"]),
            dmr=_rfc6052("ipv6", "dmr", v6["dmr"]),
            aftr=_address("ipv6", "aftr", v6["aftr"], 6),
            aftr_name=_hostname("ipv6", "aftr_name", v6["aftr_name"]),
            br=_address("ipv6", "br", v6["br"], 6),
            nat=_bool("ipv6", "nat", v6["nat"]),
        ),
    )

    # Cross-field checks
    if up.ipv4.prefix.network.overlaps(up.ipv4.cgnat.network):
        raise UpstreamError(f"ipv4.prefix {up.ipv4.prefix.network} overlaps ipv4.cgnat {up.ipv4.cgnat.network}")
    v6 = up.ipv6
    if v6.prefix.prefixlen > 64:
        print(f"Warning: ipv6.prefix {v6.prefix} is longer than a /64, the client cannot use it for a SLAAC LAN")
    if v6.onlink is not None:
        if v6.onlink.prefixlen > 64:
            raise UpstreamError(f"ipv6.onlink {v6.onlink} is smaller than a single /64")
        if v6.ra_slaac and v6.onlink.prefixlen != 64:
            raise UpstreamError(f"ipv6.ra_slaac needs ipv6.onlink to be a /64, not {v6.onlink}")
    elif v6.ra_slaac:
        raise UpstreamError("ipv6.ra_slaac needs ipv6.onlink to be set")
    # Ranges the client uses must not overlap, nor contain the operator's service addresses
    ranges = {"prefix": v6.prefix, "onlink": v6.onlink, "pref64": v6.pref64, "dmr": v6.dmr}
    ranges = {k: v for k, v in ranges.items() if v is not None}
    names = list(ranges)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            if ranges[a].overlaps(ranges[b]):
                raise UpstreamError(f"ipv6.{a} {ranges[a]} overlaps ipv6.{b} {ranges[b]}")
    for key in ("aftr", "br"):
        for name, net in ranges.items():
            if getattr(v6, key) in net:
                raise UpstreamError(f"ipv6.{key} {getattr(v6, key)} is within ipv6.{name} {net}")
    return up


def load(path=None):
    """Load the upstream config from path (or use defaults if path is None).

    Returns an Upstream object, or None (after printing the reason) if the
    file cannot be read or fails validation.
    """
    data = None
    if path is not None:
        try:
            with open(path) as f:
                data = yaml.safe_load(f)
        except OSError as e:
            print(f"Unable to read upstream config {path}: {e}")
            return None
        except yaml.YAMLError as e:
            print(f"Unable to parse upstream config {path}: {e}")
            return None
    try:
        return _build(data)
    except UpstreamError as e:
        print(f"Invalid upstream config{' ' + path if path else ''}: {e}")
        return None


if __name__ == "__main__":
    # Print the resolved config: python3 upstream.py [upstream.yaml]
    import sys
    up = load(sys.argv[1] if len(sys.argv) > 1 else None)
    if up is None:
        sys.exit(1)
    print(up)

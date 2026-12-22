#!/usr/bin/python3
# Upstream configuration (deployment-specific IP address ranges)
#
# Reads an upstream config yaml (see upstream.yaml.example for an annotated example),
# fills in defaults for anything not specified, validates it, and returns an
# Upstream object for the rest of the code to use.
#
# Any key that is missing takes its default. The defaults mirror upstream.yaml.example.
# ipv6.onlink defaults to none (only link-local addressing on-link).
import ipaddress
from dataclasses import dataclass
from typing import Optional
import yaml


@dataclass
class UpstreamIPv4:
    # Range used as 'public' IPs
    prefix: ipaddress.IPv4Network
    # Range used as 'cgnat' IPs (always NATed internally to prefix)
    cgnat: ipaddress.IPv4Network
    # Set up NAT in the default netns for the public range
    nat: bool


@dataclass
class UpstreamIPv6:
    # Range that customer prefixes are delegated from
    prefix: ipaddress.IPv6Network
    # Range used for on-link (WAN) addresses, or None for link-local only
    onlink: Optional[ipaddress.IPv6Network]
    # Range for services within the provider network (AFTR, MAP BR, ...)
    provider: ipaddress.IPv6Network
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
        "cgnat": "100.64.0.0/16",
        "nat": True,
    },
    "ipv6": {
        "prefix": "2001:db8:100::/40",
        "onlink": None,
        "provider": "2001:db8::/48",
        "nat": True,
    },
}

# Keys which may be set to null to disable the feature
NULLABLE = {("ipv6", "onlink")}


class UpstreamError(Exception):
    pass


def _network(section, key, value, version):
    if value is None:
        if (section, key) in NULLABLE:
            return None
        raise UpstreamError(f"{section}.{key} must not be empty")
    try:
        net = ipaddress.ip_network(str(value))
    except ValueError as e:
        raise UpstreamError(f"{section}.{key}: invalid network '{value}': {e}")
    if net.version != version:
        raise UpstreamError(f"{section}.{key}: '{value}' is not an IPv{version} network")
    return net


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
            prefix=_network("ipv4", "prefix", v4["prefix"], 4),
            cgnat=_network("ipv4", "cgnat", v4["cgnat"], 4),
            nat=_bool("ipv4", "nat", v4["nat"]),
        ),
        ipv6=UpstreamIPv6(
            prefix=_network("ipv6", "prefix", v6["prefix"], 6),
            onlink=_network("ipv6", "onlink", v6["onlink"], 6),
            provider=_network("ipv6", "provider", v6["provider"], 6),
            nat=_bool("ipv6", "nat", v6["nat"]),
        ),
    )

    # Cross-field checks
    if up.ipv4.prefix.overlaps(up.ipv4.cgnat):
        raise UpstreamError(f"ipv4.prefix {up.ipv4.prefix} overlaps ipv4.cgnat {up.ipv4.cgnat}")
    if up.ipv4.cgnat.prefixlen > 30:
        raise UpstreamError(f"ipv4.cgnat {up.ipv4.cgnat} must be a /30 or larger")
    if up.ipv6.prefix.prefixlen > 64:
        raise UpstreamError(f"ipv6.prefix {up.ipv6.prefix} is smaller than a single /64")
    if up.ipv6.onlink is not None:
        if up.ipv6.onlink.prefixlen > 64:
            raise UpstreamError(f"ipv6.onlink {up.ipv6.onlink} is smaller than a single /64")
        if up.ipv6.prefix.overlaps(up.ipv6.onlink):
            raise UpstreamError(f"ipv6.prefix {up.ipv6.prefix} overlaps ipv6.onlink {up.ipv6.onlink}")
        if up.ipv6.provider.overlaps(up.ipv6.onlink):
            raise UpstreamError(f"ipv6.provider {up.ipv6.provider} overlaps ipv6.onlink {up.ipv6.onlink}")
    if up.ipv6.provider.prefixlen > 64:
        raise UpstreamError(f"ipv6.provider {up.ipv6.provider} is smaller than a single /64")
    if up.ipv6.provider.overlaps(up.ipv6.prefix):
        raise UpstreamError(f"ipv6.provider {up.ipv6.provider} overlaps ipv6.prefix {up.ipv6.prefix}")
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

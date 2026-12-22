# wanbench
Simulation of a variety of WAN IPv4/IPv6 transition mechanisms

This is designed to run on a Linux system with the following requirements:
- The system must have global IPv4 and IPv6 connectivity
- The system must have an Ethernet interface which is connected to the CPE router under test
- The test assumes a single client CPE, and will not properly handle multiple clients on the same interface
- The test attempts to sandbox the single client, but running the same script with the same public addresses may result in collisions between multiple instances

## Options

| Option | Default | Description |
| -- | -- | -- |
| `-u`, `--upstream` | | Upstream config yaml describing the IP address ranges for this deployment (see [Upstream Config](#upstream-config)). If not specified, the defaults are used. |
| `-i`, `--interface` | | Linux device name of downstream (CPE-facing) Ethernet interface |
| `-t`, `--type` | | Type of interface(s) to simulate. May be specified multiple times to enable multiple options. Not all combinations are valid. Must be one of: `dualstack` `cgnat` `dslite` `lw4o6` `mape` `mapt` `464xlat` |
| `-d`, `--debug` | | Print out a significant amount of debug information 
| `-s`, `--size` | `56` | Prefix size to delegate to the client using DHCPv6-PD |
| `-r`, `--reuse` | `8` | Re-use ratio for statically allocated address+port mapped types (MAP-E, MAP-T) |
| `--fargw` | | For dual-stack, use this as the 'far' gateway address (assigned as a /32). Required if the upstream IPv4 `prefix` is smaller than a /30. |
| `--aftr`' | `2001:db8:d00d::` | Address of the AFTR function (configured as a routed address)
| `--mapinv` | `1024` | For MAP, the number of invalid / unallocated ports (must be a power of two) |
| `--pref64` | `64:ff9b::/96` | For 464xlat, the RFC6052 translation prefix |
| `--dmr` | `2001:db8:6464::/64` | For MAP-T, the default mapping rule RFC6052 translation prefix | 
| `--index` | | For MAP-E and MAP-T, the subscriber index to calculate IP + Port Range (where the valid range = the number of addresses in the upstream IPv4 `prefix` * the reuse factor `-r`) |
| `--ra64` | | Include 464xlat Pref64 in router advertisement (otherwise, only `ipv4only.arpa` is available for detection) |
| `--slaac` | | Configure router advertisement to allow SLAAC ('Autonomous' address allocation) in addition to DHCPv6

## Upstream Config

The IP address ranges used for a deployment are set in a yaml file passed with `-u`. [upstream.yaml](upstream.yaml) is an annotated example containing the defaults. Any key not specified in your file takes its default value.

| Key | Default | Description |
| -- | -- | -- |
| `ipv4.prefix` | `203.0.113.0/24` | Range used as the 'public' IPv4 addresses. For dual-stack, the first address is used as the ISP gateway and the second is assigned to the client (or, with `--fargw` and a /31 or /32, the first address is assigned to the client). |
| `ipv4.cgnat` | `100.64.0.0/16` | Range used as the CGNAT addresses. Must be a /30 or larger, and must not overlap `ipv4.prefix`. The first address is used as the ISP gateway and the second is assigned to the client. CGNAT is always NATed internally to `ipv4.prefix`, so only the public range is visible outside wanbench. |
| `ipv4.nat` | `true` | Set up NAT44 in the default network namespace, translating `ipv4.prefix` to the test system's upstream address. If `false`, wanbench assumes you will route the range to this host (for example, using your own IPv4 space). |
| `ipv6.prefix` | `2001:db8::/40` | Range from which DHCPv6-PD allocations to the client are made. Must be large enough to hold the delegated size (`-s`). |
| `ipv6.onlink` | `2001:db8:1000::/48` | Range used for on-link (WAN) addresses, used for the DHCPv6 IA_NA response. Must not overlap `ipv6.prefix`. Set to `~` (null) to allow only link-local addressing on-link. |
| `ipv6.nat` | `true` | Set up NAT66 in the default network namespace for `ipv6.prefix` and `ipv6.onlink`, using the test system's upstream address. This allows testing with large prefixes without owning public IPv6 space. This does *NOT* imply that NAT66 is not *cursed*. If `false`, wanbench assumes you route these ranges to this host, and routes the specific prefixes assigned into its own private network namespace. |

The config is validated at startup: unknown keys, networks of the wrong IP version, addresses with host bits set, and overlapping ranges are rejected. Run `python3 upstream.py <file>` to print the resolved config.

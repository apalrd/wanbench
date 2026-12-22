# wanbench
Simulation of a variety of WAN IPv4/IPv6 transition mechanisms

This is designed to run on a Linux system with the following requirements:
- The system must have global IPv4 and IPv6 connectivity
- The system must have an Ethernet interface which is connected to the CPE router under test
- The test assumes a single client CPE, and will not properly handle multiple clients on the same interface
- The test attempts to sandbox the single client, but running the same script with the same public addresses may result in collisions between multiple instances

## Options

| Option | Description |
| -- | -- |
| `-u`, `--upstream` | Upstream config yaml describing the IP address ranges for this deployment (see [Upstream Config](#upstream-config)). Optional, the defaults are used if not specified. |
| `-i`, `--interface` | Required. Linux device name of the downstream (CPE-facing) Ethernet interface |
| `-p`, `--profile` | Required. Test profile to run (see [Profiles](#profiles)): either a path to a yaml file, or the name of a profile in [profiles/](profiles/) (e.g. `-p profile` runs `profiles/profile.yaml`) |
| `-d`, `--debug` | Print out a significant amount of debug information |

## Upstream Config

The IP address ranges used for a deployment are set in a yaml file passed with `-u`. [upstream.yaml.example](upstream.yaml.example) is an annotated example containing the defaults. Any key not specified in your file takes its default value.

| Key | Default | Description |
| -- | -- | -- |
| `ipv4.prefix` | `203.0.113.0/24` | Range used as the 'public' IPv4 addresses. For dual-stack, the first address is used as the ISP gateway and the second is assigned to the client (or, with `fargw` and a /31 or /32, the first address is assigned to the client). |
| `ipv4.cgnat` | `100.64.0.0/16` | Range used as the CGNAT addresses. Must be a /30 or larger, and must not overlap `ipv4.prefix`. The first address is used as the ISP gateway and the second is assigned to the client. CGNAT is always NATed internally to `ipv4.prefix`, so only the public range is visible outside wanbench. |
| `ipv4.nat` | `true` | Set up NAT44 in the default network namespace, translating `ipv4.prefix` to the test system's upstream address. If `false`, wanbench assumes you will route the range to this host (for example, using your own IPv4 space). |
| `ipv6.prefix` | `2001:db8::/40` | Range from which DHCPv6-PD allocations to the client are made. Must be large enough to hold the delegated size (profile `ipv6.pd_size`). |
| `ipv6.onlink` | `2001:db8:1000::/48` | Range used for on-link (WAN) addresses, used for the DHCPv6 IA_NA response. Must not overlap `ipv6.prefix`. Set to `~` (null) to allow only link-local addressing on-link. |
| `ipv6.nat` | `true` | Set up NAT66 in the default network namespace for `ipv6.prefix` and `ipv6.onlink`, using the test system's upstream address. This allows testing with large prefixes without owning public IPv6 space. This does *NOT* imply that NAT66 is not *cursed*. If `false`, wanbench assumes you route these ranges to this host, and routes the specific prefixes assigned into its own private network namespace. |

The config is validated at startup: unknown keys, networks of the wrong IP version, addresses with host bits set, and overlapping ranges are rejected. Run `python3 upstream.py <file>` to print the resolved config.

## Profiles

A test profile describes the connection to simulate: the link layer (IPoE or PPPoE), IPv6 delegation, and the methods (WAN types) to run. Profiles are stored in [profiles/](profiles/). [profiles/profile.yaml](profiles/profile.yaml) is an annotated reference listing every option with its default. Any key not specified takes its default value.

The profile is validated at startup, and wanbench exits if any value is invalid, unknown keys are present, or the methods cannot be combined.

### `description`

Free-form text describing what the profile tests.

### `link`

| Key | Default | Description |
| -- | -- | -- |
| `mtu` | `1500` | Ethernet MTU of the downstream interface |
| `pppoe` | | If present (even if empty), the connection uses PPPoE with the options below. If absent, the connection uses IPoE. |
| `pppoe.rfc4638` | `false` | Support RFC4638 (PPP-Max-Payload), allowing an MRU above 1492. Needs `mtu` of at least `mru` + 8. |
| `pppoe.mru` | largest allowed | PPP MRU. Defaults to `mtu` - 8, capped at 1492 unless `rfc4638` is enabled. |
| `pppoe.ac_name` | `wanbench` | Access concentrator name sent in the PADO |
| `pppoe.service_name` | `""` | Service name to offer, empty matches any |
| `pppoe.auth` | `chap` | Authentication: `none`, `pap` or `chap` |
| `pppoe.username` | `wanbench` | Username the client must use |
| `pppoe.password` | `wanbench` | Password the client must use |

### `ipv6`

| Key | Default | Description |
| -- | -- | -- |
| `pd_size` | `56` | Prefix size to delegate to the client using DHCPv6-PD. Must fit inside the upstream `ipv6.prefix`. |
| `slaac` | `false` | Configure the router advertisement to allow SLAAC ('Autonomous' address allocation) in addition to DHCPv6 |

### `methods`

Listing a method enables it, and its value holds the method's options. Leave the value empty (e.g. `cgnat:`) to use the defaults. At least one method is required. Valid combinations are:
- at most one of `mapt`, `mape`, `lw4o6`
- at most one of `native`, `cgnat`
- `dslite` and `464xlat` may be combined with anything

| Method | Key | Default | Description |
| -- | -- | -- | -- |
| `native` | `fargw` | | Native dual-stack IPv4 using the upstream `ipv4.prefix`. `fargw` sets a 'far' gateway address, assigned as a /32, and is required if the upstream `ipv4.prefix` is smaller than a /30. If not set, the first address of the prefix is the gateway. |
| `cgnat` | | | Carrier-grade NAT using the upstream `ipv4.cgnat` range. No options. |
| `dslite` | `aftr` | `2001:db8:d00d::` | Address of the AFTR function (configured as a routed address) |
| `464xlat` | `pref64` | `64:ff9b::/96` | RFC6052 translation prefix (/32, /40, /48, /56, /64 or /96) |
| `464xlat` | `ra_pref64` | `false` | Include the Pref64 in the router advertisement (RFC8781). Otherwise only `ipv4only.arpa` is available for detection. |
| `mapt`, `mape`, `lw4o6` | `reuse` | `8` | Re-use ratio (subscribers per IPv4 address) for address+port mapped types. Must be a power of two. |
| `mapt`, `mape`, `lw4o6` | `mapinv` | `1024` | Number of invalid / unallocated ports. Must be a power of two. |
| `mapt`, `mape`, `lw4o6` | `index` | `0` | Subscriber index, used to calculate the client's IPv4 address and port range. Must be less than the number of addresses in the upstream `ipv4.prefix` * `reuse`. |
| `mapt` | `dmr` | `64:ff9b:1::/64` | Default mapping rule RFC6052 translation prefix |

MAP-T, MAP-E and lw4o6 are not yet implemented, so profiles using them will fail at startup.

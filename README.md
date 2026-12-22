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

The IP address ranges used for a deployment are set in a yaml file passed with `-u`. [upstream.yaml.example](upstream.yaml.example) is an annotated example. Any key not specified in your file takes its default value (with no `-u`, all defaults are used). Note that the example sets `ipv6.onlink`, which defaults to none.

| Key | Default | Description |
| -- | -- | -- |
| `ipv4.prefix` | `203.0.113.0/24` | Range used as the 'public' IPv4 addresses, for native dual-stack and the shared addresses of MAP-E / MAP-T / lw4o6. |
| `ipv4.cgnat` | `100.64.0.0/16` | Range used as the CGNAT addresses. Must be a /30 or larger, and must not overlap `ipv4.prefix`. CGNAT is always NATed internally to `ipv4.prefix`, so only the public range is visible outside wanbench. |
| `ipv4.nat` | `true` | Set up NAT44 in the default network namespace, translating `ipv4.prefix` to the test system's upstream address. If `false`, wanbench assumes you will route the range to this host (for example, using your own IPv4 space). |
| `ipv6.prefix` | `2001:db8:100::/40` | Range from which DHCPv6-PD allocations to the client are made. Must be large enough to hold the delegated size (profile `ipv6.pd_size`), and for MAP-E / MAP-T, the MAP rule prefix. |
| `ipv6.onlink` | none | Range used for on-link (WAN) addresses, used for the DHCPv6 IA_NA response. Must not overlap `ipv6.prefix`. If not set, only link-local addressing is used on-link. |
| `ipv6.provider` | `2001:db8::/48` | Range for services within the provider network, such as the DS-Lite AFTR and MAP-E / lw4o6 border relay. Must be a /64 or larger, and must not overlap `ipv6.prefix` or `ipv6.onlink`. |
| `ipv6.nat` | `true` | Set up NAT66 in the default network namespace for `ipv6.prefix` and `ipv6.onlink`, using the test system's upstream address. This allows testing with large prefixes without owning public IPv6 space. This does *NOT* imply that NAT66 is not *cursed*. If `false`, wanbench assumes you route these ranges to this host, and routes the specific prefixes assigned into its own private network namespace. |

The config is validated at startup: unknown keys, networks of the wrong IP version, addresses with host bits set, and overlapping ranges are rejected. Run `python3 upstream.py <file>` to print the resolved config.

## Profiles

A test profile describes the connection to simulate: the link layer (IPoE or PPPoE), IPv6 delegation, and the methods (WAN types) to run. Profiles are stored in [profiles/](profiles/). [profiles/profile.yaml](profiles/profile.yaml) is an annotated reference listing every option with its default. Any key not specified takes its default value.

The profile is validated at startup, and wanbench exits if any value is invalid, unknown keys are present, or the methods cannot be combined.

Quote IPv6 addresses that end in `::` (e.g. `aftr: "2001:db8::"`), otherwise YAML reads the trailing `:` as a mapping and fails to parse.

These profiles are provided as test cases:

| Profile | Scenario |
| -- | -- |
| `dualstack` | Traditional DHCPv4 + DHCPv6 with a public IPv4 address |
| `dualstack-fargw` | Traditional, with a public /32 and the gateway (`100.64.0.0`) out of subnet |
| `cgnat` | CGNAT IPv4 + DHCPv6 over IPoE |
| `pppoe-dualstack` | Traditional PPPoE with a public IPv4 address + DHCPv6 |
| `pppoe-cgnat` | PPPoE with CGNAT IPv4 + DHCPv6 |
| `mobile-464xlat` | Mobile ISP: IPv6-only (SLAAC, /64 delegation) with 464XLAT |
| `dslite` | DS-Lite over IPoE |
| `pppoe-dslite` | DS-Lite over PPPoE |
| `mape` | MAP-E over IPoE |
| `mapt` | MAP-T over IPoE |
| `lw4o6` | Lightweight 4over6 over IPoE |
| `mapt-native` | MAP-T over IPoE with native DHCPv4 fallback |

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
| `native` | `mask` | `24` (IPoE), `32` (PPPoE) | Native dual-stack IPv4 using the upstream `ipv4.prefix`. The client is given the prefix's third address (or the only address of a /31 or /32), with this subnet mask. Must fit within `ipv4.prefix`. With PPPoE, IPCP always assigns a /32, so only `32` is allowed. |
| `native` | `fargw` | | 'Far' gateway address, outside the client's subnet (configured as a /32). If not set, the gateway is the first address of the client's subnet (or with PPPoE, the PPP peer address is the first address of `ipv4.prefix`), so an IPoE `mask` above 30 requires `fargw`. |
| `cgnat` | `mask` | `24` (IPoE), `32` (PPPoE) | Carrier-grade NAT using the upstream `ipv4.cgnat` range. Addresses are assigned as for `native`, but there is no `fargw`, so an IPoE `mask` must be 30 or less. |
| `dslite` | `aftr` | `<provider>::1` | Address of the AFTR function. Must be within the upstream `ipv6.provider`. |
| `464xlat` | `pref64` | `64:ff9b::/96` | RFC6052 translation prefix (/32, /40, /48, /56, /64 or /96) |
| `464xlat` | `ra_pref64` | `false` | Include the Pref64 in the router advertisement (RFC8781). Otherwise only `ipv4only.arpa` is available for detection. |
| `mapt`, `mape`, `lw4o6` | `reuse` | `8` | Re-use ratio (subscribers per IPv4 address) for address+port mapped types. Must be a power of two. |
| `mapt`, `mape`, `lw4o6` | `mapinv` | `1024` | Number of invalid / unallocated ports (e.g. `1024` excludes ports 0-1023). Must be a power of two, and at least `reuse`. |
| `mapt`, `mape`, `lw4o6` | `index` | `0` | Subscriber index, used to calculate the client's IPv4 address and port range. Must be less than the number of addresses in the upstream `ipv4.prefix` * `reuse`. With `native` fallback, it must not map to the native client's address. |
| `mape`, `lw4o6` | `br` | `<provider>::2` | Border relay (MAP-E) or lwAFTR (lw4o6) address. Must be within the upstream `ipv6.provider`. |
| `mapt` | `dmr` | `64:ff9b:1::/64` | Default mapping rule RFC6052 translation prefix |

For MAP-E and MAP-T, the EA bits (IPv4 suffix bits of `ipv4.prefix` + log2(`reuse`)) are embedded in the delegated prefix, so `ipv6.pd_size` minus the EA bits must still fit within the upstream `ipv6.prefix`.

MAP-T, MAP-E and lw4o6 are not yet implemented: their profiles are parsed and validated, but nothing is set up for them yet.

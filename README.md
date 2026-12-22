# wanbench
Simulation of a variety of WAN IPv4/IPv6 transition mechanisms

This is designed to run on a Linux system with the following requirements:
- The system must have global IPv4 and IPv6 connectivity
- The system must have an Ethernet interface which is connected to the CPE router under test
- The test assumes a single client CPE, and will not properly handle multiple clients on the same interface
- The test attempts to sandbox the single client, but running the same script with the same public addresses may result in collisions between multiple instances

wanbench must be run as root, and uses nftables (not legacy iptables) for NAT.

## Network Namespace

wanbench runs the simulated ISP in its own network namespace, `wanbench0` (the number is incremented if the namespace or `eth_wanbench0` already exists, so several instances can run at once with different upstream configs):

- The `-i` interface is moved into the namespace and renamed `eth_cpe`, with the profile's `link.mtu`. The interface carrying the host's default route is refused.
- A veth pair connects the namespace to the default namespace: `eth_wan` (`fe80::b`) in the namespace, and `eth_wanbench0` (`fe80::a`) in the default namespace. IPv4 routes use these IPv6 link-local nexthops, so the veth has no IPv4 addresses.
- In the default namespace, the upstream `ipv4.prefix`, `ipv6.prefix` and `ipv6.onlink` are routed to the namespace. In the namespace, IPv4 and IPv6 default routes point back to the default namespace.
- If `ipv4.nat` / `ipv6.nat` are enabled, an nftables table (`inet wanbench0`) masquerades those ranges out of the interface carrying the host's default route (for each address family).
- IPv4 and IPv6 forwarding are enabled in the default namespace. If the IPv6 uplink has `accept_ra=1`, it is changed to `accept_ra=2` so it keeps accepting router advertisements.

On exit (including Ctrl-C, SIGTERM and SIGHUP), wanbench deletes the nftables table, restores the sysctls (unless another instance is still running), and removes the namespace. The kernel deletes the veth pair and its routes, and returns a physical `-i` interface to the default namespace, still named `eth_cpe`. A virtual `-i` interface (e.g. a dummy or veth) is deleted with the namespace.

## Options

| Option | Description |
| -- | -- |
| `-u`, `--upstream` | Upstream config yaml describing the IP address ranges for this deployment (see [Upstream Config](#upstream-config)). Optional, the defaults are used if not specified. |
| `-i`, `--interface` | Required. Linux device name of the downstream (CPE-facing) Ethernet interface |
| `-p`, `--profile` | Required. Test profile to run (see [Profiles](#profiles)): either a path to a yaml file, or the name of a profile in [profiles/](profiles/) (e.g. `-p profile` runs `profiles/profile.yaml`) |
| `-d`, `--debug` | Print out a significant amount of debug information |

## Upstream Config

The upstream config, passed with `-u`, defines the addresses the operator has chosen for this circuit: the exact IPv6 prefixes given to the client, the operator's own addresses (AFTR, border relay, NAT64 and DMR prefixes), its standard IPv6 / router advertisement configuration, and the IPv4 pools addresses are allocated from. The profile (`-p`) selects the link type and methods, so any profile can be combined with any upstream config. To run multiple instances, give each its own upstream config.

[upstream.yaml.example](upstream.yaml.example) is an annotated example. Any key not specified in your file takes its default value (with no `-u`, all defaults are used). The defaults match the example, except that the optional `ipv6.onlink` and `ipv6.ra_rdnss` default to none, and `ipv6.ra_slaac` (which needs `ipv6.onlink`) defaults to `false`.

| Key | Default | Description |
| -- | -- | -- |
| `ipv4.prefix` | `203.0.113.0/24` | Pool of 'public' IPv4 addresses. Must be a /30 or larger. |
| `ipv4.cgnat` | `100.64.69.0/24` | Pool of CGNAT addresses. Must be a /30 or larger, and must not overlap `ipv4.prefix`. CGNAT is always NATed internally to an address from `ipv4.prefix`, so only the public pool is visible outside wanbench. |
| `ipv4.nat` | `true` | Set up NAT44 in the default network namespace, translating `ipv4.prefix` to the test system's upstream address. If `false`, wanbench assumes you will route the range to this host (for example, using your own IPv4 space). |
| `ipv6.prefix` | `2001:db8:1000::/56` | Prefix delegated to the client using DHCPv6-PD. Its length is the delegation size. A prefix longer than /64 is allowed, with a warning. |
| `ipv6.onlink` | none | On-link (WAN) prefix, used for the DHCPv6 IA_NA response. If not set, only link-local addressing is used on-link. |
| `ipv6.ra_slaac` | `false` | Allow SLAAC ('Autonomous' flag) on the on-link prefix in the router advertisement. Needs `ipv6.onlink` to be a /64. |
| `ipv6.ra_rdnss` | none | DNS server to advertise in the router advertisement (RDNSS). Quote it if it ends in `::`. |
| `ipv6.ra_pref64` | `true` | Include `ipv6.pref64` in the router advertisement (RFC8781), only when `464xlat` is used. Otherwise only `ipv4only.arpa` is available for detection. |
| `ipv6.pref64` | `64:ff9b::/96` | NAT64 prefix for `464xlat`: the well-known prefix or a network-specific prefix (/32, /40, /48, /56, /64 or /96) |
| `ipv6.dmr` | `2001:db8:64::/64` | Default mapping rule prefix for `mapt` (/32, /40, /48, /56, /64 or /96) |
| `ipv6.aftr` | `2001:db8::af` | AFTR address for `dslite` |
| `ipv6.br` | `2001:db8::b0` | Border relay address for `mape`, and lwAFTR address for `lw4o6` |
| `ipv6.nat` | `true` | Set up NAT66 in the default network namespace for `ipv6.prefix` and `ipv6.onlink`, using the test system's upstream address. This allows testing without owning public IPv6 space. This does *NOT* imply that NAT66 is not *cursed*. If `false`, wanbench assumes you route these ranges to this host, and routes them into its own private network namespace. |

`ipv6.prefix`, `ipv6.onlink`, `ipv6.pref64` and `ipv6.dmr` must not overlap each other, and `ipv6.aftr` and `ipv6.br` must not be within any of them.

### IPv4 address allocation

Each IPv4 address a method needs is allocated from a pool: the next free address that is not the pool's network, gateway (the first address) or broadcast address. Several methods can each take a public address at once (e.g. `native` and `dslite`). Addresses are allocated in this order, so the client's address does not depend on the other methods in the profile:

| Order | Method | Allocates |
| -- | -- | -- |
| 1 | `native` | Client address from `ipv4.prefix` |
| 2 | `cgnat` | Client address from `ipv4.cgnat`, then its public NAT address from `ipv4.prefix` |
| 3 | `mapt`, `mape`, `lw4o6` | Shared IPv4 address from `ipv4.prefix` |
| 4 | `dslite` | Public address the AFTR NATs to, from `ipv4.prefix` |
| 5 | `464xlat` | Public address the NAT64 NATs to, from `ipv4.prefix` |

wanbench exits if a pool runs out of addresses.

The config is validated at startup: unknown keys, networks or addresses of the wrong IP version, addresses with host bits set, and overlapping ranges are rejected. Run `python3 upstream.py <file>` to print the resolved config.

## Profiles

A test profile describes the connection to simulate: the link layer (IPoE or PPPoE) and the methods (WAN types) to run, with their options. Addresses come from the upstream config. Profiles are stored in [profiles/](profiles/). [profiles/profile.yaml](profiles/profile.yaml) is an annotated reference listing every option with its default. Any key not specified takes its default value.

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
| `464xlat` | IPv6-only with 464XLAT. For a mobile ISP, combine it with an upstream config with a /64 `ipv6.prefix` and `ipv6.ra_slaac` enabled |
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

### `methods`

Listing a method enables it, and its value holds the method's options. Leave the value empty (e.g. `cgnat:`) to use the defaults. At least one method is required. Valid combinations are:
- at most one of `mapt`, `mape`, `lw4o6`
- at most one of `native`, `cgnat`
- `dslite` and `464xlat` may be combined with anything

Methods with no options (`dslite`, `464xlat`) take their addresses from the upstream config.

| Method | Key | Default | Description |
| -- | -- | -- | -- |
| `native` | `mask` | length of `ipv4.prefix` (IPoE), `32` (PPPoE) | Native dual-stack IPv4: the client is given the next free address from the upstream `ipv4.prefix`, with this subnet mask. Must fit within `ipv4.prefix`. With PPPoE, IPCP always assigns a /32, so only `32` is allowed. |
| `native` | `fargw` | | 'Far' gateway address, outside the client's subnet (configured as a /32). Must not be within `ipv4.prefix` or `ipv4.cgnat`, except their gateway address. If not set, the gateway is the gateway of `ipv4.prefix` (with PPPoE, as the PPP peer address), which must be within the client's subnet for IPoE, so a `mask` that excludes it requires `fargw`. |
| `cgnat` | `mask` | length of `ipv4.cgnat` (IPoE), `32` (PPPoE) | Carrier-grade NAT: the client is given the next free address from the upstream `ipv4.cgnat`, as for `native`, but there is no `fargw`, so for IPoE the subnet must contain the gateway of `ipv4.cgnat`. |
| `mapt`, `mape`, `lw4o6` | `reuse` | `8` | Re-use ratio (subscribers per IPv4 address) for address+port mapped types, which sets the PSID length (log2 of `reuse`). Must be a power of two. |
| `mapt`, `mape`, `lw4o6` | `mapinv` | `1024` | Number of invalid / unallocated ports (e.g. `1024` excludes ports 0-1023), which sets the PSID offset (16 - log2 of `mapinv`). Must be a power of two, and at least `reuse`. |
| `lw4o6` | `psid` | `0` | Port set ID given to the client. Must be less than `reuse`. |

For MAP-E and MAP-T, the MAP rule's IPv4 prefix is the single shared address allocated from `ipv4.prefix`, so the EA bits are just the PSID. These are the last PSID-length bits of the upstream `ipv6.prefix`, and the MAP rule IPv6 prefix is `ipv6.prefix` shortened by the PSID length. To test a different PSID, change the delegated prefix in the upstream config.

MAP-T, MAP-E and lw4o6 are not yet implemented: their profiles are parsed and validated, but nothing is set up for them yet.

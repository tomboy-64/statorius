# Statorius - a swiss-army-knife for network probing

A desktop tool (Rust, egui) for probing and inspecting networks. Windows and Linux, on x86-64 and ARM64.

## Features

**Ping**
- ICMP echo (configurable payload size), TCP SYN-style connect probes, UDP null probes, HTTP requests and DNS queries, per target and port. One target can run pingers of every kind side by side; the list shows protocol and port.
- Every failure shows its reason: timeout, TCP RST, ICMP unreachable / admin-prohibited / TTL exceeded (with the sending router), UDP port unreachable. A UDP probe that gets no answer is shown as "no reply" (open or filtered), not as a failure.
- HTTP shows the status code next to the time. Any code is an answer; only getting none is a failure. Path and port are configurable, and for an IP target the `Host` name too (a hostname target uses its own). Redirects are not followed.
- HTTPS with the SSL button: the certificate is checked for validity period, host name, trusted issuer and outdated algorithms. Certificate problems are shown in yellow and don't stop the request; only a missing status code is an error (red). TLS 1.2 and 1.3.
- Every HTTP pinger keeps a history of the status codes and, separately, of the certificates, showing when they changed.
- DNS shows the response code and the returned records next to the time. Any DNS response is an answer (also NXDOMAIN or REFUSED); only getting none is a failure. Name, record type, port and UDP/TCP are configurable. Several different answers to one query are all shown, and a history per server lists every different answer and when it changed.
- Targets can be literal IPs (link-local IPv6 with its interface: `fe80::1%eth0` or `fe80::1%3`), CIDR ranges (swept, up to 512 hosts) or hostnames (resolved once, short ones with the system's search domains; TCP/UDP/HTTP/DNS probe a single address, ICMP every resolved address). Optional ping count; target lists save to and load from `.ips` files in the config directory (`%APPDATA%\Statorius` or `~/.config/statorius`), which can also contain ranges. All pings can be stopped, resumed or deleted at once.

**L2 Ping** (needs Npcap on Windows, libpcap on Linux, and elevation for the helper process if the system asks for it)
- ICMP echo, ICMP timestamp (IPv4 only) and ARP/NDP pings sent as hand-built Ethernet frames, with optional 802.1Q VLAN tag and selectable source IP.
- The MAC address of each target, or of the gateway to it. A change is highlighted, and "History" lists the earlier addresses with times until the ping is deleted or the program ends.
- Duplicate-address check for the chosen source IP (RFC 5227 ARP probe, IPv6 DAD). Nothing is sent while another device uses it.

**L2 mode** - the switch at the top right. Ticked, the helper for L2 pings and the DHCP capture starts when you first use one of them, with a single request for administrator rights if the system needs one. A declined request or a helper that stopped is never retried by itself: L2 mode is then off until you tick it again. Unticked, Statorius never asks. It is ticked at every start of the program.

**DHCP** - passive capture of DHCPv4 and DHCPv6 exchanges (needs L2 mode) with decoded options and per-field explanations; DHCPv6 shows the DUIDs and the addresses and prefixes handed out. Times are local times.

**DNS** - system DNS server discovery with per-server checks, link-local servers (`fe80::1%eth0`), manual server lists (`.dns` files, also in the config directory) and a dig-like query panel (record type, TCP/UDP, RD/CD/DO bits, trace).

**MTU** - finds the largest packet that reaches a target unfragmented (path MTU) and the matching MSS, one scan per click and without administrator rights. It also works where the ICMP messages about packets that are too big are blocked: a size counts as too big if it stays unanswered several times while small packets pass, and with packet loss it is tried more often. Pings and TCP segments show the way to the target; a TCP port whose service sends enough, such as HTTPS, shows the way back (Linux only). The scan names the hop where the limit is, warns about black holes and an MSS that doesn't fit, says so if lost packets or a silent target leave the result open, and logs every step; the report can be copied.

**Interfaces** - network adapters with status, MTU, addresses, gateways and flags.

**About** - version, license, and the graphics backend in use (Vulkan, then OpenGL, then others, software rendering last) with a switch; backends the machine cannot offer are greyed out with the missing library or driver named. `WGPU_BACKEND` overrides the setting. If the window cannot be created on the selected backend the app relaunches on the next one; if none works it shows an error dialog and writes `startup-error.log` to the config directory (`%APPDATA%\Statorius` or `~/.config/statorius`).

## Planned features

- ICMP Address Mask (type 17), traceroute, ICMP Timestamp outside L2 mode
- True half-open TCP SYN probes, TCP ACK probes
- IP protocol ping
- TCP idle/zombie ping

## Packages and platforms

Every release has these for x86-64 (`amd64`) and ARM64:

| System | Package |
|---|---|
| Debian 13, Ubuntu 24.04 and newer | `.deb` |
| Arch Linux | `PKGBUILD`, builds the release from source with `makepkg` |
| Windows 10 and newer | `.exe` installer, or `.msi` |
| Other Linux distributions with glibc 2.39 or newer | the plain program `statorius-linux-<amd64\|arm64>` |

The plain program is there for Windows, too. Older systems need a [build from source](#building). L2 Ping and DHCP also need libpcap on Linux and [Npcap](https://npcap.com) on Windows.

For every version, the release workflow checks the dependencies for known security advisories ([RustSec](https://rustsec.org)). A full release isn't published if this check finds a vulnerability.

## Building

```bash
git lfs pull          # ico/*.png are tracked with Git LFS and read by build.rs
cargo build --release
```

Npcap (`wpcap.dll`) and libpcap are loaded at runtime (see `src/pcap.rs`), so neither a Npcap SDK nor libpcap development files are needed to build, and the executable starts without them. Without the library only the L2 features (L2 Ping, DHCP) are unavailable.

Tests: `cargo test` (CI runs them on Linux and Windows, on x86-64 and ARM64, for every `v*` tag; tests needing raw-socket privileges or a virtual network skip themselves without root).

Debian/Ubuntu package (version, description and recommended packages come from `[package.metadata.deb]` in `Cargo.toml`):

```bash
cargo install cargo-deb
cargo build --release
cargo deb --no-build   # -> target/debian/statorius_<version>-1_<amd64|arm64>.deb
```

Arch Linux: `arch/PKGBUILD` builds the newest commit with `makepkg`; the `PKGBUILD` of a release builds exactly that release's commit.

The release workflow also makes two Windows installers, an `.msi` and an `.exe` that shows the license and installs the same `.msi`.

Cross-compiling for Windows from Linux: see [cross_compile_for_windows.md](cross_compile_for_windows.md).

## Security

L2 mode starts the program's own file a second time with elevated privileges; on Linux, that process keeps only the right to raw network access (`CAP_NET_RAW`) and otherwise runs as you. If you use the standalone binary instead of a package or the installer, put it where changing it needs administrator rights, for example `/usr/local/bin` or `C:\Program Files`, and not in the Downloads folder. Otherwise another program could replace it before you confirm the prompt.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

AGPL-3.0-only, see [LICENSE](LICENSE).

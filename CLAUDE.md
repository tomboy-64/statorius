# Statorius - overview for working on this repo

Desktop network-probing tool (Rust, egui/eframe with the wgpu renderer, tokio). Windows and Linux. User-facing features are in `README.md`, release history in `CHANGELOG.md`.

## Commands

```bash
cargo build --release
cargo test                      # unit tests; tests needing raw sockets skip themselves without privileges
cargo clippy --all-targets      # must not warn, on Linux and for Windows; the release workflow checks it
cargo fmt                       # settings in rustfmt.toml; the release workflow checks it
cargo deb --no-build            # .deb from [package.metadata.deb] in Cargo.toml (needs cargo-deb + a release build)
cargo build --target x86_64-pc-windows-gnu --release   # see cross_compile_for_windows.md
```

- Needs a recent stable Rust: edition 2024, and `Cargo.toml` uses multi-line inline tables (cargo 1.91 rejects it, 1.97 works).
- `ico/*.png` are Git LFS files and `build.rs` reads `ico/statorius-master.png`. Without `git lfs pull` (LFS pointer files) the build script panics; in a scratch environment replace the master PNG with any 750x750 PNG.
- CI: `.github/workflows/release.yml` runs only for `v*` tags: it checks version consistency, runs `cargo test` on Linux and Windows, each on x86-64 and ARM64 (tests that may skip themselves elsewhere fail there if `net::on_windows_runner()`) and builds the binaries. Once all of them are done, the `package` stage makes the packages from them without compiling again: the `.deb`, the MSI (WiX, `wix/main.wxs`), the `.exe` installer around the MSI (Inno Setup, `wix/setup.iss`) and the `PKGBUILD` pinned to the tagged commit. Only a version without a pre-release suffix (`-pre1`, `-rc1`) gets a GitHub release. The `lint` job (formatting, Clippy on Linux and Windows, `cargo audit`) only holds up that GitHub release: if it fails, a full version isn't published, but its packages are still made. For pre-releases it is just a hint. The workflow's actions are pinned to commits, with the version in a comment; Dependabot updates both, and once a month the compatible versions in `Cargo.lock`. `arch/PKGBUILD` is for Arch.

## Process model

One binary, two modes. The GUI is unprivileged. `statorius --l2-helper <endpoint>` (see `main.rs`, `net/l2_helper.rs`) is the same executable re-launched elevated (UAC on Windows, `pkexec` on Linux); it is the only code that touches raw frames. GUI and helper talk over a local socket/named pipe with newline-delimited JSON (`net/l2_ipc.rs`). The helper only works for the GUI that started it (checked by user on Linux, by process on Windows) and refuses requests over 64 KiB. What it may do is described in `SECURITY.md`; keep that in sync.

Async pattern used everywhere: the UI sends commands over an `mpsc` channel to a tokio task; the task writes results into a shared state (`Arc<Mutex<..>>`); the UI reads a snapshot every frame. Examples: `state::SharedState` + `net::ping_worker`, `net::l2_manager`, `net::dns`, `net::dhcp_state`.

## Module map

- `main.rs` - wires channels/tasks, window options, graphics setup, `run_native`; on failure hands over to `startup_failure`.
- `app/` - UI. `mod.rs` (app struct, tab bar) and one file per tab: `ping_tab`, `l2_tab`, `dhcp_tab`, `dns_tab`, `mtu_tab`, `interfaces_tab`, `about_tab`; `widgets.rs` shared indicators, `l2_mode.rs` the L2 mode switch and what the tabs ask of it. `ping_tab/` has the parts of the Ping tab: `form` (checks itself and says what to start, without the UI), `target` (addresses, ranges and hostnames in the target box), `target_list` (`.ips` files) and `table` (the list and the history windows). `list_files.rs` saves and opens lists, with the rows that ask for the name (`ListDialog`). Each tab's file has a struct with that tab's state and its `ui` method, which gets what it needs of another tab as an argument (`&L2Mode`, `&DnsTab`, the DNS servers to ask). `Workers` holds all channels and shared states, set up in `main.rs`.
- `state.rs` - ping state: a pinger is identified by `PingKey` (address, interface scope for link-local IPv6, protocol, port; ICMP port 0; for HTTP also TLS, `Host` name and path, for DNS the query), so ICMP/TCP/UDP/HTTP/DNS pingers per address coexist. `PingResult`: `Success`, `HttpStatus` (any status code, also a success), `Dns` (every different answer to one query, also a success), `Timeout`, `Silent` (UDP no reply = open or filtered, not a failure), `Rejected{short,detail}` (RST, ICMP unreachable, ...), `Error`.
- `net/backend.rs` - `PingBackend` trait with ICMP (`net/echo_socket.rs` on Linux where unprivileged ICMP sockets are allowed, else `net/raw_echo.rs`, which opens and decodes with surge-ping; ICMP error replies are classified, not counted as success), TCP (kernel `connect()`, zero linger, so RST on close) and UDP null-probe backends. `net/mod.rs` - the ping worker and per-pinger loops.
- `net/http_ping.rs` - HTTP ping backend (`GET` over `TcpStream` or TLS, no HTTP crate), `HttpRequest` (validated `Host` name + path) and URL splitting for the target box.
- `net/tls.rs` - TLS for the HTTP ping (rustls with `ring`): the handshake accepts every certificate and records it, `CertReport` holds the verdict (dates, name, trust via the OS store, weak algorithms). A certificate problem is a warning (amber), never a failed attempt. Reaches the state through `PingBackend::take_certificate`, not through `PingResult`.
- `net/history.rs` - generic bounded `History<O>` (timeline of merged equal outcomes plus the different outcomes) and `HttpHistory` (status codes and certificates separately).
- `net/dns_ping.rs` - DNS ping backend (any DNS response is a success; keeps listening briefly for further responses; equal ones, in whatever record order, are one answer) and `DnsPingQuery`; messages are built and decoded by `net/dns_query.rs`. `net/dns_history.rs` - the outcomes a DNS pinger's `History` keeps.
- `net/l2*.rs` - L2 mode: `l2.rs` readiness probe, `l2_manager.rs` (GUI side), `l2_helper.rs`, `l2_engine.rs` (job engine: ARP/NDP ping, ICMP echo, ICMP timestamp (IPv4 only), duplicate check), `l2_frame.rs` (Ethernet/VLAN/IP/ICMP/UDP build+parse), `l2_pinger.rs` (L2 target list; each entry keeps a `History` of the MAC addresses it was reached at, the gateway's for targets in other networks), `windows_elevate.rs`, `privileges.rs` (Linux helper: drops root, keeps `CAP_NET_RAW`). Only the manager's `L2Status::Standby` allows starting the helper, and only the checkbox leads back there: at most one elevation prompt per switching on. `L2Command`s are sent for clicks only, never from a timer, a pinger or while drawing. On Windows the GUI must not open or list Npcap devices (that can show Npcap's own UAC prompt).
- `net/mtu/` - the MTU tab's scan. `mod.rs` has the state (`Scan`, written by `mtu_worker`, read by the UI) and what follows from it, `scanner.rs` the search, which only knows the `Prober` trait of `prober.rs` and is tested with simulated paths, `linux.rs` and `windows.rs` the probes, `messages.rs` the explanations. TCP probes on Linux need `IP_PMTUDISC_DO`: with `IP_PMTUDISC_PROBE` the segments may be fragmented. A reply to a ping may come back in fragments, so pings only show the way out.
- `net/interfaces.rs` - the network interfaces of this computer and which one is the default, from `netdev`. Its `gateway` feature is off, as that asks the network for the gateways.
- `net/gateway.rs` - IPv4 and IPv6 default gateway of an interface from the routing table, for L2 mode and the Interfaces tab.
- `net/dhcp*.rs` - passive DHCP sniffer (runs in the helper, captures DHCPv4 and DHCPv6), decoders (`dhcp.rs` for v4 and the shared `DhcpMessageWire`, `dhcpv6.rs` for v6 incl. relay unwrapping), state grouped by `(version, xid)`; option names/formats come from `dhcp_options.json` and `dhcpv6_options.json` (embedded).
- `net/scope.rs` - IPv6 zones for link-local ping targets (`fe80::1%eth0`): parsing/printing; the interface index travels in `PingKey::scope`, `PingRequest::scope` and into the socket address (`socket_addr` in `net/backend.rs`, `Pinger::scope_id` for ICMP).
- `net/dns.rs` (system DNS discovery, resolution), `net/dns_server.rs` (server address with the interface of a link-local one, also for hickory-resolver), `net/dns_query.rs` (dig-like queries, hickory-resolver).
- `pcap.rs` - own minimal libpcap/Npcap binding, loaded at runtime with `libloading` (no `pcap` crate, no SDK, no link-time dependency). The Npcap driver itself must be installed for L2 and DHCP. On Linux `next_packet` waits with `poll` on a non-blocking handle, because libpcap's own read timeout never ends a read while no packet arrives.
- `graphics.rs` - backend choice (Auto/Vulkan/OpenGL/DX12) persisted in `<config dir>/graphics-backend`, adapter selector, About-tab panel (greys out unavailable backends, names the missing library), automatic relaunch on the next backend (`STATORIUS_FALLBACK` env marker), library probes. `startup_failure.rs` - log + dialog + stderr when the window can't be created.

## Runtime-loaded libraries

wgpu/winit/pcap open their libraries at runtime, so package dependency detection (`$auto`) can't see them. The `.deb` metadata and `arch/PKGBUILD` list them by hand: X11 libs + xkbcommon-x11 are mandatory (checked by hiding them: startup fails), Vulkan or EGL one of two, Wayland/libpcap/pkexec optional. Keep these in sync when a dependency changes.

## Conventions

- Comments and docs describe the current behavior, never what changed or used to be. Changes are recorded only in `CHANGELOG.md` (one section per version).
- `Cargo.toml` `version` is authoritative; `.githooks/pre-commit` syncs `arch/PKGBUILD` (without the hyphen of a pre-release: `0.9.0-pre1` -> `0.9.0pre1`; enable with `git config core.hooksPath .githooks`). The deb takes its version from `Cargo.toml`.
- Prefer std and existing dependencies over new crates.
- Windows-only code is `cfg(windows)`-gated and cannot be compiled on Linux without the Windows std; check such code by reading it against the `windows-sys` API.
- Release builds on Windows have no console (`windows_subsystem`); anything that must reach the user goes through the UI or `startup_failure`.
- Handing results back: only the changed files, or a complete archive named `*.tar.gz` (never `_tar.gz`).

## Testing notes

- Unit tests cover the ping backends (loopback sockets), the ping worker, pinger identity, the pcap binding (loopback capture/injection, skipped without privileges), L2 packets and the DHCP decoders, the GUI side of the helper connection (against a fake helper), DNS queries and traces (local servers), the logic behind the tabs (`app::test_support::test_app` builds the app without a window), graphics selection/fallback logic and the startup report. The tabs are drawn without a window and used with simulated clicks and keys (`app::test_support::Screen`); how they look isn't tested.
- `net::l2_engine::veth_tests` run the L2 jobs end to end over a veth pair: IPv4 against a kernel in a network namespace, IPv6 against a strict host simulated by the test. They need Linux, root, libpcap and `ip`. Tests that lack their requirements skip themselves and still count as passed.
- GUI behavior was checked headless: Xvfb plus Mesa software rendering, with single libraries hidden to see which are mandatory.
- Not verified on real hardware: the Windows paths (Npcap loading, `MessageBoxW`, DX12), a Wayland session, and the fallback relaunch after a late graphics failure. The development sandbox kernel has no IPv6, so IPv6 behavior (scoped link-local ping, DHCPv6 on a live link) is covered by unit tests and a loopback test that skips itself without `::1`, not by runs.
- The MTU scan was run on Linux through network namespaces with routers in between (black holes, loss, one-way limits, wrong ICMP messages) and over IPv6 in a VM. On Windows only its pings were run, in Wine, which has no `SIO_TCP_INFO`; the TCP probes and the ICMPv6 ones have never run there.
- L2 mode and DHCP capture pick the interface by its IPv4 address (`net/l2_engine.rs` `open_capture`), so an IPv6-only interface can't use them.
- Platform quirks the tests account for: on Windows a closed loopback TCP port may end as a timeout instead of "refused", and UDP port-unreachable surfaces as `ConnectionReset`.

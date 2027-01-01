# Changelog

## 0.9.1

- Windows: short hostnames are completed with the system's search domains, including the ones that come from the router. Before, `nas` was only looked up as `nas`.
- Linux: if the name of the computer itself contains a domain, that domain no longer comes before the search list of `resolv.conf`. Before, a short name could lead to the wrong host.
- Windows: a UDP ping that gets a reply of more than 512 bytes is a success instead of an error.
- A name that isn't found is no longer looked up twice if the search list is only `.`.

## 0.9.1-rc3

- Release workflow: all Linux jobs, including the tests and lints, run on Ubuntu 24.04 instead of the newest Ubuntu.
- Fixed a Clippy warning of Rust 1.101 in the code for Windows.

## 0.9.1-rc2

- MTU tab: a target that stops answering during a scan, for example because it limits connections, is no longer taken for a black hole.
- MTU tab: ambiguous results come with a comment that says what was seen and what to do: packet loss during a step, a target that stopped answering, or silence on a path that also loses small packets. The result then shows the range that is left, also for the way back.
- MTU tab: with TCP alone, a limit that a router reports is exact instead of a range, and paths below 1280 bytes are measured, too. If several routers report a limit, the narrowest counts.
- MTU tab: with a "Largest size" below 1280 bytes, the scale and the messages use that size.
- MTU tab: the HTTP request to an IPv6 address has a valid `Host` header.
- Ping tab: single addresses in an `.ips` list are accepted also if its ranges already have 512 addresses together.

## 0.9.1-rc1

- Ping tab: buttons to stop, resume and delete all pings at once. Deleting asks first.
- Ping tab: `.ips` lists can contain ranges such as `192.168.1.0/24`, like the target field, up to 512 addresses per list.
- L2 Ping tab: if another device uses the source IP, the list says "source IP in use" and "not sent" instead of "error" and "no response". The tooltip names the MAC address of that device.
- DHCP tab: times are local times with their difference to UTC, and the list can be cleared.
- DNS tab: a running query or `+trace` can be stopped.
- Interfaces tab: shows the MTU, and whether an interface is up and has a link.
- Ping tab: port 0 is refused, as in the MTU tab.
- MTU tab: a scan of this computer itself (`127.0.0.1`) says that nothing is narrower, instead of "65535 or more" and a path MTU supposedly learned earlier.
- MTU tab: if the scan ended at the "Largest size" that was entered, the message says so. Without a TCP port, it gave the missing port as the reason.
- MTU tab: round trips below 0.1 ms are shown in µs instead of as "0.0 ms", a failed lookup names the host only once, and the lines for TCP also say so if TCP is unticked.
- The DNS tab mentions that the checked servers are used for the MTU tab, too.

## 0.9.1-pre4

- No changes to the program itself since 0.9.1-pre2. 0.9.1-pre3 was only a test of the release workflow and isn't part of this version.
- The release workflow publishes a full version only if the checks of formatting, lints and security advisories pass. The packages are made in any case, and nothing changes for `-pre` and `-rc` versions.
- The Linux packages for x86-64 are built on Ubuntu 24.04, like those for ARM64, so they also run there and on Debian 13 instead of only on newer systems.
- The README lists the packages and the systems they are for.

## 0.9.1-pre2

- No intended changes to what the program does. The code of each tab is separate from the others now, and the Ping tab is split into smaller parts.
- All dependencies are updated, which closes the known security advisories for the old versions.
- The release workflow also runs Clippy and checks the dependencies for security advisories. Neither holds up a release.

## 0.9.1-pre1

- New MTU tab: finds the largest packet that reaches a target without being fragmented, and the matching MSS. One scan per click, without administrator rights.
- It also works where the ICMP messages about packets that are too big are blocked, and tells packet loss and congestion apart from a size limit.
- Pings and TCP segments measure the way to the target. With a TCP port whose service sends enough, such as HTTPS, the way back is measured too (Linux only).
- The tab shows every step while it scans, names the hop where the limit is, and explains what it found, for example black holes, routers that state a wrong MTU, or an MSS that doesn't fit the path. The report can be copied as text.

## 0.9.0

- No changes to the program itself since 0.9.0-rc18.

## 0.9.0-rc18

- No changes to the program itself since 0.9.0-rc17.
- ARM64 packages for Linux and Windows. On Windows, the L2 features need Npcap there, too.
- Windows: an `.exe` installer in addition to the `.msi`. Both install the same thing, so either one updates an installation made with the other.
- Arch package: the `PKGBUILD` of a release builds exactly the commit of that release, and its version contains it, for example `0.9.0rc18.r0.g1a2b3c4`. It allows ARM64 as well.
- The plain executables have their platform in the name, for example `statorius-linux-arm64`.

## 0.9.0-rc17

- Windows: listing the network interfaces no longer asks the gateway for its MAC address each time, which happened every second while the Interfaces tab was open. Adapters without a MAC address, such as those of some VPNs, say so instead of showing zeros.
- L2 Ping: an IPv6 device that answers without stating its MAC address is recognised by the sender of its packet for every method and for the check of the source IP. Before, this only worked for NDP pings.
- The code for L2 pings exists once instead of once per method, and unused code is gone.

## 0.9.0-rc16

- Interfaces tab on Linux: listing the interfaces no longer sends packets. Before, one went to 1.1.1.1 at the start and every second while the tab was open. Type and speed are also shown without an internet connection, and further addresses with a label such as `eth0:1` are listed with their interface.
- Graphics: "Auto" prefers a graphics card on OpenGL over software rendering on Vulkan. Before, a computer whose card has no Vulkan driver could end up drawing on the processor.
- Graphics: if the setting can't be saved, it stays as it was. Before, the new one looked chosen and a restart was offered, which didn't apply it.
- If the window can't be opened, the message says so when `WGPU_BACKEND` is set, or when there is no graphical session. Before, it only talked about missing libraries.
- Linux desktops can match the window to its menu entry, for its name and icon.
- Windows: the Start menu entry has a proper description.

## 0.9.0-rc15

- L2 Ping: the list shows the MAC address of each target, or of the gateway if the target is in another network. A change is highlighted, and "History" lists the earlier addresses with times until the ping is deleted or the program ends.
- L2 Ping: a target that moves to another device is noticed within about 30 seconds even if the old device still answers. Before, the pings kept going to the old one.
- L2 Ping: the light next to the source IP is checked again when L2 mode moves to another network. Before, it stayed green although the address was in use there.
- The mouse wheel scrolls a list from anywhere next to it, too. Before, it did nothing to the right of the columns.
- The window starts larger, so that all columns and buttons of the lists fit, and has a minimum size. Before, a narrow window hid buttons such as "Ping" and "Add".

## 0.9.0-rc14

- Ping: ICMP pings with different payload sizes to the same target each have their own row, and the row says the size unless it is the default. Before, a new size kept the old times, so a target could show a green average although every large ping timed out.
- L2 mode keeps working when its network interface disappears and comes back, for example with a dock or a USB adapter, and when another interface becomes the default one, within about 5 seconds and without another request for administrator rights. Before, every L2 ping failed and the DHCP capture stayed off until L2 mode was unticked and ticked again.
- Large TCP sweeps no longer run out of open files. Before, from about 1000 silent targets on, hosts that answer could show "error", and the list of DNS servers was empty for a while.
- Input fields keep the keyboard when a line appears above them: on the L2 Ping tab while L2 mode starts, for the name on the DNS tab, and for the file name when a list is saved or opened. Before, the rest of what was typed got lost.
- Ping: without a network, ICMP pings say "network unreachable" like the other methods. Before, they only said "error".
- Ping: opening a list looks up 16 hostnames at the same time. Before, it was one after the other, about 15 seconds for 60 names.

## 0.9.0-rc13

- L2 Ping: the same source and target can be pinged in several VLANs and with several methods side by side. Before, the new ping replaced the row without a word and kept its old times, so a VLAN without any answer could show a green average.
- DNS tab: results say which name and type they answer, and make room as soon as something else is asked. Before, old results stayed below an error or a running trace, and unticking "+trace" hid the trace's result.
- DNS tab: if no server answers a trace, the reasons for IPv4 and IPv6 are both given. Before, a computer without IPv6 only got to see the IPv6 error.
- Names in the hosts file, such as `localhost`, can be pinged without a DNS server. Before, this failed with "No DNS servers selected".
- Ping: a long URL no longer pushes "History" out of the window. The lists on the Ping and L2 Ping tabs can be scrolled sideways.
- After Enter, the input field keeps the keyboard, so a typo can be corrected right away. The fields for saving and opening lists take the keyboard when they open.
- Ping: while a hostname is being looked up, other targets can be entered. Before, a DNS server that didn't answer locked the field for up to 15 seconds.
- Clearer messages: adding a DNS server without an address, a TCP ping without a port, and several targets that aren't all IP addresses. Errors go away once what they are about is changed.

## 0.9.0-rc12

- L2 Ping: this computer's own address as source IP is no longer taken for a duplicate, which also kept the ping from being sent. The computer answers for its own address, for example when the router asks for it, or at a second interface in the same network, and that counted as another device. If another device has the address, it is still a duplicate.
- Ping: for HTTP, "SSL" is struck out while it is off.

## 0.9.0-rc11

- Ping: Enter starts the ping from every input field: port, count, payload size, path, host, and the name for DNS. Before, only the target field did that.
- Ping: without a target, "Ping" and Enter say that one is missing. Before, nothing happened.

## 0.9.0-rc10

- L2 Ping: Enter in one of the input fields does the same as "Add", as on the Ping and DNS tabs. Before, nothing happened: the ping didn't appear in the list, and no message said why.

## 0.9.0-rc9

- Without a usable network interface, L2 mode says so at once. Before, it asked for administrator rights first and then failed.
- Linux: closing the window while the password prompt is open closes the prompt too.
- Windows: if Npcap refuses access although its settings say that everyone has it, the tabs and the tooltip of "L2 mode" announce that the next try asks for administrator rights. Before, the tooltip still said that it needs none.

## 0.9.0-rc8

- L2 mode asks for administrator rights only when you start an L2 ping or the DHCP capture, and only if the system requires them. One request covers both. If it is declined or the helper stops, L2 mode is off, and there is no other request until you tick "L2 mode" again.
- Unticking "L2 mode" also rules out any request. It is ticked when the program starts.
- The L2 Ping and DHCP tabs can always be opened, so earlier results stay visible while L2 mode is off.
- Windows: with Npcap restricted to administrators, starting Statorius no longer opens a network adapter, which could show a request of Npcap's own in addition to the one for L2 mode.
- Linux: the L2 helper gives up root's rights and keeps only raw network access (`CAP_NET_RAW`). The hint no longer says that it needs `CAP_NET_ADMIN`.

## 0.9.0-rc7

- The L2 helper only works for the program that started it. Before, it didn't check whose socket or pipe it connected to: if the program ended while the password prompt was open, another user of the computer could have taken its place and sent L2 pings through the helper.
- The L2 helper ends the connection if a request is longer than 64 KiB. Before, a request without an end could use up the memory.
- Windows: Npcap is only loaded from the system directory. Before, if it wasn't in its usual place, Windows also searched the program's own folder and `PATH`, so another program could have put a `wpcap.dll` there that then ran as administrator.
- `SECURITY.md` says how to report a vulnerability and what runs with elevated privileges. The README says where to put the standalone binary.
- The release workflow uses fixed versions of its actions and only gives write access to the job that creates the release.

## 0.9.0-rc6

- Hostnames with an underscore such as `my_nas` can be pinged. Before, they were refused with "Label contains invalid characters".
- The hosts file really comes before DNS: if it has the name, only its addresses are used. Before, a short name completed with a search domain could be found in DNS first, and an entry with only an IPv4 address also got the IPv6 address from DNS.
- If a hostname can't be resolved, the reason is about the name that was entered. Before, "the name does not exist" could be about the name completed with a search domain, although the entered one has no address or its DNS server failed.
- If no DNS server answers, a hostname lookup gives up after about 15 seconds. Before, it took that long again for each search domain.
- DHCPv6 option 39 (Client FQDN) shows partial names such as `laptop`. Before, they were shown as hex.
- The L2 helper ends at once with any number of waiting pings and checks. Before, with more than about 65 of them, it first sent the ones above that.
- L2 tab: the light beside the source IP is checked again after L2 mode was switched off and on. Before, it kept showing the old result.

## 0.9.0-rc5

- Arch package: it builds with makepkg's default settings again, with link-time optimisation left on. Since 0.9.0-pre3, linking failed with undefined `ring` symbols.
- About tab: says that significant parts of the code stem from Claude.

## 0.9.0-rc4

- Hostnames that are completed with search domains: all addresses come from the same name. Since 0.9.0-pre11, a name with only an IPv4 or only an IPv6 address could also get the address of another host, if a search domain has a wildcard entry.
- The L2 helper ends at once when L2 mode is switched off or the program is closed. Before, it first sent all the pings and checks that were waiting, which could take many seconds.
- ICMP pings to multicast groups such as `224.0.0.1` or `ff02::1%eth0` succeed if any member answers. Before, they always timed out. On Linux, this computer's own answer doesn't count.
- A URL like `http://[::1]8080/`, with the colon missing before the port, is an error. Before, port 80 was pinged.
- DHCP options 137, 147 and 213 are shown as the domain names they are, and option 143 as a list of URIs. Before, there were control characters in between.

## 0.9.0-rc3

- No changes to the program itself since 0.9.0-rc2.
- Two DNS tests no longer fail by chance if the system gives them a port number that is only free for UDP or only for TCP. This stopped the release workflow on Windows, which reserves some ranges.

## 0.9.0-rc2

- ICMP pings on Linux: if a pinger is stopped and started again while its first ping is on its way, a late reply no longer counts for the new ping. Since 0.9.0-pre10, this could show a time that was too short.
- Ping tab: a failed hostname lookup names the actual reason if the lookup fails for IPv4 and there is just no IPv6 address, or the other way round. Before, it could say that the name has no address.
- Arch package: pacman takes a final version for newer than its release candidates. The version is now for example `0.9.0rc2.r0.g1a2b3c4`, which pacman takes for older than an installed `0.9.0.rc1.r0…` or `0.9.0.pre12.r0…`, so replacing one of these is reported as a downgrade once.
- The release workflow also runs the tests of raw ICMP sockets and of the L2 helper as root on Linux. Before, those that need root were skipped there.

## 0.9.0-rc1

- No changes to the program itself since 0.9.0-pre12.
- The release workflow also tests on Windows that ICMP pings with small and large payloads are answered, and that the Interfaces tab shows the gateways Windows reports. Tests that need raw ICMP sockets fail there instead of being skipped if there are none.

## 0.9.0-pre12

- L2 mode notices within seconds when only the gateway changes. Before, only new addresses of the interface were noticed.
- L2 mode and the Interfaces tab read the IPv4 gateway from the routing table, so it is found even if it has not answered yet, and a route to a single network is not taken for it.
- Interfaces tab: the IPv6 gateway is shown, too.

## 0.9.0-pre11

- Hostnames are looked up within two seconds of the first address if a DNS server never answers IPv6 (AAAA) queries. Before, this took 15 seconds.
- DNS tab: a stray packet no longer ends a query, a truncated answer is shown if the full one can't be fetched over TCP, and one that is cut inside a record is fetched over TCP. DNS pings do the latter, too.
- Ping tab: a failed hostname lookup says why, for example that no DNS server is selected.
- The limit of 512 hosts applies to all ranges entered together. Before, it applied to each of them.
- Opening a `.dns` file without any server address is an error and leaves the selection alone. Before, it unchecked all servers.
- ICMP pings over raw sockets (Windows, and Linux without unprivileged ICMP sockets) wait for the reply after a redirect. Before, they counted as failed.
- ICMP pings with a payload of more than about 2000 bytes should get their replies on Windows.
- L2 mode notices within seconds when the interface gets other addresses, for example in another network, and then uses the gateway there. Before, it kept the old ones until it was switched off and on.
- L2 mode on Linux finds the answer to a ping or duplicate check also if there was other traffic just before. Before, the answer of a virtual machine or container on the same computer could get lost.
- An L2 ping to a host that isn't there is a timeout, not an error, and a gateway that doesn't answer is named.
- "Since" in the L2 list counts from the last answer, as on the Ping tab. Before, a failed ping restarted it.
- Interfaces tab: the IPv4 gateway is shown, and a speed that Windows doesn't know is left out instead of shown as 18446.74Pbps.
- DHCP option 145 is shown as the list of algorithms it is.

## 0.9.0-pre10

- ICMP pings on Linux show "host unreachable", "TTL exceeded" and the like, with the router that said so. Before, they were shown as a timeout for users without raw socket rights, the usual case. Stopping and quickly restarting a pinger no longer fails with "Multiple identical request".
- L2 mode on Linux starts also if `TMPDIR` is set.
- L2 mode uses the mask given with a target: source and target in the same network reach each other directly, even if the interface itself is in another network, for example on a VLAN. Before, such pings went to the gateway.
- L2 mode accepts replies that carry a priority tag without a VLAN (802.1p).
- L2 mode: the light next to the source address says why a check failed, and the check is repeated. Before, it stayed at "checking".
- L2 pingers pause while L2 mode is off. Before, they counted failures.
- DHCP tab: only the last 2000 messages are kept, so a long capture no longer fills the memory.
- A DNS server that doesn't answer no longer holds up other lookups and queries.
- Short hostnames are completed with the system's search domains, so `nas` finds `nas.home.example`.
- DNS servers with a link-local address work with their interface (`fe80::1%eth0`), both from the system (Linux) and added by hand. Before, the interface was dropped.
- `+trace` tries the other servers of a zone if one refuses or its address can't be found, and also uses IPv6 addresses of servers.
- A system DNS server stays unchecked if it disappears for a while, for example during a reconnect.
- Saving a list asks before replacing an existing one, and refuses an empty list or filename.
- A target list opened while another one is loading is loaded after it. Before, the first one was dropped without a word.
- The first line of a list saved by Notepad with a byte order mark is no longer ignored.
- A pasted URL empties the Host field. Before, the old host was asked for.
- Packaging: the desktop entry is valid, and the `PKGBUILD` of a release builds that release. Before, it failed on the checksum and a missing file.

## 0.9.0-pre9

- Target lists (`.ips`) and DNS server lists (`.dns`) are saved in the config directory (`%APPDATA%\Statorius` or `~/.config/statorius`). Before, they were saved next to the program, which fails for an installed one. Lists that are already there are still found.
- The L2 helper process ends when its network interface disappears, and the DHCP tab shows why the capture stopped. Before, the helper used a full processor core and kept running even after L2 mode was switched off. The same load occurred if the DHCP capture couldn't start.
- The connection for the L2 helper is open before the helper starts, a DHCP message no longer cuts off a command that is just arriving, and no socket file stays behind in `/tmp`.
- L2 mode, IPv6: link-local addresses, all networks of the interface and targets behind a router can be reached. Before, only the network of the first address worked.
- L2 mode opens the selected interface even if another one has the same IPv4 address, and treats every target as local on a /0 network.
- L2 mode says so if the timeout isn't usable (1 to 60000 ms). Before, it silently used 1000 ms.
- The Round light of a stopped L2 pinger is off. Before, it kept its last color.
- Ping tab: hostnames are also looked up on the DNS servers added by hand, lookups and lists go on while another tab is open, and a failed lookup is shown even if the name was typed with spaces around it.
- An ICMP payload size that doesn't fit into a packet (more than 65507 bytes) is refused. Before, a huge number could end the program.
- DNS tab: names with umlauts and other non-ASCII letters are accepted, and `+trace` says that a name has no record of the type asked for instead of reporting a referral without NS records.

## 0.9.0-pre8

- DHCP tab: a long option value that exactly fills its last line is no longer followed by an empty one.
- New tests click through the whole UI without a window: all tabs, input fields, list files, history windows and the colors of the results. Others run L2 mode with a real helper process, the graphics fallback at startup, hostname lookups and the texts that explain failed pings.

## 0.9.0-pre7

- L2 mode asks for a device's MAC address again after a ping without an answer, so a replaced device or gateway with the same IP address is found on the next ping. Before, its pings failed until L2 mode was switched off and on.

## 0.9.0-pre6

- L2 mode shows round-trip times below a millisecond, as on most local networks. Before, they were cut to whole milliseconds and showed as 0.
- L2 mode accepts only VLANs from 1 to 4094 and says so for anything else. Before, a number above 4094 was sent with a wrong tag, and text was silently sent without one.

## 0.9.0-pre5

- Large sweeps and target lists start all their hosts. Before, a sweep of more than about 100 addresses lost the rest with "Failed to queue".
- If the system refuses the ICMP socket, only ICMP pings fail, with the reason in the list. Before, TCP, UDP, HTTP and DNS pings stopped working as well.
- L2 mode, IPv6: neighbor solicitations carry a valid checksum, and the duplicate check no longer sends an option that isn't allowed there. Before, receivers had to discard them, so IPv6 pings timed out and a duplicate address looked free.
- L2 mode, Linux: pings and duplicate checks end on time on a network without any traffic, and the elevated helper process ends when L2 mode is switched off. Before, both waited for another packet to arrive.
- Restarting an L2 pinger with another method, VLAN, timeout or prefix length shows the new settings in the list.
- L2 mode remembers MAC addresses separately for each VLAN.
- New tests for the ping worker, L2 packets, L2 mode end to end over a virtual network, the connection to the L2 helper, DHCPv4 decoding, DNS queries and traces, input fields and list files.

## 0.9.0-pre4

- The release workflow runs only for `v*` tags, no longer for branch pushes. Pre-release tags (`v0.9.0-pre4`, `v0.9.0-rc1`) are tested and built, with the packages available from the workflow run, but only final versions create a GitHub release.

## 0.9.0-pre3

- HTTPS for HTTP pings: an SSL button next to the port (default port then 443). A pasted `https://` URL switches it on. The same target with and without SSL is two pingers (`HTTP/80`, `HTTPS/443`).
- The server's certificate is checked on every attempt: validity period, whether it is for the requested host name or IP address, whether it leads to an authority the operating system trusts, and outdated signatures or keys. All problems are listed, not just the first; hovering shows the certificate.
- A certificate problem never stops the request. Colors: green for a status code with a good certificate, yellow for a status code with a certificate problem or one that expires soon (less than 14 days, or the last third of a short-lived one), red only if there is no status code, e.g. because the SSL connection failed.
- HTTP pingers keep a history like DNS pingers, with or without SSL: every different status code or failure, and a timeline of the changes. With SSL there is a separate one for the certificates, with a new entry when the certificate or the verdict on it changes.
- TLS 1.2 and 1.3 are supported. Revocation is not checked on Linux; on Windows only against what the system already knows.

## 0.9.0-pre2

- DNS pings in the Ping tab: each attempt sends one query to the target server and shows the response code next to the time (`12.3ms · NOERROR`) and the records it returned. Any DNS response counts as an answer, including NXDOMAIN, REFUSED and SERVFAIL; only getting none is a failure, shown as `none` with the reason (timeout, port unreachable, not DNS, ...).
- The name (default `example.com`), record type, port (default 53) and UDP or TCP are configurable. Different queries to the same server are separate pingers. A truncated UDP response is completed over TCP.
- If one query gets several answers that differ, all are shown and the row is marked (`2 different answers`). Responses that say the same, in whatever record order, are one answer; the tooltip tells how often it was received.
- Each DNS pinger keeps a history until it is deleted, opened with its History button: every different answer with its count, times and when it was last seen, and a timeline of the changes including outages. Record order and TTLs don't count as a change.
- The Proto column's tooltips no longer show a placeholder box instead of an arrow, which the font doesn't have.

## 0.9.0-pre1

- HTTP pings in the Ping tab: each attempt opens a new connection, sends a plain-text `GET` and shows the status code next to the time (`12.3ms · 200`). Any status code counts as an answer; only getting none is a failure, shown as `none` with the reason (timeout, refused, connection closed, not HTTP, ...). Redirects are shown, not followed. HTTPS is not supported yet.
- Port (default 80) and path (default `/`) are configurable. For a hostname target the `Host` header is that name; for an IP address or range a Host field sets it, and defaults to the address.
- A pasted `http://` URL is split into the target, port and path fields.
- Different host names or paths on the same address and port are separate pingers, and the list shows the URL of each.
- Pre-release versions work in the packaging: the release workflow gives the MSI a numeric version (`0.9.0.1`), marks the GitHub release as a pre-release, and `arch/PKGBUILD` uses `0.9.0pre1`. Installing the final version replaces the pre-release.

## 0.8.3

- Link-local IPv6 targets (`fe80::/10`, and the `ff01::`/`ff02::` multicast scopes) work in the Ping tab for ICMP, TCP and UDP: the interface is part of the target, `fe80::1%eth0` by name or `fe80::1%3` by index (the usual spelling on Windows). A link-local address without an interface is rejected with an explanation instead of failing in the socket layer, and a zone on any other address is rejected as well. The same address on two interfaces is two pingers; saved `.ips` lists keep the `%interface`.
- DHCP tab: DHCPv6 (UDP 546/547) is captured next to DHCPv4. SOLICIT/ADVERTISE/REQUEST/REPLY and the other message types are decoded, relay messages are unwrapped, and the client and server DUIDs and every address and prefix from IA_NA/IA_TA/IA_PD are shown. About 45 options have names, explanations and value decoders (`dhcpv6_options.json`); others show as hex. DHCPv4 and DHCPv6 exchanges are listed separately and labelled.
- Interfaces tab: an interface with an IPv4 *or* an IPv6 address opens automatically on first display (previously only one with both did).
- Tests for zone parsing, scoped pinger identity, the DHCPv6 decoder, the sniffer's frame decoding (including a real IPv6 loopback datagram through the capture filter) and DHCP transaction grouping. CI runs the sniffer tests with raw-socket privileges as well.
- `arch/PKGBUILD` is at 0.8.3.

## 0.8.2

- `.deb` package for Debian/Ubuntu, built by the release workflow with `cargo-deb` from `[package.metadata.deb]` in `Cargo.toml`. libpcap and pkexec are recommended packages, since only the L2 features need them. Includes the desktop entry and icons.
- The release workflow no longer installs the Npcap SDK or libpcap-dev.
- `windows-sys` is a Windows-only dependency (no unused-dependency warning on Linux).
- The release workflow runs the unit tests on Linux and Windows for every push; a release build requires them to pass. On Linux the pcap tests also run once with raw-socket privileges.
- The About tab scrolls as a whole.
- Graphics backends the machine cannot offer are greyed out in the About tab, with the missing library (Vulkan/EGL loader) or driver and the package to install.
- If the window cannot be created after a backend was selected (broken driver), the app relaunches on the next backend (Vulkan, OpenGL, DirectX 12); `WGPU_BACKEND` set by the user is never overridden. The About tab notes an automatic fallback.
- If the window cannot be created at all, the error is shown in a dialog (`MessageBoxW` on Windows, `zenity`/`kdialog` on Linux), printed to stderr and written to `startup-error.log` in the config directory, with the libraries to install. Release builds on Windows previously exited without any message.
- Tests for backend selection, saving the setting, the fallback decision, library probing and the error report.
- Dependencies for the GUI libraries that are loaded at runtime (checked by starting the app under Xvfb with single libraries removed): the `.deb` depends on the X11 and xkbcommon-x11 libraries plus Vulkan or EGL, and recommends the Wayland libraries, Mesa drivers, libpcap and pkexec; `arch/PKGBUILD` depends on the X11 libraries and lists the rest (and polkit) as optional.
- `arch/PKGBUILD` is at 0.8.2.

## 0.8.0

### Ping
- ICMP, TCP and UDP pingers coexist per target: a pinger is identified by address, protocol and port (ICMP has no port). Starting an identical combination restarts that pinger instead of replacing the others.
- The list has a Protocol column (`ICMP`, `TCP/443`, `UDP/53`); hovering it shows what is sent on the wire.
- Explicit failure reasons for all three protocols: TCP RST ("refused"), ICMP destination unreachable / admin-prohibited / TTL exceeded and other ICMP errors, UDP port unreachable, plus timeouts and local errors. Details (including the router that sent an ICMP error) are in the tooltip.
- ICMP error replies are no longer reported as successful echo replies.
- UDP probes without any answer show as "no reply" (open or filtered) in amber instead of red; the average badge stays neutral if every attempt was silent.
- TCP probes read the SYN's answer (SYN/ACK, RST, ICMP) and close the connection with a RST.
- A TCP/UDP ping against a hostname starts one pinger (first IPv4 address) instead of one per resolved address.
- Saved `.ips` lists contain each address once.

### Build and packaging
- Npcap/libpcap are loaded at runtime instead of being linked: the executable starts without Npcap, only the L2 features need it. The `pcap` crate is replaced by `src/pcap.rs`; the Npcap SDK is no longer needed to build.
- Unit tests for the TCP/UDP backends, pinger identity and the pcap binding.
- Documentation rewritten to describe the current behavior.
- `arch/PKGBUILD` lists libpcap as an optional dependency.

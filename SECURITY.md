# Security policy

## Supported versions

Security fixes go into the newest release only.

## Reporting a vulnerability

Please don't open a public issue. Use [Report a vulnerability](https://github.com/tomboy-64/statorius/security/advisories/new) on the repository's Security tab instead; only the maintainer sees such a report. Helpful are the version, the operating system, and the steps to reproduce the problem.

## What runs with elevated privileges

Only the L2 helper, from the first L2 ping or DHCP capture until L2 mode is switched off: the same executable, started again through `pkexec` (Linux) or a UAC prompt (Windows). It isn't elevated if the system allows capturing without that. The window itself needs no elevated privileges.

- The helper only accepts requests to send L2 pings and duplicate address checks, and to stop. It has no request to run programs or to read or write files.
- It works only for the program that started it. On Linux it checks which user the socket belongs to, on Windows which process created the pipe.
- On Linux it gives up root's rights before it does anything else: it runs as the user who started it, and `CAP_NET_RAW` (raw network access) is the only capability it keeps. On Windows it keeps administrator rights.
- It parses packets from the network, which anyone on the same network can send.
- What gets elevated is the file the program was started from. It should be in a place that needs administrator rights to change, as with the packages and the installer.

There has been no independent security audit.

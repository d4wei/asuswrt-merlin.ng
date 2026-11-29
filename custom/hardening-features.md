# Features to disable

Tracking list for reducing attack surface on the RT-AC3100 and RT-AC5300
custom builds. Flags are the ones set for these targets in
`release/src-rt/target.mak` (`RT-AC88U_BASE` plus the per-model lines).

## Ranking rule

Minimise two risks together: risk from vulnerable code, and risk from changing
too much. So each item is ranked by how much exposure it removes against how
much it changes.

- **A setting costs nothing.** A feature that is switched off does not run, and
  the stock image is unchanged. This is the default way to disable anything.
- **A build removal has to earn its place.** It is worth it only for code that
  runs or listens no matter what the settings say, or that a factory reset
  would switch back on. Every removal is a separate commit, so it can be
  reverted on its own and compared against the unmodified baseline image.
- **Code that only runs when asked, and only talks outbound, stays.** Removing
  it buys almost nothing.

What actually runs and listens on the routers is not yet known. The build-removal
order below is provisional until checked against a process list and a
listening-port list taken from the live RT-AC5300.

## Owner's setup (recorded 2026-11-29)

- The two routers are an AiMesh pair; the RT-AC5300 is the main router and the
  RT-AC3100 is the node. AiMesh must keep working.
- Nothing is plugged into the USB ports.
- No VPN runs on the routers.
- The ASUS Router phone app is not used and is not expected to be.
- Trend Micro features are currently enabled but are to be removed: the
  bandwidth views are not worth keeping closed, unpatchable kernel code in the
  traffic path. AiProtection has logged nothing since 2021.
- The owner agreed to the build-removal list below as ranked.
- The Ookla speed test is used occasionally. Alexa, IFTTT, Google Assistant,
  WTFast and the UU accelerator have never been used.
- UPnP and WPS are believed to be off.

## 1. Settings to verify (no build change)

| Feature | Expected state | Verified |
|---|---|---|
| Firewall | on, including the IPv6 firewall | |
| Web UI access from WAN | off | |
| Trend Micro features (AiProtection, Traffic Analyzer, Adaptive QoS, Apps Analysis) | off, and the Trend Micro data-sharing agreement withdrawn | |
| UPnP / NAT-PMP | off | |
| WPS | off | |
| Telnet | off | |
| SSH | LAN only, or off | |
| AiCloud (Cloud Disk, Smart Access, Smart Sync) | off | |
| Remote connection for the ASUS Router app | off | |
| Alexa / IFTTT / Google Assistant | not linked | |
| Instant Guard | off | |
| WTFast, UU accelerator | off | |
| VPN servers (PPTP, OpenVPN, IPsec) | off | |
| Samba, FTP, media server, Time Machine, NFS, printer server | off | |
| SNMP, Tor | off | |
| DDNS | off unless needed | |

## 2. Build removals, in priority order

Provisional. An item moves up if the live router shows it running or listening
while switched off, and drops out if it does not.

| # | Feature | Flag | Why remove it from the image | Change risk | Decision | Done |
|---|---|---|---|---|---|---|
| 1 | ASUS Router app remote connection | `NATNL_AIHOME` | Closed tunnel client to ASUS servers; believed to run by default | Low | disable (build) | |
| 2 | AiCloud | `WEBDAV`, `SMARTSYNCBASE`, `NATNL_AICLOUD` | Worst CVE history of anything here; upstream removed it in 3006.102.7 | Medium: web UI pages reference it | disable (build) | |
| 3 | ASUS security daemon | `ASD` | Closed daemon that fetches and applies vendor rule files; runs by default | Low to medium | disable (build) | |
| 4 | Alexa / IFTTT / Google Assistant | `ALEXA`, `IFTTT`, `GOOGLE_ASST` | Cloud control channels, never used | Low | disable (build) | |
| 5 | Time Machine | `TIMEMACHINE` | netatalk 3.0.5 with serious known CVEs | Low | disable (build) | |
| 6 | Samba | `SAMBA3` | Samba 3.6; a factory reset re-enables sharing | Medium: other USB features build on it | disable (build) | |
| 7 | PPTP server | `ACCEL_PPTPD` | Broken protocol, never used | Low | disable (build) | |
| 8 | WTFast, UU accelerator | `WTFAST`, `UUPLUGIN` | Third-party clients, never used | Low | disable (build) | |
| 9 | Device discovery (`infosvr`) | none found yet | Always-on UDP 9999 service with a bad history; may be needed for AiMesh setup | Unknown: investigate first | disable (build) if AiMesh does not need it | |
| 10 | Trend Micro engine | `BWDPI` | Closed kernel modules in the traffic path that can never be patched. Switching it off in settings unloads them, which gets most of the benefit; removing it from the build makes that permanent | High: tied into `rc`, QoS and many web UI pages through prebuilt objects | disable (setting) now, then disable (build) | |

Not worth removing unless the live check says otherwise: media server, NFS,
printer server, USB modem support, SNMP, Tor, routing daemons, IPsec, OpenVPN,
Instant Guard, notification center. They are off by setting, and OpenVPN in
particular is woven through the web UI.

mDNS (`MDNS`) stays until it is known whether AiMesh depends on it.

## 3. Keep

| Feature | Flag | Reason |
|---|---|---|
| AiMesh | `AMAS`, `AMASDB` | In use |
| Firewall (netfilter / iptables) | core | The main protection from the internet; open source. See below |
| Ookla speed test | `OOKLA` | Used occasionally; runs only on demand and only connects outbound |
| Login brute-force protection | `PROTECTION_SERVER` | Defensive |

## Firewall

The firewall is the Linux kernel's packet filter, with rules generated by open
code in `rc`. It cannot be upgraded as a unit, because the kernel version is
pinned by the closed Wi-Fi and switch drivers. What can be done:

- Keep it on, and verify the IPv4 and IPv6 rule sets from the live router.
- Backport packet-filter and TCP/IP fixes into the 2.6.36 kernel. This is the
  kernel part of the porting plan.

One limit: Broadcom's closed flow accelerator handles established connections
outside the packet filter. New connections still pass through the firewall.

## Already off in the stock target

`FRS_FEEDBACK=n`, `FRS_LIVE_UPDATE=n`, `FORCE_AUTO_UPGRADE=n`, `AHS=n`,
`CLOUDCHECK=n`. The custom build also leaves the Asuswrt-Merlin update check
(`MERLINUPDATE`) unset, so it will not offer upstream images.

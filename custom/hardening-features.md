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
| Trend Micro features: AiProtection, Traffic Analyzer, Adaptive QoS, Apps Analysis, Web History, and the Trend Micro parental controls (Web & Apps Filters) | all off, and the Trend Micro data-sharing agreement withdrawn. Any one of them keeps the engine loaded. Confirm on both routers after a reboot with `lsmod`: no DPI modules listed. A process or port list cannot show this | |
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

A factory reset undoes these. The firmware defaults switch WPS, UPnP and
NAT-PMP back **on**, so this whole table must be rechecked after any reset and
after re-pairing the AiMesh node, before the router goes back into service.
Changing those three defaults in the build would remove that trap; it is a
small change to `shared/defaults.c` and is not yet decided.

## 2. Build removals, in priority order

Provisional. An item moves up if the live router shows it running or listening
while switched off, and drops out if it does not.

| # | Feature | Flag | Why remove it from the image | Change risk | Decision | Done |
|---|---|---|---|---|---|---|
| 1 | ASUS Router app remote connection, AiCloud, Alexa and IFTTT, as one change | `NATNL_AIHOME`, `NATNL_AICLOUD`, `WEBDAV`, `SMARTSYNCBASE`, `ALEXA`, `IFTTT`, `GOOGLE_ASST` | Closed tunnel client to ASUS servers, believed to run by default; AiCloud has the worst CVE history of anything here and upstream removed it in 3006.102.7. The two tunnel flags share one build switch (`RTCONFIG_TUNNEL`, set last by the AIHOME block in `release/src-rt/Makefile`), so turning off AIHOME alone also disables AiCloud's tunnel. Further down the same file, `IFTTT=y` and `ALEXA=y` each switch the tunnel back on, so the tunnel daemons stay in the image until all of these are off together. Turning the tunnel off also stops `libws.so` being installed, and the notification center's `nt_monitor` and `nt_center` need it: keep that library in the image independently of the tunnel | Medium: web UI pages reference AiCloud | disable (build) | |
| 2 | ASUS security daemon | `ASD` | Closed daemon that fetches and applies vendor rule files; runs by default | High as a flag: `ASD=n` also drops `libasc.so`, which the closed `networkmap` and `find_cap` binaries need to start, and AiMesh discovery depends on those. Stop the daemon but keep the library | disable (build), daemon only | |
| 3 | (merged into 1) | | | | | |
| 4 | Time Machine | `TIMEMACHINE` | netatalk 3.0.5 with serious known CVEs | Low | disable (build) | |
| 5 | Samba | `NO_SAMBA=y` | Samba 3.6; a factory reset re-enables sharing. `SAMBA3` only selects the version and does not remove the server | Medium: other USB features and WebDAV build on it | disable (build) | |
| 6 | PPTP server | `ACCEL_PPTPD` | Broken protocol, never used | Low | disable (build) | |
| 7 | WTFast, UU accelerator | `WTFAST`, `UUPLUGIN` | Third-party clients, never used | Low | disable (build) | |
| 8 | Device discovery (`infosvr`) | none found yet | Always-on UDP 9999 service with a bad history; may be needed for AiMesh setup | Unknown: investigate first | disable (build) if AiMesh does not need it | |
| 9 | Trend Micro engine | `BWDPI` | Closed kernel modules in the traffic path that can never be patched. Its `wred` and `dcd` daemons also carry their own embedded copies of old OpenSSL and zlib, which the library updates in this branch do not touch. Switching it off in settings unloads the modules, which gets most of the benefit; removing it from the build makes that permanent | High: tied into `rc`, QoS and many web UI pages through prebuilt objects, and `BWDPI=n` drops `libbwdpi.so`, which `networkmap` and `find_cap` need to start. Remove the engine but keep the library | disable (setting) now, then disable (build) | |

Not worth removing unless the live check says otherwise: media server, NFS,
printer server, USB modem support, SNMP, Tor, routing daemons, IPsec, OpenVPN,
Instant Guard. They are off by setting, and OpenVPN in particular is woven
through the web UI.

The notification center (`NOTIFICATION_CENTER`) is different: it has no off
setting and starts at every boot, and `BWDPI=y` forces it on. It cannot simply
be removed, because the closed AiMesh daemons (`cfg_server`, `cfg_client`) need
its libraries `libnt.so` and `libwlc_nt_client.so` to start.

mDNS (`MDNS`) stays until it is known whether AiMesh depends on it.

OpenVPN is a known gap. It is at 2.6.19; upstream moved to the 2.7 series,
which fixes further CVEs in 2026 (certificate name checks, TLS session
handling, tls-crypt-v2, auth tokens, NTLM proxy). None is reachable while no
OpenVPN server or client is configured, which is the case here.

Decided 2026-11-30: stay on 2.6.19 and do not port 2.7, since the feature is
unused and the port would touch the firmware's VPN code and web UI. As a
reminder, the OpenVPN server and client pages in the web UI carry a security
notice. Remove that notice (in `www/Advanced_VPN_OpenVPN.asp` and
`www/Advanced_OpenVPNClient_Content.asp`) if OpenVPN is ever updated.

## Always running, not yet assessed

These start regardless of settings and are not covered by anything above.
None has been examined yet.

- Closed vendor daemons on the LAN: `networkmap` (probes and parses replies
  from LAN devices), `conn_diag`, the notification center.
- LAN-facing daemons whose source is in the tree and can be reviewed:
  `wanduck`, `lldpd` (used by AiMesh), `infosvr`. They may still link closed
  objects.
- The web server `httpd`, which is partly closed.
- Open-source code that parses traffic from the WAN side and has not been
  updated in this branch. Which of these run depends on the WAN setup, so
  check that before spending effort: the busybox DHCP client and NTP client
  (the usual case), `odhcp6c` (only with IPv6 on the WAN), `pppd` and
  `rp-pppoe` (only with a PPPoE WAN). Router advertisements on the LAN come
  from dnsmasq, which is already updated; `radvd` is not started.

## 3. Keep

| Feature | Flag | Reason |
|---|---|---|
| AiMesh | `AMAS`, `AMASDB` | In use |
| Firewall (netfilter / iptables) | core | The main protection from the internet; open source. See below |
| Ookla speed test | `OOKLA` | Used occasionally; runs only on demand and only connects outbound |
| Login brute-force protection | `PROTECTION_SERVER` | Defensive |

## Before flashing

- SSH: the updated dropbear no longer accepts RSA keys with SHA-1 signatures
  or the group14-SHA-1 key exchange. A successful login on stock proves
  nothing, because stock still accepts both, and a missing common key
  exchange fails before any password or key is tried. Run `ssh -v` against
  the router now and confirm the client offers a modern key exchange
  (curve25519 or a group14-SHA-256 one) and an Ed25519 or RSA-SHA-2 key.
- DNSSEC: the root zone's signing key was replaced in 2026. Stock 386.14_2
  only trusts the old key; this branch adds the new one. That matters only
  when the router validates itself. With DNS Privacy (DoT) in strict DNSSEC
  mode the router relays the upstream resolver's verdict instead, and the
  trust anchor plays no part.
- After flashing, and after any factory reset, recheck section 1.
- First SSH login after flashing: the new dropbear prefers a post-quantum
  key exchange whose code has never run on this compiler and C library.
  It compiled; confirm a login actually completes, and check in `ssh -v`
  that the negotiated key exchange was the `mlkem768x25519` one. A login
  over a classical exchange leaves the new code untested.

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

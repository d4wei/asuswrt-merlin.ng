# Features to disable

Tracking list for reducing attack surface on the RT-AC3100 and RT-AC5300
custom builds. Flags are the ones set for these targets in
`release/src-rt/target.mak` (`RT-AC88U_BASE` plus the per-model lines).

Two ways to disable something:

- **Setting**: turn it off in the web UI. Nothing to build, but the code stays
  in the image and a config reset or a bug can bring it back.
- **Build**: flip the flag in `target.mak` so the code is not in the image.

**Decision** is the owner's call: `undecided`, `disable (setting)`,
`disable (build)`, or `keep`. **Done** records what has actually been applied.

## Cloud and remote access

Closed-source or long-unmaintained code that is reachable from the internet or
talks to vendor servers. Highest value to remove.

| Feature | Flag | Why it matters | Suggested | Decision | Done |
|---|---|---|---|---|---|
| AiCloud (Cloud Disk, Smart Access, Smart Sync) | `WEBDAV`, `SMARTSYNCBASE`, `NATNL_AICLOUD` | lighttpd 1.4.39 plus closed modules; repeated CVEs; upstream removed it in 3006.102.7 | Build | disable (build) | |
| ASUS Router app remote connection | `NATNL_AIHOME` | Closed NAT-traversal tunnel to ASUS servers | Build | disable (build) | |
| Web UI access from WAN | setting | Exposes the partly closed web server to the internet | Setting | undecided | |
| Alexa / IFTTT / Google Assistant | `ALEXA`, `IFTTT`, `GOOGLE_ASST` | Cloud control channels into the router | Build | undecided | |
| Instant Guard | `INSTANT_GUARD` | App-provisioned IPsec server | Build | disable (build) | |
| WTFast | `WTFAST` | Closed third-party game tunnel client | Build | undecided | |
| UU accelerator | `UUPLUGIN` | Downloads and runs a third-party binary | Build | undecided | |
| AiProtection, Adaptive QoS, Traffic Analyzer | `BWDPI` | Closed Trend Micro kernel modules; sends data to the vendor | Setting, then Build | undecided | |
| ASUS security daemon | `ASD` | Closed daemon that fetches and applies vendor rule updates | Build | undecided | |
| Ookla speed test | `OOKLA` | Closed binary run as root | Build | undecided | |
| Notification center, e-mail alerts | `NOTIFICATION_CENTER`, `EMAIL` | Closed notifier | Build | undecided | |

## LAN services

Reachable from the local network only, but several are old code.

| Feature | Flag | Why it matters | Suggested | Decision | Done |
|---|---|---|---|---|---|
| UPnP / NAT-PMP | setting | Lets any LAN device open inbound ports | Setting | undecided | |
| WPS | setting | Weak by design | Setting | undecided | |
| Telnet | setting | Cleartext admin shell | Setting | undecided | |
| Samba file sharing | `SAMBA3` | Samba 3.6, unmaintained for a decade | Build if USB sharing unused | disable (build) | |
| Time Machine (AFP) | `TIMEMACHINE` | netatalk 3.0.5, serious known CVEs | Build | disable (build) | |
| Media server (DLNA, iTunes) | `MEDIASRV` | minidlna parsing untrusted media | Build if unused | disable (build) | |
| FTP server | setting | Cleartext; vsftpd | Setting | disable (setting) | |
| NFS server | `NFS` | Rarely needed | Build | disable (build) | |
| Printer server | `PRINTER` | Closed USB-over-network daemon | Build | disable (build) | |
| USB modem / tethering | `MODEM` | Large closed helper set | Build if unused | disable (build) | |
| SNMP | `SNMPD` | net-snmp 5.8 | Build | undecided | |
| Tor | `TOR` | Extra daemon; only useful if used | Build if unused | undecided | |
| Routing daemons (RIP) | `QUAGGA` | Old quagga | Build | undecided | |
| mDNS / Bonjour | `MDNS` | avahi / mDNSResponder; needed by Time Machine and iTunes server. Check whether AiMesh needs it before removing | Build if AiMesh does not need it | undecided | |
| PPTP VPN server | `ACCEL_PPTPD` | Broken protocol | Build | disable (build) | |
| IPsec VPN server | `IPSEC` | strongSwan 5.9.13, unused here | Build | disable (build) | |
| OpenVPN, WireGuard tools | `OPENVPN` | Maintained code, but unused here | Build | disable (build) | |
| AiMesh | `AMAS`, `AMASDB` | Closed `cfg_mnt` daemon; required if the two routers are meshed | Keep if meshed | keep | |
| Device discovery (`infosvr`) | none found yet | UDP 9999 service with a bad history | Investigate | undecided | |

## Already off in the stock target

`FRS_FEEDBACK=n`, `FRS_LIVE_UPDATE=n`, `FORCE_AUTO_UPGRADE=n`, `AHS=n`,
`CLOUDCHECK=n`. The custom build also leaves the Asuswrt-Merlin update check
(`MERLINUPDATE`) unset, so it will not offer upstream images.

## Owner's setup

These answers drive the decisions above (recorded 2026-11-29):

- The two routers are an AiMesh pair; the RT-AC5300 is the main router and the
  RT-AC3100 is the node. AiMesh must keep working.
- Nothing is plugged into the USB ports.
- No VPN runs on the routers.
- The ASUS Router phone app is not used and is not expected to be.

Rows still marked `undecided` were not settled by those answers.

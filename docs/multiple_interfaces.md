# Several interfaces: capture and web interface

- Slips can monitor two interfaces at the same time when it runs as an access point (`-ap wlan0,eth0`).
- This page explains what Slips captures in that mode, and how the web interface keeps the two networks apart.
- Monitoring any list of interfaces is not supported yet. See [Not implemented yet](#not-implemented-yet).

## Contents

- [An interface is not a network](#an-interface-is-not-a-network)
- [Capture on two interfaces](#capture-on-two-interfaces)
- [What the web interface shows](#what-the-web-interface-shows)
  - [Header and Overview](#header-and-overview)
  - [Network and Interface selectors](#network-and-interface-selectors)
  - [This connection time range](#this-connection-time-range)
  - [Old runs and evidence without an interface](#old-runs-and-evidence-without-an-interface)
- [Not implemented yet](#not-implemented-yet)
- [What was tested](#what-was-tested)

## An interface is not a network

- An interface is a network card of the computer, for example `wlan0` or `eth0`.
- A network is what the interface is connected to, for example your home LAN.
- Two interfaces can be on the same network. Example: a laptop whose Wi-Fi and Ethernet both go to the same home router.
- Two interfaces can be on different networks. Example: a Raspberry Pi access point, where `wlan0` is the Wi-Fi it offers and `eth0` goes to the home router.
- Two different networks can use the same private IP range. The same range does not mean the same network.
- Slips tells networks apart by the MAC address of their router.
- When the router is not known, like on the Wi-Fi side of an access point, the network is tied to that interface and to the current run.

```mermaid
flowchart LR
    subgraph Laptop
        en0[Wi-Fi en0] --> home[Home LAN 192.168.1.0/24]
        en16[Ethernet en16] --> home
    end
    subgraph Raspberry Pi access point
        wlan0[Wi-Fi wlan0] --> ap[slips_wifi 192.168.12.0/24]
        eth0[Ethernet eth0] --> upstream[Home LAN 192.168.1.0/24]
    end
```

## Capture on two interfaces

```bash
./slips.py -ap wlan0,eth0
```

- Give the Wi-Fi interface first, then the Ethernet one. More in [Slips as an access point](usage.md#slips-as-an-access-point).
- Slips stops at startup if it cannot find a running access point.
- Slips starts one Zeek for each interface. The logs go to `zeek_files/wlan0/` and `zeek_files/eth0/` in the output folder.
- On the Wi-Fi interface, Zeek logs all traffic.
- On the Ethernet interface, Zeek only logs traffic going to the Ethernet network. Traffic leaving it is not logged there.
- Every flow is saved with the interface it was seen on.
- A connection from a Wi-Fi client to the internet passes through both interfaces, so Slips can see it twice:
  - once on `wlan0`, with the IP of the client.
  - once on `eth0`, with the IP of the access point, because the access point replaces the client address (address translation).
- These are two views of the same connection. Slips keeps both and does not join them.

## What the web interface shows

### Header and Overview

- The header lists every monitored interface with the name of its network, for example `wlan0: slips_wifi · eth0: Home LAN`.
- An interface that lost its connection is shown as `disconnected`.
- The header also shows the addresses this computer has on the monitored interfaces.
- Overview has one card for each interface, with the network name, the interface and whether it is connected.
- The **Rename** button on a card gives the network a name of your choice.
- The Overview cards **Hosts retained · full run** and **Flows processed · full run** always count the whole run, whatever network or interface you select.

### Network and Interface selectors

- When Slips monitors more than one interface, the filter menu of each tab has a **Network** and an **Interface** selector.
- They take the place of the **Current network only** switch of a one-interface run.

| Selector | Choice | What you see |
|---|---|---|
| Network | **All active networks** (default) | Activity recorded on the networks the interfaces are connected to now. Earlier visits to those networks inside the chosen time range are included. |
| Network | **All retained networks** | Everything this run still has. This includes older networks, and records with no network or interface saved. |
| Network | One network, for example `Home LAN · eth0` | Only that network. Interfaces that are on the same network are listed together. |
| Interface | **All interfaces** (default) | Activity from every monitored interface. |
| Interface | One interface, for example `eth0 · 192.168.1.170` | Only what was captured on that interface. |

- The two selectors work together. For example, you can pick one network and one of its interfaces.
- Changing them keeps your severity, grouping, review, search and time filters.
- The choice follows you between Overview, Alerts, Evidence, Hosts and P2P.
- The counts and the pages of the Alerts, Evidence and Hosts tables match the selection.
- The selectors are not shown when you open a saved run with `--view`.
- They cannot be changed while you look at a detection archive.

### This connection time range

- The **This connection** time range shows activity since the last time an interface connected to its network.
- With two interfaces, each one has its own start time.
- When one interface reconnects, the start time of the other one does not change.

### Old runs and evidence without an interface

- Older access point runs did not save the list of interfaces in the run information. The web interface reads the interface names from the saved network states instead.
- Older evidence has no interface saved. The web interface uses the interface of the flows linked to that evidence, when all of them were seen on the same interface.
- Evidence that still has no interface is only shown under **All retained networks**.

## Not implemented yet

- **Any list of interfaces.** Only `-ap` with exactly two interfaces works. `-i` takes one interface, so `-i en0,en16` is refused as an invalid interface name.
- **Three or more interfaces.** `-ap` with three names fails at startup.
- **Interface names with an underscore in `-ap`.** Slips joins the two names with `_` and splits them again, so such a name breaks the split.
- **Two normal interfaces without an access point.** `-ap` stops when no access point is running, so it cannot monitor the Wi-Fi and Ethernet of a laptop together.
- **Both directions on the Ethernet interface.** Only traffic going to the Ethernet network is logged there.
- **Joining a forwarded connection.** A connection seen on both interfaces is saved as two flows.
- **Hosts per network.** The profile Slips uses for detection (score, evidence, time windows) is made per IP address. If the two networks use the same private IP, Slips handles it as one host. The selectors in the web interface cannot undo this. A few detectors keep the networks apart on their own, for example the [beacon detector](beacon_detector.md#the-same-private-ip-in-different-networks).
- **The real interface in every evidence.** Some evidence is saved with the interface `default`. The web interface then falls back to the linked flows, as described above.

## What was tested

Tested on 6 November 2026.

| Test | Result |
|---|---|
| Raspberry Pi 5 access point, `-ap wlan0,eth0` | ✅ Both captures start. Both networks are found (`192.168.12.0/24` on Wi-Fi, `192.168.1.0/24` on Ethernet). Flows are saved with the right interface. |
| A test device on the access point Wi-Fi opens `example.com` | ✅ The same connection is seen on `wlan0` from the device (`192.168.12.76`) and on `eth0` from the access point (`192.168.1.170`). Both have the same server, the same port and the same 12,361 reply bytes. |
| The same connection on `eth0` | ✅ Only the reply is logged, as expected from the Ethernet capture filter. |
| Web interface with **All active networks** | ✅ The 28 evidence shown are the 26 from Ethernet plus the 2 from Wi-Fi. 75 hosts are listed. The 2 Wi-Fi evidence are whitelisted, so they need **Show Whitelisted Evidence**. |
| Web interface, Wi-Fi only | ✅ The hosts, the evidence and the 205 saved flows of the Wi-Fi client are shown. |
| macOS, `-ap en0,en16` | ❌ Slips stops, because no access point is running. |
| `-i en0,en16` | ❌ Refused as an invalid interface name. |
| Three interface names given to the access point setup | ❌ Fails with `too many values to unpack (expected 2)`. |

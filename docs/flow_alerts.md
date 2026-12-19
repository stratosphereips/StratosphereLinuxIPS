# `flow_alerts` Module

The module of flow alerts has several behavioral techniques to detect attacks by analyzing the content of each flow alone.

The detection techniques are:

- Long connections
- Successful SSH connections
- Connections without DNS resolution
- DNS resolutions without a connection
- Connections to unknown ports
- Data exfiltration
- Malicious JA3 hashes
- Connections to port 0
- Multiple reconnection attempts
- Alerts from Zeek: Self-signed certs, invalid certs, port-scans and address scans
- DGA
- Connection to multiple ports
- Malicious SSL certificates
- Pastebin downloads
- Young domains
- Bad SMTP logins
- SMTP login bruteforce
- DNS ARPA Scans
- SSH version changing
- TLS provider impersonation
- CN URL Mismatch
- Weird HTTP methods
- Non-SSL connections on port 443
- Connection to private IPs
- Connection to private IPs outside the current local network
- High entropy DNS TXT answers
- Devices changing IPs
- GRE tunnels
- GRE tunnel scan
- Invalid DNS answers
- Tor exit nodes
The details of each detection follows.

## TCP direction when capture starts during an existing connection

If the capture starts in the middle of a TCP connection, the source Zeek records may not be the computer that opened it. A state such as `SF` does not prove who connected.

Example:

- A client is already connected to a server on TCP port 902.
- The capture first sees a reply, so Zeek records the server as the source and the client's temporary port 59148 as the destination.
- The Zeek history `AdDTafF` has no handshake.
- Slips must not report the server as connecting to an unknown port 59148.

When a flow has a Zeek history, some checks need to see the source's SYN (`S`) or the destination's SYN-ACK (`h`):

- Unknown ports.
- Reconnection attempts.
- Connections without DNS.
- Both private IP checks.
- Connections to multiple ports.
- Non-SSL connections on port 443.

Other rules:

- The traffic is still stored, and the data upload and long connection checks still run.
- Slips does not guess the direction from the port numbers.
- An empty Zeek history means Slips does not know who started the connection.
- Flows without a Zeek history field are checked as usual.

The `^` letter in the history:

- It means Zeek already swapped the source and destination.
- Slips keeps the flow and its history as Zeek wrote them.
- Letters written before the `^` are read from the other side. For example, with `H^S` the final source is the client, and with `S^` it is not.
- See Zeek's [connection direction documentation](https://docs.zeek.org/en/master/advanced/devel/conn.html#flipping-connections).


## Long Connections
Detects long connections between two hosts.

- ICMP, ICMPv6, broadcast and multicast traffic are skipped.
- Zeek can group many ICMP packets into one record with a long duration, which does not mean there was a long connection.

By default, a connection is considered long if it exceeds 1500 seconds (25 minutes).

This threshold can be changed ```slips.yaml``` by changing the value of  ```long_connection_threshold```

## Connections without DNS resolution
This will detect connections done without a previous DNS resolution. The idea is that a connection without a DNS resolution is slightly suspicious.

If Slips runs by capturing packets directly from a network device (as opposed to, for example, a PCAP file), this detection will ignore all connections that happen in the first 3 minute of operation of Slips. This is because most times Slips is started when the computer is already running, and many DNS connections were already done. So waiting 3 minutes decreases the amount of False Positives.

This detection will ignore certain IP addresses for which a connection without DNS is ok. The exceptions are:

- Private IPs
- Localhost IPs (127.0.0.0/8)
- Reserved IPs (including the super broadcast 255.255.255.255)
- IPv6 local-link IPs
- Multicast IPs
- Broadcast IPs only if they are private
- Well known organizations
- DNS connections on UDP or TCP port 53 to a working DNS server. A DNS server is contacted directly by IP, so there is no earlier lookup for it.
  - A working server is one set on your system, or one seen answering with `NOERROR` or `NXDOMAIN`.
  - This also works when Zeek did not label the connection as DNS.
  - Slips waits 15 seconds and checks again, in case the answer is processed late.
  - An answering server counts only within 24 hours of the connection, on the same interface.
  - Slips remembers up to 200 answering servers.
  - Queries without an answer, and `SERVFAIL` or `REFUSED` answers, do not count.
  - This only affects `CONNECTION_WITHOUT_DNS`. Other DNS and threat intelligence checks still run.


DNS resolutions of well known orgs might be done using DoH, in this case, slips
doesn't know about the DNS resolution because the resolved domain won't be in dns.log
so we simply ignore alerts of this type when connected to well known organizations.
In particular Facebook, Apple, Google, Twitter, and Microsoft.

Slips uses it's own lists of organizations and information about them (IPs, IP ranges, domains, and ASNs).
They are stored in ```slips_files/organizations_info``` and they are used to check whether the IP/domain
of each flow belong to a known org or not.

Slips also doesn't detect connection without DNS to any domain in the tranco whitelist.

Slips doesn't detect 'connection without DNS' when running
on an interface except for when it's done by this instance's own IP and only after 30 minutes has passed
to avoid false positives (assuming the DNS resolution of these connections did happen before slips started).

check the [DoH section](https://stratospherelinuxips.readthedocs.io/en/develop/detection_modules.html#detect-doh)
of the docs for info on how slips detects DoH.


## Successful SSH connections

Slips detects successful SSH connections in two ways:

1. Zeek's `ssh.log` says the login succeeded (`true` or `T`).
2. Zeek does not know the result, and the connection moved more bytes than `ssh_succesful_detection_threshold` (4290 by default).

- If Zeek says the login failed, no successful login evidence is created, whatever the size.
- Unknown results are not counted as failed logins by the [brute force detector](brute_force_detector.md).

## DNS resolutions without a connection

This will detect DNS resolutions for which no further connection was done.
A resolution without a usage is slightly suspicious.

The domains that are excepted are:

- All reverse DNS resolutions using the in-addr.arpa domain.
- All .local domains
- The wild card domain *
- Subdomains of cymru.com, since it is used by the ipwhois library to get the ASN of an IP and its range.
- WPAD domain from Windows
- domains without a TLD such as the Chrome test domains.
- DNS resolutions of any type other than AAAA and A

Slips doesn't detect 'DNS resolutions without a connection' when running
on an interface except for when it's done by this instance's own IP and only after 30 minutes has passed to
avoid false positives (assuming the connection did happen and yet to be logged).


When running on interface and files. For each DNS flow found, slips waits 30 mins zeek time
for the connection to be found before setting an evidence.

This is done by comparing each ts of every new dns flow to the pending detection, once 30 mins difference between the 2
flows is detected, slips sets the evidence.

To avoid accumulating so many pending DNS flows for 30 mins, slips checks if the connection of the pending DNS flows
arrived every 10 and 20 mins too, if not found, slips waits extra 10 mins (so that would be 30 mins total) and sets the
evidence.



## Connection to unknown ports

Slips has a list of known ports located in ```slips_files/ports_info/services.csv```

and a list of ports that belong to a specific organization in ```slips_files/ports_info/ports_used_by_specific_orgs.csv```

These are the cases where Slips marks the port as known and doesn't trigger an alert

1. If the port is in the list of well known ports in `services.csv`.
2. If Slips has that port's info in `ports_used_by_specific_orgs.csv` and the source and destination addresses belong to that organization.


Slips considers an IP belongs to an org if:

1. Both `saddr` and `daddr` have the organization's name in their MAC vendor (e.g. Apple.)
2. Both `saddr` and `daddr` belong to the range specified in the`ports_used_by_specific_orgs.csv` for that organization.
3. If the SNI, hostname, rDNS, ASN of this IP belong to this organization.
4. If the IP is hardcoded in any of the organizations IPs in `slips_files/organizations_info/`.

Otherwise, Slips triggers and "unknown port" evidence.

After a host is detected scanning:

- Its failed connections no longer create unknown port evidence.
- Its established connections are still checked, so a scan does not hide other services.
- Example: a host that scans TCP 445 and then opens a TLS connection to an unknown TCP port 9001 gets both scan evidence and unknown port evidence.

Unknown port and private IP evidence are not created for broadcast or multicast traffic:

- The source or destination IP is multicast, `255.255.255.255`, or the broadcast address of the subnet that was active at capture time.
- Or the destination MAC is a broadcast or multicast address, even if the subnet is not known.

Apple ports follow [Apple's list of TCP and UDP ports](https://support.apple.com/en-hk/103229):

- Known for any host: fixed services such as APNs (TCP 5223 and 2197), Remote Desktop, Classroom, AirPlay, Bonjour, printing and device pairing (TCP 62078).
- Known only when the traffic matches Apple (see the checks above):
  - TCP 8000–8999 and 42000–42999.
  - UDP 3478–3497 and 16384–16472.
  - TCP and UDP 49152–65535.
- TCP and UDP are listed separately. Knowing TCP 5223 does not make UDP 5223 known.
- High ports on other hosts are still reported.
- These lists are not a whitelist. All other detections still run.
- Slips loads changed port files when it starts, so restart it after updating them.

The threat level of this evidence depends on the state of hte flow. established connections have higher threat levels.


## Data Upload

Slips generates 'possible data upload' alerts when the number of uploaded bytes to any IP exceeds 100 MBs over
the timewindow period which is, by default, 1h.

See detailed explanation of timewindows
[here](https://stratospherelinuxips.readthedocs.io/en/develop/architecture.html?highlight=timewindows#architecture).

The number of MBs can be modified by changing the value of ```data_exfiltration_threshold``` in ```slips.yaml```


Slips also detects data upload when an IP uploads >=100MBs to any IP in 1 connections.

For the total per time window:

- Only the flows of the time window that just closed are added up.
- Earlier time windows are not counted again, so the same upload is not reported again and again.

## Tor Exit Nodes

Slips generates informational evidence when it detects a tor exit node from the list https://check.torproject.org/torbulkexitlist.

## Malicious JA3 and JA3s hashes

Slips uses JA3 hashes to detect C&C servers (JA3s) and infected clients (JA3)

Slips is shipped with it’s own zeek scripts that add JA3 and JA3s fingerprints to the SSL log files generated by zeek.

Slips supports JA3 feeds in addition to having more than 40 different threat intelligence feeds.
The JA3 feeds contain JA3 fingerprints that are identified as malicious.
The JA3 threat intelligence feed used by Slips now is Abuse.ch JA3 feed.
And you can add other JA3 TI feeds in ```ja3_feeds``` in ```slips.yaml```.

## Connections to port 0

There has been a significant rise in the number of attacks listed as Port 0.
Last year, these equated to 10% of all attacks, but now it’s up to almost 25%.

Slips detects any connection to port 0 using any protocol other than 'IGMP' and 'ICMP' as malicious.


## Multiple reconnection attempts

Multiple reconnection attempts in Slips are 5 or more not established flows (reconnections) to
the same destination IP on the same destination port.

## Zeek alerts

By default, Slips depends on Zeek for detecting different behaviours, for example
Self-signed certs, invalid certs, port-scans, and address scans.

Some scans are also detected by Slips independently of Zeek, like ICMP sweeps and vertical/horizontal portscans.
Check
[PING Sweeps](https://stratospherelinuxips.readthedocs.io/en/develop/detection_modules.html#ping-sweeps)
section for more info

## SMTP login bruteforce

Slips alerts when 3+ invalid SMTP login attempts occurs within 10s

## SSH brute_force_detector

SSH brute force detector is documented in the dedicated `brute_force_detector` module page:

- [brute_force_detector Module](brute_force_detector.md)

The `flow_alerts` module still detects successful SSH sessions, but SSH password guessing is no longer owned by `flow_alerts`.

## DGA

When the DNS server fails to resolve a domain, it responds back with NXDOMAIN code.

Slips counts the different domain names that failed to resolve, for each source IP in each time window.

These count as one name:

- The same name asked again.
- The same name with different capital letters or a dot at the end.

These are not counted:

- Local service discovery names and reverse lookups.
- `.local` and `.invalid` names, names without a dot, and whitelisted domains.
- `.lan` names, including queries with a `.lan` search suffix. A separate
  NXDOMAIN reply for the original public name still counts.

When evidence is created:

- At 10 different names, and again every 5 new names (15, 20, and so on).
- A name that was already counted or reported is not counted again in the same time window.
- Slips forgets the names when the time window closes. A new time window starts from zero.
- Some DNS servers block domains by answering NXDOMAIN. This DNS filtering can also cause the evidence.
- Check the linked DNS flows and your DNS server's rules before you decide the host is infected.
- Slips does not change evidence saved earlier. Restart Slips to count new DNS traffic this way.

## Connection to multiple ports

When Slips encounters a connection to or from a specific IP and a specific port, it scans previous connections looking for connection to/from that same IP using a different port.

It alerts when finding two or more connections to the same IP.

## Malicious SSL certificates

Slips uses SSL certificates sha1 hashes to detect C&C servers.

Slips supports SSL feeds and is shipped with Abuse.ch feed of malicious SSL hashes by default.
And you can add other SSL feeds in ```ssl_feeds``` in ```slips.yaml```.

### Certificate organization and capture dates

`TLS_PROVIDER_IMPERSONATION` (**Suspected TLS provider impersonation**) is **high threat** evidence.

It is created when both are true:

- The organization fields of the certificate name a provider Slips knows.
- The server name and the destination IP are both outside that provider's known domains and networks.

It is only a suspicion:

- The provider domain and network lists can be incomplete.
- The evidence does not prove who owns the domain.

Who is reported:

- The server is the suspected attacker, and the evidence is saved in its profile.
- The client that connected is the possible victim.
- The description names the server, the provider it claims to be, and the client.

How names are matched:

- The check is skipped if there is no certificate subject, no server name, or no domain list for that provider.
- A provider name inside a hostname is not enough to count as a claim.
- Domains in Slips' lists and their subdomains are accepted, even when hosted on another network such as a CDN. For example, `mem.gfx.ms` matches `gfx.ms`, which is in [Microsoft's list of service addresses](https://learn.microsoft.com/microsoft-365/enterprise/urls-and-ip-address-ranges).
- `gfx.ms.attacker.example` does not match.

Certificate dates:

- This check does not look at certificate dates.
- Zeek checks dates against the time of the capture, not today ([Zeek x509_verify documentation](https://docs.zeek.org/en/current/scripts/base/bif/plugins/Zeek_X509.functions.bif.zeek.html#id-x509_verify)).
- Slips keeps Zeek's result and does not check old captures again against today's date.
- Imported logs with only relative timestamps may already contain a wrong date error.
- Self-signed certificate evidence is still created.

Old name and old runs:

- The old name was `INCOMPATIBLE_CN`. Evidence saved with it still loads, and whitelist rules with either name still match. New evidence uses the new name.
- Slips does not change saved evidence or scores. Analyze the capture again into a new output folder to get new results.

## Pastebin downloads

Slips detects downloads from pastebin using SSL and HTTP

It alerts when a downloaded file from pastebin exceeds 700 bytes

This value can be customized in slips.yaml by changing ```pastebin_download_threshold```

Slips detects the pastebin download once the SSL connection is over , which may take hours.

## Young Domains

Slips uses whois python library to get the creation date of every domain met in the dns flows.

If a domain's age is less than 60 days, slips sets an alert.

Not all domains are supported, here's the list of supported TLDs.

    ['.ac_uk', '.am', '.amsterdam', '.ar', '.at', '.au',
    '.bank', '.be', '.biz', '.br', '.by', '.ca', '.cc',
    '.cl', '.club', '.cn', '.co', '.co_il', '.co_jp', '.com',
    '.com_au', '.com_tr', '.cr', '.cz', '.de', '.download', '.edu',
    '.education', '.eu', '.fi', '.fm', '.fr', '.frl', '.game', '.global_',
    '.hk', '.id_', '.ie', '.im', '.in_', '.info', '.ink', '.io',
    '.ir', '.is_', '.it', '.jp', '.kr', '.kz', '.link', '.lt', '.lv',
    '.me', '.mobi', '.mu', '.mx', '.name', '.net', '.ninja',
    '.nl', '.nu', '.nyc', '.nz', '.online', '.org', '.pe',
    '.pharmacy', '.pl', '.press', '.pro', '.pt', '.pub', '.pw',
    '.rest', '.ru', '.ru_rf', '.rw', '.sale', '.se', '.security',
    '.sh', '.site', '.space', '.store', '.tech', '.tel', '.theatre',
    '.tickets', '.trade', '.tv', '.ua', '.uk', '.us', '.uz', '.video',
    '.website', '.wiki', '.work', '.xyz', '.za']

## Bad SMTP logins

Slips uses zeek to detect SMTP connections,
When zeek detects a bad smtp login, it logs it to smtp.log, then slips reads
this file and sets an evidence.

## SMTP bruteforce

Slips detects a SMTP bruteforce when 3 or more bad SMTP
logins happen within 10 seconds.

---

With every generated evidence, Slips gathers as much info
about the malicious IP and prints it with the alert.

So instead of having an alerts saying:

    Detected SSL certificate validation failed with (certificate has expired) Destination IP: 216.58.201.70.

Slips gathers AS, hostname, SNI, rDNS and any available data about this IP and you get an alert saying:

    Detected SSL certificate validation failed with (certificate has expired) Destination IP:
    216.58.201.70. AS: GOOGLE, US, SNI: 2542116.fls.doubleclick.net, rDNS: prg03s01-in-f70.1e100.net


## DNS ARPA Scans

Whenever slips sees a new domain in dns.log, if the domain ends with '.in-addr.arpa'
slips keeps trach of this domain and the source IP that made the DNS request.

Then, if the source IP is seen doing 10 or more ARPA queries within 2 seconds,
slips generates an ARPA scan detection.


## SSH version changing


Zeek logs the used software and software versions in software.log, so slips knows from this file the software used by different IPs,
like whether it's an SSH::CLIENT, an HTTP::BROWSER, or an HTTP::SERVER

When slips detects an SSH client or an SSH server, it stores it with the IP and the SSH versions used in the database

Then whenever slips sees the same IP using another SSH version, it compares the stored SSH versions with the current SSH versions

If they are different, slips generates an alert

## TLS provider impersonation

The old "Incompatible CN" detection is now `TLS_PROVIDER_IMPERSONATION`. See [Certificate organization and capture dates](#certificate-organization-and-capture-dates) for how it works.


## CN URL Mismatch

Zeek logs each Certificate CN in ssl.log
For each CN Slips encounters, it checks if the server name is the same as the CN
Or if it belongs to the same org as the CN. if not, slips triggers an evidence

## Weird HTTP methods

Slips uses zeek's weird.log where zeek logs weird HTTP methods seen in http.log

When there's a weird HTTP method, slips detects it as well.


## Non-SSL connections on port 443

Slips detects established connections on port 443 that are not using SSL
using zeek's conn.log flows

if slips finds a flow using destination port 443 and the 'service' field
in conn.log isn't set to 'ssl', it alerts.

Sometimes zeek detects a connection from a source to a destination IP on port 443 as SSL, and another connection within
5 minutes later as non-SSL. Slips detects that and does not set an evidence for any of them.

Here's how it works


<img src="https://raw.githubusercontent.com/stratosphereips/StratosphereLinuxIPS/develop/docs/images/how_non_ssl_evidence_works.png.png" >



## Connection to private IPs

Slips detects connections from a private IP to another private IP, with threat level info.

This traffic does not create `CONNECTION_TO_PRIVATE_IP` evidence:

- ICMP.
- mDNS (UDP port 5353 as source or destination), also when sent to one host.
- Broadcast and multicast, based on the IP addresses and the destination MAC.
- DHCP on UDP ports 67 or 68 to the gateway, and DHCPv6 on UDP ports 546 and 547.
- DNS traffic, as explained below.

About broadcast addresses:

- The subnet used is the one that was active at capture time, also for flows processed after a network change.
- If the subnet is unknown and the destination MAC is not broadcast or multicast, an address ending in `.255` is not assumed to be broadcast. It can be a normal host.
- Broadcast and multicast traffic is also skipped by the unknown port check.

About DNS traffic:

- Requests to, and replies from, your system's DNS server on **UDP or TCP port 53** are skipped, even if Zeek did not label them as DNS.
- Slips uses the DNS servers set on the monitored interface at capture time, so an old server, or one on another interface, is not skipped.
- If there are no system settings, for example with a capture file, Slips uses the DNS servers it found in the traffic.
- Connections that Zeek identifies as DNS on port 53 are also skipped. Using port 53 alone is not enough.
- Other ports on the DNS server are still checked, and the other DNS detections still run.
- This does not whitelist the server's IP.

If your DNS server uses another port, you can add a whitelist rule. For a DNS server at `192.168.1.53:5354`:

```text
ip,192.168.1.53:5354,both,alerts,CONNECTION_TO_PRIVATE_IP
```

- The rule only hides this evidence type. The flows are kept.
- It matches this IP and port in both directions, for TCP and UDP, until you remove it.
- For your system's current DNS server you do not need a rule.

## Connection to private IPs outside the current local network

Slips detects connections that use a private IP outside the current local network (`DIFFERENT_LOCALNET`).

For example, if the local network is `192.168.1.0/24`, a packet from `192.168.1.2` to `10.0.0.1` is reported.

Slips creates two linked evidence, one for each host:

| Host | Threat level |
| --- | --- |
| Source, which started the connection | High |
| Destination, which received it | Info |

The threat level does not depend on which of the two addresses is outside the local network.

Which local network is used:

- In live capture, the subnet of the interface at the time the flow was captured.
- With a PCAP or Zeek logs, the private range in the `client_ips` parameter in `slips.yaml`.
- If it is not set, the range of the first private source IP in the traffic.

DNS servers are not reported:

- Traffic to or from a known DNS server on port 53 is skipped, for IPv4 and IPv6.
- When Slips sees a DNS query on UDP port 53 to a private IP, it marks that IP as a DNS server and prints `Detected DNS server by traffic heuristic: <ip>` to the screen and `slips.log`.
- A DNS server outside the local network is usually a wrong network setup, not an attack.

See [Connections outside the local subnet](detection_modules.md#connections-outside-the-local-subnet) for more details.

## High entropy DNS TXT answers

Slips checks DNS TXT answers for high entropy, meaning text that looks random, such as encoded or encrypted strings.

- Entropy is measured with the Shannon method.
- Answers with an entropy of 5 or more are reported.
- The threshold can be changed in `slips.yaml` with `entropy_threshold`.
- Reverse DNS (`.arpa`) answers need at least 5.8, because normal device and service information often has long encoded text.

## Devices changing IPs

When Slips first sees a private IPv4 source in `conn.log`, it checks if the same MAC was used before by another private IPv4 address. If so, it reports "Device changing IPs".

These are skipped:

- Link-local and special addresses.
- Broadcast and multicast MAC addresses.
- The gateway of the interface.
- Public IPs. Traffic from outside your network carries your router's MAC, so Slips does not save a MAC for public IPs.

Live interface capture compares addresses for each network separately. See [Device IP changes across networks](detection_modules.md#device-ip-changes-across-networks).


## GRE tunnels

Slips uses zeek tunnel.log to alert on GRE tunnels when found. Whenever one
any action other than "Tunnel::DISCOVER" is found, slips sets an evidence
with threat level low

## GRE tunnel scans

Slips uses zeek tunnel.log to alert on GRE tunnels scan. Slips considers any log with "Tunnel::DISCOVER" action a GRE scan.

The threat level of this evidence is low.

## Login log entries

Slips reads Zeek `login.log` entries generated by `zeek-scripts/login.zeek`. It can detect telnet, rlogin, or rsh logins.
For each entry in the zeek logs, the profiler publishes a `new_login` message and
`flow_alerts` sets informational evidence for the server receiving the login.


## Invalid DNS resolutions

Some DNS resolvers answer the DNS query to adservers with 0.0.0.0 or 127.0.0.1 as the ip of the domain to block the domain.
Slips detects this and sets an informational evidence.

This detection doesn't apply to queries ending with ".arpa" or ".local"

# Wireshark Network Threat Hunting and Detection Filter Catalogue

## 1. Executive Summary

This document provides a structured catalogue of Wireshark display filters supporting network traffic analysis, security investigations, threat hunting and SOC alert triage.

The catalogue is based on practical investigations conducted within an authorised Windows cybersecurity laboratory using Wireshark 4.6.10.

It covers network reconnaissance, TCP connection analysis, TLS inspection, encrypted traffic fingerprinting, DNS threat hunting, endpoint investigation, traffic asymmetry, ARP security and controlled live detection validation.

Filters used during the practical investigation are distinguished from supplementary investigative filters recommended for future use.

Wireshark display filters isolate relevant packet observations. They do not independently establish malicious activity or constitute a complete automated detection system.

## 2. Catalogue Objectives

\- Establish a reusable network investigation reference.

\- Document practical Wireshark display filters.

\- Support repeatable network threat hunting.

\- Identify relevant network protocol characteristics.

\- Support investigation of suspicious communication patterns.

\- Assist SOC alert triage.

\- Support packet-level detection validation.

\- Document investigative results and limitations.

\- Distinguish suspicious indicators from confirmed incidents.

## 3. Technical Environment

| Attribute | Description |
|---|---|
| Packet analysis platform | Wireshark 4.6.10 |
| Capture driver | Npcap 1.89 |
| Operating system | Microsoft Windows |
| Baseline capture interface | Wi-Fi |
| Controlled experiment interface | Loopback |
| Baseline capture packets | 310 |
| Baseline capture duration | Approximately 42 seconds |
| Supporting investigation tool | Windows PowerShell |
| Threat intelligence platform | VirusTotal |

## 4. Filter Classification

The catalogue uses three filter classifications.

| Classification | Meaning |
|---|---|
| Practical | Used during the completed laboratory investigation |
| Supplementary | Recommended for future investigations but not independently validated during this project |
| Template | Requires environment-specific values before execution |

Observed packet counts apply to the specific capture and filter conditions used during the laboratory.

They should not be interpreted as universal expected results.

## 5. Capture Filters and Display Filters

Wireshark supports two distinct filtering mechanisms.

### 5.1 Capture Filters

Capture filters determine which packets are collected during packet capture.

They use Berkeley Packet Filter syntax.

Example:

    tcp and host 127.0.0.1 and portrange 18080-18084

This capture filter was intended to restrict the controlled live experiment to selected loopback TCP communications.

However, it was not successfully applied during the experiment.

The resulting capture contained unrelated network traffic.

### 5.2 Display Filters

Display filters determine which previously captured packets are displayed for investigation.

Example:

    ip.addr == 127.0.0.1 && tcp

Display filters do not remove packets from the original capture.

A filtered Wireshark display must not be assumed to represent a sanitised capture file.

### 5.3 Operational Security

Raw packet captures may contain:

\- Private IP addresses.

\- Hardware addresses.

\- DNS queries.

\- Application identifiers.

\- Authentication information.

\- Session-related metadata.

\- Sensitive communication content.

Original unsanitised packet captures are excluded from public portfolio distribution.

## 6. Fundamental Protocol Filters

### NF-001: IPv4 Traffic

Classification: Supplementary.

Filter:

    ip

Purpose:

Display packets containing IPv4 protocol information.

Security application:

\- IPv4 endpoint identification.

\- External communication analysis.

\- Network traffic investigation.

Limitation:

Does not include IPv6-only communication.

### NF-002: IPv6 Traffic

Classification: Supplementary.

Filter:

    ipv6

Purpose:

Display packets containing IPv6 protocol information.

Security application:

\- IPv6 visibility.

\- IPv6 endpoint investigation.

\- Identification of communication outside IPv4-only monitoring.

### NF-003: TCP Traffic

Classification: Supplementary.

Filter:

    tcp

Purpose:

Display Transmission Control Protocol traffic.

Baseline protocol hierarchy observation: 253 TCP packets.

Security application:

\- Connection analysis.

\- Service discovery investigation.

\- Transport-layer anomaly investigation.

### NF-004: UDP Traffic

Classification: Supplementary.

Filter:

    udp

Purpose:

Display User Datagram Protocol traffic.

Baseline protocol hierarchy observation: 51 UDP packets.

Security application:

\- DNS investigation.

\- QUIC investigation.

\- UDP service discovery analysis.

\- Unclassified UDP traffic investigation.

### NF-005: TLS Traffic

Classification: Supplementary.

Filter:

    tls

Purpose:

Display packets dissected as Transport Layer Security.

Baseline protocol hierarchy observation: 89 TLS packets.

Limitation:

Encrypted traffic that Wireshark cannot identify as TLS may not be displayed.

### NF-006: QUIC Traffic

Classification: Supplementary.

Filter:

    quic

Purpose:

Display packets identified by Wireshark as QUIC.

Baseline protocol hierarchy observation: 29 QUIC packets.

Limitation:

Existing encrypted QUIC connections may not be conclusively identified when relevant handshake information is unavailable.

## 7. Network Endpoint Investigation

### NF-007: Specific IPv4 Endpoint

Classification: Practical.

Filter:

    ip.addr == 104.18.32.47

Purpose:

Display IPv4 packets involving the selected external endpoint.

Observed result: 44 packets.

Investigation context:

The selected endpoint represented the highest-volume external IPv4 communication within the baseline capture.

Security application:

\- Suspicious destination investigation.

\- Traffic isolation.

\- Communication directionality analysis.

\- Threat intelligence correlation.

### NF-008: Source IPv4 Address

Classification: Template.

Filter:

    ip.src == 192.0.2.10

Purpose:

Display packets originating from a selected IPv4 address.

The address is a documentation example and must be replaced with the relevant authorised investigation address.

### NF-009: Destination IPv4 Address

Classification: Template.

Filter:

    ip.dst == 198.51.100.10

Purpose:

Display packets directed towards a selected IPv4 address.

The address is a documentation example.

### NF-010: Specific Source and Destination Pair

Classification: Template.

Filter:

    ip.src == 192.0.2.10 && ip.dst == 198.51.100.10

Purpose:

Isolate one direction of communication between two selected IPv4 endpoints.

Security application:

\- Communication attribution.

\- Directional traffic analysis.

\- Incident investigation.

## 8. TCP Connection Initiation and Reconnaissance

### NF-011: Initial TCP SYN Packets

Classification: Practical.

Filter:

    tcp.flags.syn == 1 && tcp.flags.ack == 0

Purpose:

Identify initial TCP connection initiation packets.

Baseline observations:

\- Six initial SYN packets.

\- Four distinct external destination addresses.

\- All observed destination ports were TCP port 443.

Security application:

\- Network reconnaissance investigation.

\- Connection initiation analysis.

\- Potential port-scanning investigation.

Interpretation:

Multiple initial SYN packets do not independently establish port scanning.

Destination diversity, port diversity, timing, retransmissions and endpoint context must be considered.

### NF-012: TCP SYN-ACK Responses

Classification: Supplementary.

Filter:

    tcp.flags.syn == 1 && tcp.flags.ack == 1

Purpose:

Identify TCP connection acknowledgement responses.

Security application:

\- Connection establishment investigation.

\- Identification of responding services.

\- TCP handshake correlation.

A laboratory-specific version of this filter was used during the controlled live experiment.

### NF-013: TCP Reset Packets

Classification: Supplementary.

Filter:

    tcp.flags.reset == 1

Purpose:

Identify TCP reset packets.

Potential investigative applications:

\- Connection rejection.

\- Unexpected connection termination.

\- Service availability investigation.

\- Network troubleshooting.

Limitation:

TCP resets occur during both legitimate and suspicious network activity.

### NF-014: TCP FIN Packets

Classification: Supplementary.

Filter:

    tcp.flags.fin == 1

Purpose:

Identify TCP packets requesting connection termination.

Security application:

\- Connection lifecycle analysis.

\- Session termination investigation.

### NF-015: SYN Activity Involving a Selected Endpoint

Classification: Practical.

Filter:

    ip.addr == 104.18.32.47 &&

    tcp.flags.syn == 1 &&

    tcp.flags.ack == 0

Observed result: 0 packets.

Interpretation:

The selected historical communications did not contain observable initial TCP SYN packets.

The connections may have been established before packet capture began.

## 9. TCP Stream and Conversation Analysis

### NF-016: Selected TCP Stream

Classification: Practical.

Filter:

    tcp.stream == 5

Purpose:

Isolate the selected historical TCP conversation.

Observed result: 42 packets.

Investigation context:

The selected stream contained encrypted communication with an external Cloudflare address.

### NF-017: Secondary TCP Stream

Classification: Practical.

Filter:

    tcp.stream == 25

Observed result: 2 packets.

Investigation context:

The stream contained a single-byte outbound TCP payload and a corresponding inbound acknowledgement.

The exchange was investigated for possible connection maintenance and duplicate-data handling.

### NF-018: TLS Handshake Investigation Stream

Classification: Practical.

Filter:

    tcp.stream == 19

Observed result: 28 packets.

Purpose:

Investigate the TCP connection containing the selected TLS handshake.

### NF-019: Unclassified TCP Investigation Stream

Classification: Practical.

Filter:

    tcp.stream == 11

Observed result: 2 packets.

Investigation context:

The stream contained a single-byte TCP payload and a corresponding selective acknowledgement.

### NF-020: TCP Service Port Investigation

Classification: Supplementary.

Filter:

    tcp.port == 443

Purpose:

Display TCP communication involving port 443.

Limitation:

Port 443 does not independently establish HTTPS or TLS communication.

Applications may use nonstandard protocols on conventional service ports.

## 10. TCP Payload Analysis

### NF-021: Payload-Bearing TCP Packets

Classification: Supplementary.

Filter:

    tcp.len > 0

Purpose:

Display TCP packets containing transport-layer payload.

Security application:

\- Data transfer analysis.

\- Communication volume investigation.

\- Potential exfiltration investigation.

Limitation:

Observed segment payload lengths do not necessarily represent unique application data.

### NF-022: Selected Stream Payload Analysis

Classification: Practical.

Filter:

    tcp.stream == 5 && tcp.len > 0

Observed results:

| Metric | Result |
|---|---:|
| Payload-bearing packets | 24 |
| Outbound payload packets | 17 |
| Inbound payload packets | 7 |
| Outbound TCP payload | 17,947 bytes |
| Inbound TCP payload | 1,373 bytes |
| Total observed TCP payload | 19,320 bytes |
| Outbound-to-inbound ratio | 13.07:1 |

Security application:

\- Traffic asymmetry analysis.

\- Potential data exfiltration investigation.

\- Repeated payload structure investigation.

Disposition:

No confirmed unauthorised data transfer was established.

### NF-023: Outbound Payload Investigation

Classification: Template.

Filter:

    tcp.stream == 5 &&

    ip.dst == 104.18.32.47 &&

    tcp.len > 0

Purpose:

Isolate outbound payload-bearing packets within the selected historical stream.

The filter reconstructs the directional investigation using the public external address.

Historical outbound observations:

\- 17 payload-bearing packets.

\- 17,947 observed TCP payload bytes.

\- Two similar payload bursts.

### NF-024: Inbound Payload Investigation

Classification: Template.

Filter:

    tcp.stream == 5 &&

    ip.src == 104.18.32.47 &&

    tcp.len > 0

Purpose:

Isolate inbound payload-bearing packets within the selected historical stream.

Historical inbound observations:

\- Seven payload-bearing packets.

\- 1,373 observed TCP payload bytes.

\- TLS 1.2 application data.

### NF-025: Large TCP Segment Payloads

Classification: Supplementary.

Filter:

    tcp.len >= 1000

Purpose:

Identify relatively large TCP segment payloads.

Security application:

\- Data transfer investigation.

\- Payload distribution analysis.

Limitation:

Large TCP segments are common during legitimate application communication.

This filter is not an independent data exfiltration detector.

## 11. TCP Anomaly Investigation

### NF-026: TCP Retransmissions

Classification: Supplementary.

Filter:

    tcp.analysis.retransmission

Purpose:

Display packets identified by Wireshark as TCP retransmissions.

Potential causes:

\- Packet loss.

\- Network congestion.

\- Delayed acknowledgements.

\- Capture visibility limitations.

\- Transport-layer recovery.

Retransmissions were observed during the baseline investigation.

They were not independently classified as malicious activity.

### NF-027: Fast Retransmissions

Classification: Supplementary.

Filter:

    tcp.analysis.fast_retransmission

Purpose:

Identify packets classified as TCP fast retransmissions.

### NF-028: Duplicate TCP Acknowledgements

Classification: Supplementary.

Filter:

    tcp.analysis.duplicate_ack

Purpose:

Identify duplicate TCP acknowledgements.

Security application:

\- Transport-layer anomaly investigation.

\- Packet loss analysis.

\- Communication troubleshooting.

### NF-029: Out-of-Order TCP Segments

Classification: Supplementary.

Filter:

    tcp.analysis.out_of_order

Purpose:

Identify TCP segments classified as arriving out of order.

### NF-030: TCP Keepalive Investigation

Classification: Practical.

Filter:

    tcp.analysis.keep_alive

Purpose:

Identify packets classified by Wireshark as TCP keepalive probes.

No matching keepalive classification was identified for the selected unclassified TCP exchanges.

Limitation:

The absence of a Wireshark keepalive classification does not independently establish the application purpose of a packet.

### NF-031: TCP Keepalive Acknowledgements

Classification: Supplementary.

Filter:

    tcp.analysis.keep_alive_ack

Purpose:

Identify packets classified as TCP keepalive acknowledgements.

### NF-032: Combined TCP Analysis Indicators

Classification: Supplementary.

Filter:

    tcp.analysis.retransmission ||

    tcp.analysis.duplicate_ack ||

    tcp.analysis.out_of_order

Purpose:

Display selected transport-layer analysis indicators.

Limitation:

The combined filter is intended for investigative triage rather than automated malicious activity classification.

### NF-033: TCP Selective Acknowledgement Investigation

Classification: Supplementary.

Filter:

    tcp.options.sack

Purpose:

Identify packets containing TCP selective acknowledgement options.

Security application:

\- Duplicate-data investigation.

\- Transport-layer recovery analysis.

\- D-SACK investigation.

The practical investigation identified one D-SACK-related observation.

A dedicated D-SACK filter was used during the laboratory, but its exact expression is not reproduced here because the original filter text has not been independently reconciled.

Selective acknowledgement presence alone does not establish D-SACK behaviour.

Sequence numbers and acknowledgement ranges must be examined.

## 12. TLS Handshake Investigation

### NF-034: TLS Client Hello

Classification: Practical.

Filter:

    tls.handshake.type == 1

Purpose:

Identify TLS Client Hello messages.

Investigative attributes:

\- Offered TLS versions.

\- Cipher suites.

\- Server Name Indication.

\- Supported groups.

\- Signature algorithms.

\- Application-Layer Protocol Negotiation.

\- TLS fingerprint information.

### NF-035: TLS Server Hello

Classification: Practical.

Filter:

    tls.handshake.type == 2

Purpose:

Identify TLS Server Hello messages.

Investigative attributes:

\- Negotiated TLS version.

\- Selected cipher suite.

\- Selected key exchange parameters.

### NF-036: Client Hello for Selected Endpoint

Classification: Practical.

Filter:

    ip.addr == 104.18.32.47 &&

    tls.handshake.type == 1

Observed result: 0 packets.

Interpretation:

No TLS Client Hello was captured for the selected historical external communication.

This finding was consistent with possible pre-existing connections.

### NF-037: TLS Server Name Indication

Classification: Supplementary.

Filter:

    tls.handshake.extensions_server_name

Purpose:

Identify TLS handshake messages containing Server Name Indication.

Security application:

\- Destination domain identification.

\- DNS-to-TLS correlation.

\- Encrypted traffic investigation.

Limitation:

Server Name Indication may be unavailable or obscured by encryption mechanisms.

### NF-038: Specific TLS Server Name

Classification: Template.

Filter:

    tls.handshake.extensions_server_name ==

    "extension.femetrics.grammarly.io"

Purpose:

Identify TLS handshake messages containing the selected server name.

The domain was observed during the practical TLS investigation.

The exact expression is provided as a reusable investigative example.

### NF-039: TLS 1.3 Negotiation Investigation

Classification: Supplementary.

Filter:

    tls.handshake.type == 2 &&

    tls.handshake.extensions.supported_version == 0x0304

Purpose:

Identify Server Hello messages indicating TLS 1.3 through the supported versions extension.

Investigation context:

The selected practical handshake negotiated TLS 1.3.

Legacy version fields alone should not be used to determine the negotiated TLS version.

### NF-040: TLS Application Data

Classification: Supplementary.

Filter:

    tls.app_data

Purpose:

Identify packets containing TLS application data fields.

Limitation:

The presence of encrypted application data does not reveal its plaintext content.

## 13. TLS Fingerprint Investigation

### NF-041: JA3 Fingerprint Availability

Classification: Supplementary.

Filter:

    tls.handshake.ja3

Purpose:

Identify TLS handshake messages containing a generated JA3 fingerprint.

Security application:

\- TLS client fingerprinting.

\- Encrypted traffic clustering.

\- Threat intelligence enrichment.

### NF-042: Specific JA3 Fingerprint

Classification: Practical.

Filter:

    tls.handshake.ja3 ==

    "a03b4937b7cf223aed00b40c3c8b6f56"

Observed result: 1 matching packet.

Investigation context:

The selected fingerprint was associated with a TLS Client Hello observed in the baseline capture.

### NF-043: JA4 Fingerprint Availability

Classification: Supplementary.

Filter:

    tls.handshake.ja4

Purpose:

Identify TLS handshake messages containing JA4 fingerprint information.

### NF-044: Specific JA4 Fingerprint

Classification: Practical.

Filter:

    tls.handshake.ja4 ==

    "t13d1518h2_8daaf6152771_e2d80978ab2e"

Observed result: 3 matching packets.

Investigation context:

Three observed Client Hello messages shared the same JA4 fingerprint while exhibiting different JA3 fingerprints.

The observed JA3 differences were associated with TLS extension ordering.

### NF-045: JA3 Fingerprint Source String

Classification: Supplementary.

Filter:

    tls.handshake.ja3_full

Purpose:

Identify TLS handshake messages containing the JA3 source string.

The practical investigation examined JA3 source string characteristics to compare cipher suites, extensions, supported groups and point formats.

### Fingerprint Interpretation

TLS fingerprints are useful behavioural and protocol characteristics.

However:

\- Different applications may share fingerprints.

\- Applications may change fingerprints.

\- TLS extension ordering can affect JA3 values.

\- A fingerprint match does not independently establish malware identity.

\- A fingerprint match does not establish that two connections originate from the same process.

No automated TLS fingerprint detection engine was implemented during this project.

## 14. DNS Traffic Identification

### NF-046: Conventional DNS Traffic

Classification: Practical.

Filter:

    dns

Observed baseline result: 14 packets.

Purpose:

Display packets identified by the DNS protocol dissector.

### NF-047: DNS Queries Excluding mDNS

Classification: Practical.

Filter:

    dns.flags.response == 0 && !mdns

Observed result: 7 packets.

Purpose:

Identify conventional DNS queries while excluding multicast DNS.

### NF-048: DNS Responses Excluding mDNS

Classification: Practical.

Filter:

    dns.flags.response == 1 && !mdns

Observed result: 7 packets.

### NF-049: DNS and mDNS Scope Separation

Classification: Practical.

Filter:

    dns && !mdns

Observed result: 14 packets.

Investigation context:

The DNS response flag field can also be present in multicast DNS traffic.

Explicit scope separation helps prevent inaccurate query and response counts.

### NF-050: Multicast DNS

Classification: Supplementary.

Filter:

    mdns

Baseline protocol hierarchy observation: 4 packets.

Security application:

\- Local service discovery investigation.

\- Multicast communication analysis.

\- Local network visibility.

The observed mDNS activity involved service discovery communications.

## 15. DNS Query Type Investigation

### NF-051: DNS IPv4 Address Queries

Classification: Supplementary.

Filter:

    dns.flags.response == 0 &&

    dns.qry.type == 1 &&

    !mdns

Purpose:

Identify DNS A record queries.

Baseline observation: four conventional A record queries.

### NF-052: DNS IPv6 Address Queries

Classification: Supplementary.

Filter:

    dns.flags.response == 0 &&

    dns.qry.type == 28 &&

    !mdns

Purpose:

Identify DNS AAAA record queries.

### NF-053: DNS HTTPS Record Queries

Classification: Supplementary.

Filter:

    dns.flags.response == 0 &&

    dns.qry.type == 65 &&

    !mdns

Purpose:

Identify HTTPS resource record queries.

Baseline observation: three conventional HTTPS record queries.

### NF-054: DNS TXT Record Investigation

Classification: Practical.

Filter:

    dns && dns.flags.response == 0 &&

    dns.qry.type == 16

Observed result: 0 packets.

Security application:

\- DNS-based data transfer investigation.

\- Potential DNS tunnelling investigation.

Limitation:

TXT records have numerous legitimate applications, including email authentication and domain verification.

### NF-055: Unusual DNS Query Types

Classification: Practical.

Filter:

    dns && dns.flags.response == 0 &&

    !(dns.qry.type in {1, 28, 65})

Observed result: 0 packets for the investigated conventional DNS query population.

The excluded query types represent the selected expected query categories for this laboratory.

They do not represent a universal DNS security allowlist.

## 16. DNS Response Code Investigation

### NF-056: Nonzero DNS Response Codes

Classification: Supplementary.

Filter:

    dns.flags.response == 1 &&

    dns.flags.rcode != 0 &&

    !mdns

Purpose:

Identify DNS responses containing nonzero response codes.

Baseline observation:

No nonzero conventional DNS response codes were identified.

### NF-057: NXDOMAIN Responses

Classification: Supplementary.

Filter:

    dns.flags.response == 1 &&

    dns.flags.rcode == 3 &&

    !mdns

Purpose:

Identify DNS responses indicating that the queried domain name does not exist.

Security application:

\- Potential domain generation algorithm investigation.

\- Repeated failed resolution investigation.

\- DNS anomaly analysis.

Limitation:

NXDOMAIN responses also occur during legitimate browsing and application activity.

### NF-058: Successful Responses Without Answers

Classification: Supplementary.

Filter:

    dns.flags.response == 1 &&

    dns.flags.rcode == 0 &&

    dns.count.answers == 0 &&

    !mdns

Purpose:

Identify successful DNS responses containing no answer records.

Baseline observation:

One HTTPS query response contained no answer records and included authority information.

This observation was consistent with a NODATA response rather than NXDOMAIN.

## 17. DNS Transaction and Timing Investigation

### NF-059: DNS Queries With Correlated Responses

Classification: Practical.

Filter:

    dns && dns.response_in

Observed result: 7 packets.

Purpose:

Identify DNS queries for which Wireshark identified corresponding responses.

### NF-060: DNS Responses With Timing Information

Classification: Practical.

Filter:

    dns && dns.flags.response == 1 && dns.time

Observed result: 7 packets.

Observed timing summary:

| Metric | Result |
|---|---:|
| Minimum response time | 42.03 ms |
| Maximum response time | 162.21 ms |
| Mean response time | 84.34 ms |
| Median response time | 58.15 ms |

Security application:

\- DNS response performance analysis.

\- Transaction correlation.

\- Unusual DNS timing investigation.

### NF-061: Elevated DNS Response Time

Classification: Supplementary.

Filter:

    dns.time > 0.5

Purpose:

Identify DNS transactions with response times exceeding 500 milliseconds.

The threshold is illustrative.

Production thresholds should be established using representative DNS performance baselines.

### NF-062: DNS Retransmission Investigation

Classification: Supplementary.

Filter:

    dns.retransmission

Purpose:

Identify DNS messages classified as retransmissions.

No conventional DNS retransmissions were identified during the baseline investigation.

## 18. DNS Threat Hunting

### NF-063: Long DNS Query Names

Classification: Practical.

Filter:

    dns && dns.flags.response == 0 &&

    len(dns.qry.name) > 50

Observed result: 0 packets.

Security application:

\- Potential DNS tunnelling investigation.

\- Unusually long domain name identification.

\- Encoded query structure investigation.

Limitation:

Domain length alone does not establish DNS tunnelling.

### NF-064: Deep DNS Label Structure

Classification: Practical.

Filter:

    dns && dns.flags.response == 0 &&

    dns.qry.name matches "^([^.]+\\.){7}[^.]+$"

Purpose:

Identify queried domain names containing exactly eight nonempty labels.

Observed result: 1 packet.

Observed domain:

    msedge.b.tlu.dl.delivery.mp.microsoft.com

The domain contained eight labels and was consistent with Microsoft Edge delivery infrastructure.

No malicious domain classification was established.

### NF-065: DNS Query for a Selected Domain

Classification: Template.

Filter:

    dns.qry.name == "extension.femetrics.grammarly.io"

Purpose:

Isolate DNS transactions involving the selected domain.

The domain was observed during the practical investigation.

### NF-066: DNS Answer Address Correlation

Classification: Template.

Filter:

    dns.a == 52.200.120.96

Purpose:

Identify DNS A record answers containing the selected IPv4 address.

Practical investigation context:

A DNS response containing the selected address preceded a TCP connection and corresponding TLS Client Hello involving the same service.

### DNS Threat Hunting Interpretation

Reliable DNS threat hunting may require analysis of:

\- Query frequency.

\- Domain name length.

\- Label structure.

\- Query type distribution.

\- Response code distribution.

\- Query entropy.

\- Repeated communication timing.

\- Resolver behaviour.

\- Endpoint process attribution.

\- External domain reputation.

No automated DNS tunnelling or domain generation algorithm detector was implemented during this project.

## 19. ARP Security Investigation

### NF-067: All ARP Traffic

Classification: Practical.

Filter:

    arp

Observed result: 6 packets.

### NF-068: ARP Requests

Classification: Supplementary.

Filter:

    arp.opcode == 1

Purpose:

Identify ARP requests.

Baseline observation: three ARP requests.

### NF-069: ARP Replies

Classification: Practical.

Filter:

    arp.opcode == 2

Observed result: 3 packets.

Security application:

\- Address mapping investigation.

\- Hardware address consistency analysis.

\- Potential ARP impersonation investigation.

### NF-070: Duplicate Address Indicators

Classification: Practical.

Filter:

    arp.duplicate-address-detected

Observed result: 0 packets.

Purpose:

Identify duplicate-address indicators generated by the ARP dissector.

### NF-071: Gratuitous ARP Investigation

Classification: Practical.

Filter:

    arp.isgratuitous

Observed result: 0 packets.

Security application:

\- Unexpected address announcement investigation.

\- Local network mapping changes.

\- Potential ARP manipulation investigation.

Limitation:

Gratuitous ARP also supports legitimate network operations.

### NF-072: Selected ARP Sender Address

Classification: Template.

Filter:

    arp.src.proto_ipv4 == 192.0.2.10

Purpose:

Investigate ARP messages containing a selected sender IPv4 address.

Replace the documentation address with the authorised investigation address.

### NF-073: Selected ARP Hardware Address

Classification: Template.

Filter:

    arp.src.hw_mac == 02:00:00:00:00:01

Purpose:

Investigate ARP messages containing a selected sender hardware address.

The hardware address is an illustrative locally administered address.

Original workstation hardware addresses have been excluded from this catalogue.

### ARP Security Interpretation

The practical investigation identified:

\- Three ARP requests.

\- Three ARP replies.

\- One consistent responding workstation hardware address.

\- Zero observed conflicting workstation mappings.

\- Zero duplicate-address indicators.

\- Zero gratuitous ARP indicators.

No confirmed ARP poisoning was established within the capture scope.

## 20. Unclassified UDP and QUIC Investigation

### NF-074: Generic UDP Data

Classification: Practical.

Filter:

    udp && data

Observed result: 4 packets.

Investigation context:

The packets involved an external Google address communicating over UDP port 443.

### NF-075: UDP Port 443

Classification: Supplementary.

Filter:

    udp.port == 443

Purpose:

Identify UDP communication involving port 443.

Security application:

\- QUIC investigation.

\- Encrypted UDP communication analysis.

\- Application protocol investigation.

Limitation:

UDP port 443 does not independently establish QUIC communication.

### NF-076: Selected External UDP Endpoint

Classification: Template.

Filter:

    ip.addr == 142.251.152.119 &&

    udp.port == 443

Purpose:

Isolate UDP port 443 communication involving the selected external address.

The expression reconstructs the relevant practical investigation scope.

### NF-077: QUIC Classification Within Selected UDP Traffic

Classification: Template.

Filter:

    ip.addr == 142.251.152.119 &&

    udp.port == 443 &&

    quic

Practical investigation outcome:

The four selected generic UDP packets were not conclusively classified as QUIC by Wireshark.

### NF-078: UDP Payload Byte Comparison

Classification: Template.

Filter:

    udp && udp.payload[1:8] ==

    00:11:22:33:44:55:66:77

Purpose:

Identify UDP packets containing a selected eight-byte sequence beginning at payload offset one.

The displayed byte sequence is illustrative and must be replaced with the authorised investigation value.

The original candidate connection identifier has been excluded for privacy.

Practical investigation outcome:

Two outbound packets shared a matching eight-byte sequence.

The sequence was investigated as a possible QUIC connection identifier.

The original handshake and definitive connection identifier interpretation were unavailable.

Final protocol assessment: Probable QUIC with moderate confidence.

## 21. Unclassified TCP Traffic

### NF-079: Generic TCP Data

Classification: Practical.

Filter:

    tcp && data

Observed result: 1 packet.

Investigation context:

The selected packet contained one byte of TCP payload and involved external TCP port 5228.

### NF-080: Single-Byte TCP Payloads

Classification: Supplementary.

Filter:

    tcp.len == 1

Purpose:

Identify TCP segments containing exactly one byte of payload.

Security application:

\- Connection maintenance investigation.

\- Duplicate-data analysis.

\- Unclassified transport-layer traffic investigation.

Limitation:

Single-byte payloads do not independently establish malicious communication.

### NF-081: TCP Port 5228

Classification: Supplementary.

Filter:

    tcp.port == 5228

Purpose:

Identify TCP communication involving port 5228.

The selected practical communication was consistent with possible Google service activity.

Specific application attribution was not established.

## 22. Controlled Loopback Connection Validation

### NF-082: Initial Single-Connection Isolation

Classification: Practical.

Filter:

    tcp.port == 60566 &&

    tcp.port == 18080 &&

    ip.src == 127.0.0.1 &&

    ip.dst == 127.0.0.1

Observed result: 7 packets.

Investigation context:

The initial controlled loopback experiment verified:

\- TCP SYN.

\- TCP SYN-ACK.

\- Final handshake ACK.

\- Graceful connection termination.

The corresponding Windows Filtering Platform investigation identified two security event records representing one logical connection.

### NF-083: Controlled Live Initial SYN Validation

Classification: Practical.

Filter:

    ip.src == 127.0.0.1 &&

    ip.dst == 127.0.0.1 &&

    tcp.dstport >= 18080 &&

    tcp.dstport <= 18084 &&

    tcp.flags.syn == 1 &&

    tcp.flags.ack == 0

Observed result: 5 packets.

Observed frame identifiers:

| Destination port | Frame |
|---:|---:|
| 18080 | 15009 |
| 18081 | 15480 |
| 18082 | 15984 |
| 18083 | 16480 |
| 18084 | 16980 |

### NF-084: Controlled Live SYN-ACK Validation

Classification: Practical.

Filter:

    ip.src == 127.0.0.1 &&

    ip.dst == 127.0.0.1 &&

    tcp.srcport >= 18080 &&

    tcp.srcport <= 18084 &&

    tcp.flags.syn == 1 &&

    tcp.flags.ack == 1

Observed result: 5 packets.

Observed frame identifiers:

| Source port | Frame |
|---:|---:|
| 18080 | 15010 |
| 18081 | 15481 |
| 18082 | 15986 |
| 18083 | 16481 |
| 18084 | 16981 |

### NF-085: Controlled Live Final ACK Validation

Classification: Practical.

Filter:

    ip.src == 127.0.0.1 &&

    ip.dst == 127.0.0.1 &&

    tcp.dstport >= 18080 &&

    tcp.dstport <= 18084 &&

    tcp.flags == 0x0010 &&

    tcp.seq == 1 &&

    tcp.ack == 1 &&

    tcp.len == 0

Observed result: 5 packets.

Observed frame identifiers:

| Destination port | Frame |
|---:|---:|
| 18080 | 15011 |
| 18081 | 15482 |
| 18082 | 15988 |
| 18083 | 16482 |
| 18084 | 16982 |

This filter relied on the relative TCP sequence and acknowledgement numbering observed during the controlled experiment.

It is not a universal standalone filter for identifying every final TCP handshake acknowledgement.

### NF-086: Controlled Laboratory Port Range

Classification: Supplementary.

Filter:

    ip.src == 127.0.0.1 &&

    ip.dst == 127.0.0.1 &&

    tcp &&

    (

        (tcp.dstport >= 18080 && tcp.dstport <= 18084) ||

        (tcp.srcport >= 18080 && tcp.srcport <= 18084)

    )

Purpose:

Display bidirectional TCP communication involving the selected laboratory service port range.

Additional source port and timing constraints may be required to isolate the exact experimental connections.

## 23. Live Detection Validation Summary

| Validation category | Observed result |
|---|---:|
| Initial SYN packets | 5 |
| SYN-ACK responses | 5 |
| Final ACK packets | 5 |
| Verified handshake packets | 15 |
| Verified logical TCP connections | 5 |
| Retrieved WFP Event ID 5156 records | 259 |
| Matching laboratory security events | 10 |
| Correlated logical connections | 5 |
| Generated detection alerts | 1 |

The packet-level investigation independently validated the controlled network activity.

The PowerShell detection function consumed normalised Windows Filtering Platform telemetry rather than Wireshark display filter output.

The generated alert was dispositioned as benign laboratory activity.

## 24. Threat Hunting Use Case Matrix

| Use case | Relevant filter identifiers |
|---|---|
| Endpoint investigation | NF-007 to NF-010 |
| Potential network reconnaissance | NF-011 to NF-015 |
| TCP conversation investigation | NF-016 to NF-020 |
| Potential data exfiltration | NF-021 to NF-025 |
| TCP anomaly investigation | NF-026 to NF-033 |
| TLS handshake analysis | NF-034 to NF-040 |
| TLS fingerprint investigation | NF-041 to NF-045 |
| DNS traffic identification | NF-046 to NF-050 |
| DNS query type investigation | NF-051 to NF-055 |
| DNS response anomaly investigation | NF-056 to NF-058 |
| DNS timing investigation | NF-059 to NF-062 |
| DNS threat hunting | NF-063 to NF-066 |
| ARP security investigation | NF-067 to NF-073 |
| Unclassified UDP and QUIC | NF-074 to NF-078 |
| Unclassified TCP investigation | NF-079 to NF-081 |
| Controlled live detection validation | NF-082 to NF-086 |

## 25. MITRE ATT&CK Investigative Context

| Investigation category | Potential ATT&CK context |
|---|---|
| Network reconnaissance | T1046 - Network Service Discovery |
| DNS communication investigation | T1071.004 - DNS |
| Web-based communication investigation | T1071.001 - Web Protocols |
| Potential exfiltration investigation | T1041 - Exfiltration Over C2 Channel |
| ARP manipulation investigation | T1557.002 - ARP Cache Poisoning |

These mappings describe possible investigative contexts.

They do not establish that the corresponding adversary techniques occurred during the laboratory.

The project did not implement automated detection coverage for every listed technique.

## 26. Wireshark Statistical Investigation Tools

Display filters were complemented by Wireshark statistical analysis.

### 26.1 Protocol Hierarchy

    Statistics > Protocol Hierarchy

Purpose:

Identify protocol distribution and prioritise unusual or unclassified traffic.

### 26.2 Endpoints

    Statistics > Endpoints

Purpose:

Identify observed network addresses and transport-layer endpoints.

### 26.3 Conversations

    Statistics > Conversations

Purpose:

Investigate communication relationships, packet counts, byte volumes and communication duration.

### 26.4 Follow TCP Stream

    Analyze > Follow > TCP Stream

Purpose:

Examine communication belonging to a selected TCP conversation.

Encrypted application content may remain unreadable without appropriate decryption material.

### 26.5 DNS Statistics

    Statistics > DNS

Purpose:

Investigate DNS query and response distributions, response timing and related protocol characteristics.

### 26.6 I/O Graphs

    Statistics > I/O Graphs

Classification: Supplementary investigative technique.

Purpose:

Visualise traffic volume and communication timing across a capture.

I/O graphs were not independently validated as an automated detection mechanism during this project.

## 27. Recommended SOC Investigation Workflow

1\. Establish the capture scope and observation interval.

2\. Examine protocol hierarchy statistics.

3\. Identify relevant endpoints and conversations.

4\. Select appropriate display filters.

5\. Validate source and destination addresses.

6\. Examine transport-layer connection characteristics.

7\. Investigate application protocol information.

8\. Measure relevant communication timing and volume.

9\. Correlate DNS and encrypted communication metadata.

10\. Enrich selected indicators with threat intelligence.

11\. Investigate associated endpoint processes.

12\. Identify evidence gaps and alternative explanations.

13\. Assign an evidence-based security disposition.

14\. Document findings and preserve authorised evidence.

## 28. Filter Validation Requirements

Before using supplementary filters in operational investigations:

\- Confirm compatibility with the installed Wireshark version.

\- Verify protocol field availability.

\- Check display filter syntax.

\- Confirm the intended packet selection scope.

\- Validate results against known packet examples.

\- Account for missing or incomplete packet captures.

\- Review directionality and protocol assumptions.

\- Record the observation interval.

\- Document the expected and actual results.

A syntactically valid display filter does not guarantee correct investigative interpretation.

The supplementary filters in this catalogue have not all been independently executed.

## 29. False-Positive Considerations

Potentially suspicious packet characteristics may have legitimate explanations.

Examples include:

\- Multiple TCP SYN packets during ordinary application activity.

\- Large outbound transfers during cloud synchronisation.

\- Repeated communications during application telemetry.

\- Long DNS names used by legitimate service providers.

\- TXT queries supporting email authentication.

\- TCP retransmissions caused by network conditions.

\- Gratuitous ARP during legitimate network configuration changes.

\- Encrypted UDP communication involving QUIC.

\- Shared TLS fingerprints across unrelated applications.

Investigative context and corroborating evidence are required before classifying these observations as malicious.

## 30. Investigation Limitations

\- Display filters depend on available packet visibility.

\- Missing handshakes may limit protocol identification.

\- Encrypted traffic may prevent application content inspection.

\- Capture duration limits behavioural analysis.

\- Packet loss and capture position may affect observations.

\- Wireshark analysis indicators depend on available conversation context.

\- TLS fingerprints do not uniquely identify applications.

\- DNS indicators do not independently establish malicious communication.

\- Network captures do not always provide endpoint process attribution.

\- Port numbers do not independently establish application protocols.

\- Display filters do not provide persistent detection state.

\- Supplementary filters require independent validation.

\- No automated DNS, TLS fingerprint or ARP threat detection engine was implemented.

\- Production detection accuracy was not evaluated.

## 31. Privacy and Evidence Handling

Public portfolio documentation excludes:

\- Original private workstation IP addresses.

\- Original hardware addresses.

\- Personal filesystem paths.

\- User account identifiers.

\- Original candidate QUIC connection identifiers.

\- Unsanitised packet captures.

\- Unreviewed security event exports.

Public external infrastructure addresses and local loopback addresses are retained where necessary to explain the documented investigations.

Evidence screenshots must be reviewed and sanitised before publication.

## 32. Reference Resources

Official Wireshark User Guide:

https://www.wireshark.org/docs/wsug_html_chunked/

Official Wireshark Display Filter Reference:

https://www.wireshark.org/docs/dfref/

MITRE ATT&CK Enterprise:

https://attack.mitre.org/

These resources are provided for future reference and supplementary filter verification.

They were not independently rechecked during preparation of this catalogue.

## 33. Demonstrated Technical Competencies

The practical investigations demonstrated experience in:

\- Wireshark display filter construction.

\- Network protocol analysis.

\- TCP connection investigation.

\- TCP handshake validation.

\- Network reconnaissance investigation.

\- Transport-layer anomaly analysis.

\- TCP stream investigation.

\- Traffic directionality analysis.

\- Potential data exfiltration investigation.

\- TLS handshake inspection.

\- JA3 and JA4 fingerprint analysis.

\- DNS transaction correlation.

\- DNS response timing analysis.

\- DNS threat hunting.

\- ARP mapping consistency investigation.

\- Unclassified UDP traffic analysis.

\- Probable QUIC identification.

\- Packet-level detection validation.

\- Security telemetry correlation.

\- Evidence-based SOC alert triage.

These competencies were demonstrated within an independent cybersecurity laboratory environment.

## 34. Catalogue Summary

| Catalogue attribute | Result |
|---|---|
| Numbered display filter entries | 86 |
| Capture filter example | 1 |
| Network investigation categories | Multiple |
| Practical filter observations | Documented |
| Supplementary filter examples | Included |
| Environment-specific templates | Included |
| MITRE ATT&CK investigative context | Included |
| Controlled live detection validation | Completed |
| Supplementary filter execution | Not fully validated |
| Production detection accuracy | Not evaluated |

## 35. Conclusion

This catalogue establishes a reusable reference for network traffic analysis, security investigations and SOC threat hunting.

It documents practical Wireshark filters alongside supplementary investigative examples and environment-specific templates.

The catalogue supports structured investigation of network reconnaissance, TCP communication, encrypted traffic, DNS behaviour, ARP activity and unclassified network communications.

The controlled live experiment demonstrated independent packet-level validation of five TCP connections associated with the implemented PowerShell detection prototype.

The catalogue maintains a distinction between packet filtering, suspicious behavioural indicators, automated detection logic and confirmed malicious activity.

Practical filter documentation: Completed.

Supplementary filter catalogue: Completed with stated validation limitations.

Controlled live packet validation: PASS.

Confirmed malicious activity: None established within the investigation scope.

\---

Independent Cybersecurity Portfolio Project | November 2026


# Network Baseline Analysis

## 1. Overview

This report documents the establishment and investigation of a network traffic baseline using Wireshark within an authorised Windows workstation environment.

The objective was to understand observed network communication patterns, establish protocol-level visibility and identify anomalies requiring further security investigation.

The baseline provides foundational context for subsequent threat hunting, network forensics and behavioural detection engineering activities.

## 2. Investigation Objectives

\- Establish an initial network traffic baseline.

\- Identify dominant network and transport protocols.

\- Analyse network endpoints and communication patterns.

\- Examine inbound and outbound traffic distributions.

\- Identify unusual network behaviour.

\- Prioritise suspicious communications for further investigation.

\- Distinguish observed anomalies from confirmed security threats.

## 3. Capture Environment

| Attribute | Description |
|---|---|
| Operating system | Microsoft Windows |
| Packet analysis tool | Wireshark 4.6.10 |
| Packet capture driver | Npcap 1.89 |
| Capture interface | Wi-Fi |
| Capture method | Passive network monitoring |
| Capture duration | Approximately 42 seconds |
| Captured packets | 310 |
| Reported dropped packets | 0 |
| Captured frame bytes | 78,066 |
| Average observed throughput | Approximately 14 kbps |

The capture was conducted on an authorised workstation without intentionally generating malicious network traffic.

The original packet capture is retained outside the public repository to protect sensitive network and application information.

## 4. Protocol Hierarchy Analysis

Wireshark Protocol Hierarchy Statistics were used to establish the distribution of observed network protocols.

### 4.1 Network Layer Distribution

| Protocol | Packets | Percentage of capture |
|---|---:|---:|
| IPv4 | 302 | 97.42% |
| IPv6 | 2 | 0.65% |
| ARP | 6 | 1.94% |
| Total | 310 | 100% |

Minor percentage differences may occur due to rounding.

IPv4 represented the dominant network-layer protocol within the observed environment.

### 4.2 Transport Protocol Distribution

| Protocol | Packets | Percentage of capture |
|---|---:|---:|
| TCP | 253 | 81.61% |
| UDP | 51 | 16.45% |
| ARP (non-IP traffic) | 6 | 1.94% |
| Total | 310 | 100% |

TCP accounted for the majority of observed communications.

UDP traffic included conventional DNS, multicast DNS, QUIC and initially unclassified application data.

### 4.3 Application and Supporting Protocols

| Protocol | Packets | Observed protocol bytes |
|---|---:|---:|
| TLS | 89 | 47,963 |
| QUIC | 29 | 13,584 |
| DNS | 14 | 1,482 |
| mDNS | 4 | 308 |
| Unclassified UDP data | 4 | 164 |
| Unclassified TCP data | 1 | 1 |

Protocol hierarchy statistics represent different encapsulation layers and should not be treated as mutually exclusive traffic categories.

TLS and QUIC accounted for approximately 78.84% of total captured frame bytes when their reported protocol-byte counts were combined and compared with the total capture size.

This ratio describes observed protocol-byte volume and does not represent the percentage of encrypted application payload.

## 5. Network Endpoint Analysis

Wireshark Endpoint Statistics were used to identify observed network communication endpoints.

### 5.1 Endpoint Distribution

| Endpoint category | Observed count |
|---|---:|
| Ethernet | 4 |
| IPv4 | 23 |
| IPv6 | 2 |
| TCP | 45 |
| UDP | 16 |

Transport-layer endpoints represent address and port combinations rather than individual physical devices.

### 5.2 IPv4 Endpoint Classification

| Address classification | Count |
|---|---:|
| Public IPv4 addresses | 20 |
| Private IPv4 addresses | 2 |
| Multicast IPv4 addresses | 1 |
| Total | 23 |

The observed IPv4 communications primarily involved the local workstation, its local network infrastructure and external service endpoints.

The local workstation's private IP address has been omitted from this report for privacy protection.

### 5.3 Local Workstation Traffic Distribution

| Metric | Observed result |
|---|---:|
| Total IPv4 packets involving workstation | 300 |
| Transmitted packets | 139 |
| Received packets | 161 |
| Approximate transmitted bytes | 44 kB |
| Approximate received bytes | 33 kB |
| Approximate outbound-to-inbound byte ratio | 1.33:1 |

The workstation transmitted fewer packets than it received but generated a greater approximate outbound byte volume.

This asymmetry was identified as an observation requiring contextual analysis rather than evidence of data exfiltration.

## 6. External Endpoint Analysis

The following external IPv4 endpoints were prioritised according to their observed communication volumes.

| External IPv4 address | Approximate total traffic |
|---|---:|
| 104.18.32.47 | 22 kB |
| 52.200.120.96 | 20 kB |
| 102.132.104.60 | 15 kB |
| 143.204.4.121 | 6 kB |
| 104.18.39.21 | 4 kB |

Traffic volumes are approximate because the Wireshark statistics interface displayed rounded values.

The endpoint 104.18.32.47 was selected for further investigation due to its relatively high outbound traffic volume.

External endpoint volume alone was not considered sufficient evidence of suspicious or malicious activity.

## 7. Network Conversation Analysis

Wireshark Conversation Statistics were used to evaluate communication relationships between network endpoints.

### 7.1 Conversation Distribution

| Conversation category | Count |
|---|---:|
| Ethernet | 3 |
| IPv4 | 22 |
| IPv6 | 1 |
| TCP | 26 |
| UDP | 11 |

Conversation counts represent communication relationships at different protocol layers.

A single IPv4 conversation can contain multiple transport-layer conversations.

### 7.2 Selected IPv4 Conversations

| External endpoint | Packets | Approximate duration |
|---|---:|---:|
| 104.18.32.47 | 44 | 40.85 seconds |
| 52.200.120.96 | 46 | 1.57 seconds |
| 102.132.104.60 | 33 | 8.75 seconds |
| 143.204.4.121 | 21 | 0.50 seconds |
| 104.18.39.21 | 31 | 40.47 seconds |

Conversation duration represents the interval between the first and last observed packets within the capture.

It does not necessarily represent the complete lifetime of an established network connection.

### 7.3 Selected Conversation Investigation

The IPv4 conversation involving 104.18.32.47 contained:

\- 44 observed packets.

\- 21 outbound packets.

\- 23 inbound packets.

\- Approximately 19 kB of outbound traffic.

\- Approximately 3 kB of inbound traffic.

\- An observed conversation duration of approximately 40.85 seconds.

The outbound-heavy communication pattern was selected for further TCP stream analysis and threat intelligence enrichment.

The baseline alone did not establish whether the traffic represented legitimate application behaviour, automated communication or suspicious activity.

## 8. TCP Connection Initiation Analysis

The following Wireshark display filter was applied to identify initial TCP connection attempts:

    tcp.flags.syn == 1 && tcp.flags.ack == 0

### Observed Results

| Metric | Result |
|---|---:|
| Initial SYN packets | 6 |
| Distinct external destination IP addresses | 4 |
| Distinct destination ports | 1 |
| Observed destination port | 443 |

All six observed initial TCP connection attempts targeted destination port 443.

The observed pattern did not satisfy a multi-destination-port scanning hypothesis.

However, the limited observation period does not exclude other scanning behaviours outside the capture window.

## 9. DNS Baseline Analysis

Conventional DNS traffic was separated from multicast DNS traffic to avoid combining different communication mechanisms.

| Metric | Result |
|---|---:|
| Conventional DNS queries | 7 |
| Conventional DNS responses | 7 |
| Correlated query-response pairs | 7 |
| Multicast DNS packets | 4 |
| Unanswered conventional DNS queries | 0 |
| Non-zero DNS response codes | 0 |
| Average conventional DNS response latency | 84.34 ms |

One DNS response returned a successful response code without answer records for the requested record type.

This was distinguished from a domain resolution failure.

No confirmed DNS tunnelling or command-and-control behaviour was established during the baseline observation period.

Detailed DNS analysis is documented separately in the DNS threat hunting report.

## 10. ARP Baseline Analysis

ARP traffic was examined to establish observable local address resolution behaviour.

| Metric | Result |
|---|---:|
| Total ARP packets | 6 |
| ARP requests | 3 |
| ARP replies | 3 |
| Conflicting sender MAC mappings observed | 0 |
| Duplicate-address indicators | 0 |
| Gratuitous ARP indicators | 0 |

The observed ARP exchanges exhibited consistent address mappings within the capture.

No confirmed ARP poisoning or spoofing activity was established.

Private IP addresses and MAC addresses have been excluded from this report.

## 11. Network Anomaly Identification

The following observations were identified for additional investigation.

| Observation | Investigative hypothesis | Priority |
|---|---|---|
| Outbound-heavy TCP communication | Potential unusual data transfer | Medium |
| TCP retransmissions | Network impairment or abnormal communication | Low |
| Duplicate acknowledgements | Packet duplication or transport-layer behaviour | Low |
| Unclassified UDP traffic | Unrecognised or encrypted application protocol | Medium |
| One-byte unclassified TCP payload | Connection maintenance or duplicate data | Low |
| TLS fingerprint variation | Client implementation or extension ordering differences | Low |

Investigation priorities were assigned for laboratory triage purposes.

They do not represent confirmed incident severity classifications.

## 12. Baseline Findings and Dispositions

| Investigation area | Assessment |
|---|---|
| Dominant transport protocol | TCP |
| Dominant network protocol | IPv4 |
| Encrypted protocol activity | TLS and QUIC observed |
| Initial TCP connection attempts | Consistent with observed HTTPS-port communication |
| Outbound traffic asymmetry | Further investigation required |
| DNS resolution | All seven conventional queries correlated with responses |
| ARP address consistency | No observed conflicting mappings |
| Unclassified UDP traffic | Further protocol identification required |
| Unclassified TCP traffic | Further sequence and acknowledgement analysis required |
| Confirmed malicious activity | None established within baseline scope |

The baseline established a structured foundation for subsequent investigative activities.

## 13. Evidence Register

| Evidence reference | Description |
|---|---|
| 06 | Protocol hierarchy analysis |
| 07 | IPv4 endpoint analysis |
| 08 | IPv4 conversation analysis |
| 11 | Historical TCP conversation analysis |
| 13 | Outbound payload timing analysis |
| 14 | Inbound payload analysis |
| 16 | ARP address mapping analysis |
| 17 | ARP sender MAC consistency validation |
| 20 | Unclassified UDP traffic analysis |
| 32 | Unclassified TCP packet analysis |

Evidence references identify laboratory artefacts and remain subject to availability verification, sanitisation and privacy review before public distribution.

## 14. Investigation Limitations

The following limitations apply to the established baseline:

\- The capture duration was approximately 42 seconds.

\- Only the selected network interface was monitored.

\- The capture may contain connections established before monitoring began.

\- Encrypted application payloads were not decrypted.

\- Historical process attribution was incomplete.

\- Some traffic volumes were rounded by the statistics interface.

\- The baseline does not represent long-term workstation behaviour.

\- The absence of observed malicious activity does not establish the absence of compromise.

\- Reported zero packet drops do not guarantee complete visibility of all network activity.

## 15. Recommendations

1\. Extend baseline monitoring across multiple observation periods.

2\. Establish normal communication patterns for individual applications.

3\. Correlate packet captures with process-level security telemetry.

4\. Monitor changes in destination ports and external endpoints.

5\. Investigate unusual outbound traffic using multiple independent indicators.

6\. Establish historical DNS and connection telemetry where appropriate.

7\. Develop behavioural detection thresholds using representative traffic.

8\. Apply privacy-aware packet capture and evidence retention procedures.

## 16. Conclusion

The network baseline investigation successfully established protocol-level visibility across 310 captured packets, 23 IPv4 endpoints and 26 TCP conversations.

The investigation identified several observations requiring additional analysis, including outbound-heavy communications, unclassified application traffic and transport-layer anomalies.

These observations were treated as investigative hypotheses rather than confirmed security incidents.

The baseline provided the foundation for subsequent TCP and TLS analysis, DNS threat hunting, external threat intelligence research, endpoint investigation and behavioural detection engineering.

**Baseline acquisition:** PASS.

**Protocol hierarchy analysis:** PASS.

**Endpoint and conversation analysis:** PASS.

**Confirmed malicious activity:** None established within the baseline scope.

\---

Independent Cybersecurity Portfolio Project | November 2026


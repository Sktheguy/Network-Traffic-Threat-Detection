# Network Endpoint and Conversation Security Analysis

## 1. Executive Summary

This report documents a network endpoint and conversation security investigation conducted using Wireshark, PowerShell and supporting endpoint security tools within an authorised Windows workstation environment.

The investigation examined network endpoint distributions, communication relationships, traffic volumes, asymmetric data transfers, Address Resolution Protocol activity and unclassified transport-layer communications.

The baseline investigation identified 23 IPv4 endpoints, 22 IPv4 conversations, 26 TCP conversations and 11 UDP conversations.

A selected encrypted TCP stream exhibited an outbound-to-inbound payload ratio of approximately 13.07:1. This observation was investigated as a potential security anomaly through packet analysis, communication timing, threat intelligence and endpoint attribution.

Additional investigations examined ARP address mapping consistency, unclassified UDP communications and a TCP duplicate-segment acknowledgement.

No confirmed data exfiltration, ARP poisoning, malicious command-and-control communication or endpoint compromise was established within the investigation scope.

## 2. Investigation Objectives

\- Identify active network endpoints.

\- Establish network conversation distributions.

\- Analyse communication volumes and directionality.

\- Identify high-volume external destinations.

\- Investigate asymmetric network communications.

\- Evaluate potential data exfiltration indicators.

\- Investigate possible command-and-control communication.

\- Correlate network observations with endpoint processes.

\- Verify executable digital signatures.

\- Investigate ARP mapping consistency.

\- Examine unclassified TCP and UDP traffic.

\- Establish evidence-based security dispositions.

## 3. Technical Environment

| Attribute | Description |
|---|---|
| Operating system | Microsoft Windows |
| Packet analysis tool | Wireshark 4.6.10 |
| Capture driver | Npcap 1.89 |
| Capture interface | Wi-Fi |
| Endpoint investigation tool | Windows PowerShell |
| Threat intelligence platform | VirusTotal |
| Baseline capture duration | Approximately 42 seconds |
| Baseline packet count | 310 |
| Reported capture drops | 0 |
| Investigation method | Passive analysis and local endpoint inspection |

Private workstation addresses, hardware identifiers and personal filesystem paths have been excluded from this report.

## 4. Network Endpoint Identification

Wireshark endpoint statistics were examined to establish the distribution of observed network addresses and transport-layer endpoints.

The investigation used the following Wireshark interface:

    Statistics > Endpoints

### 4.1 Endpoint Distribution

| Endpoint category | Observed count |
|---|---:|
| Ethernet endpoints | 4 |
| IPv4 endpoints | 23 |
| IPv6 endpoints | 2 |
| TCP endpoints | 45 |
| UDP endpoints | 16 |

Transport-layer endpoint counts represent address and port combinations rather than individual physical devices.

Endpoint counts across protocol categories should not be added together to estimate the number of unique devices.

### 4.2 IPv4 Address Classification

| Address category | Count |
|---|---:|
| Public IPv4 addresses | 20 |
| Private IPv4 addresses | 2 |
| Multicast IPv4 addresses | 1 |
| Total | 23 |

The observed distribution reflected communication between the local workstation, local network infrastructure and external service destinations.

## 5. Local Workstation Traffic Analysis

The local workstation participated in 300 observed IPv4 packets.

| Traffic direction | Packets | Approximate volume |
|---|---:|---:|
| Transmitted | 139 | 44 kB |
| Received | 161 | 33 kB |
| Total | 300 | 77 kB |

The approximate transmitted-to-received volume ratio was 1.33:1.

This observation represents a short-duration traffic baseline rather than an established long-term behavioural profile.

The displayed traffic volumes were rounded by Wireshark.

## 6. External Endpoint Traffic Distribution

External IPv4 endpoints were ranked by observed communication volume.

| External endpoint | Approximate traffic volume |
|---|---:|
| 104.18.32.47 | 22 kB |
| 52.200.120.96 | 20 kB |
| 102.132.104.60 | 15 kB |
| 143.204.4.121 | 6 kB |
| 104.18.39.21 | 4 kB |

The highest-volume external endpoint was selected for additional investigation.

High communication volume was treated as an investigative prioritisation criterion rather than an independent indicator of malicious activity.

## 7. Network Conversation Analysis

Wireshark conversation statistics were examined using:

    Statistics > Conversations

### 7.1 Conversation Distribution

| Conversation category | Observed count |
|---|---:|
| Ethernet | 3 |
| IPv4 | 22 |
| IPv6 | 1 |
| TCP | 26 |
| UDP | 11 |

A conversation represents communication between two endpoints within the relevant protocol layer.

Multiple TCP conversations may exist within a single IPv4 conversation.

### 7.2 External IPv4 Conversations

| External destination | Packets | Approximate volume | Duration |
|---|---:|---:|---:|
| 104.18.32.47 | 44 | 22 kB | 40.85 seconds |
| 52.200.120.96 | 46 | 20 kB | 1.57 seconds |
| 102.132.104.60 | 33 | 15 kB | 8.75 seconds |
| 143.204.4.121 | 21 | 6 kB | 0.50 seconds |
| 104.18.39.21 | 31 | 4 kB | 40.47 seconds |

These observations describe captured communication relationships.

They do not independently establish which endpoint initiated every historical connection.

## 8. High-Priority External Endpoint Investigation

### 8.1 Selected Endpoint

    104.18.32.47

The endpoint was selected because it represented the highest observed external IPv4 communication volume and exhibited outbound traffic asymmetry.

### 8.2 Traffic Isolation

    ip.addr == 104.18.32.47

Observed matching packets: 44.

All matching packets were associated with TCP port 443 communications.

### 8.3 Conversation Characteristics

| Attribute | Observed result |
|---|---|
| External destination | 104.18.32.47 |
| Transport protocol | TCP |
| External service port | 443 |
| Total packets | 44 |
| Outbound packets | 21 |
| Inbound packets | 23 |
| Approximate outbound volume | 19 kB |
| Approximate inbound volume | 3 kB |
| Observed duration | 40.85 seconds |
| Reported outbound rate | 3737 bits per second |
| Reported inbound rate | 514 bits per second |

The displayed byte volumes were rounded.

The reported traffic rates provide an additional indication of directional asymmetry.

## 9. Historical Connection Establishment Investigation

The selected endpoint was investigated for observable TCP connection establishment and TLS handshake activity.

### 9.1 Initial TCP SYN Investigation

    ip.addr == 104.18.32.47 &&

    tcp.flags.syn == 1 &&

    tcp.flags.ack == 0

Observed matching packets: 0.

### 9.2 TLS Client Hello Investigation

    ip.addr == 104.18.32.47 &&

    tls.handshake.type == 1

Observed matching packets: 0.

### 9.3 DNS Correlation

No corresponding DNS A record answer for the selected address was identified within the baseline capture.

### Assessment

The observations were consistent with communications belonging to connections established before the capture began.

However, the original connection establishment events were not available for direct verification.

The absence of captured DNS resolution or Client Hello messages was not treated as evidence of malicious communication.

## 10. External IP Threat Intelligence

The selected external address was investigated using VirusTotal.

| Attribute | Observed result |
|---|---|
| IP address | 104.18.32.47 |
| Associated organisation | Cloudflare |
| Autonomous system | AS13335 |
| Associated network | 104.16.0.0/14 |
| Security vendor detections | 0 of 92 |
| Community score | -3 |

The results represent the threat intelligence information displayed during the investigation.

Threat intelligence classifications may change over time.

### 10.1 Infrastructure Context

Cloudflare operates shared network infrastructure supporting numerous websites and online services.

An IP address associated with shared infrastructure may be used by both legitimate and malicious services.

Consequently, IP ownership and reputation cannot independently establish the trustworthiness of every communication involving that address.

### 10.2 Related File Investigation

VirusTotal displayed approximately 4,200 communicating file relationships.

Several related files contained security vendor detections.

These relationships were investigated as contextual intelligence.

No evidence established that the related files existed on the local workstation or participated in the captured communications.

A relationship between a detected file and shared infrastructure was not treated as proof of local compromise.

## 11. Current Endpoint Process Attribution

Windows PowerShell was used to inspect current TCP connections associated with the selected external address.

    Get-NetTCPConnection -RemoteAddress 104.18.32.47

Current connections were associated with a Google Chrome process.

### 11.1 Current Process Information

| Attribute | Observed result |
|---|---|
| Process name | chrome.exe |
| Product | Google Chrome |
| Publisher | Google LLC |
| Executable signature | Valid |
| Current remote destination | 104.18.32.47 |
| Current remote port | 443 |

Executable identity and digital signature information were examined using local Windows process inspection and Authenticode verification.

### 11.2 Attribution Limitation

The current connection source ports did not match the source ports recorded in the historical packet capture.

The current Chrome connections therefore could not be conclusively attributed to the historical network conversations.

The historical Windows Filtering Platform audit configuration did not provide the required successful connection events for retrospective process attribution.

### Assessment

Current Chrome communication with the selected address was confirmed.

Historical process attribution remained unresolved.

A valid executable signature provides publisher and integrity context but does not independently establish that all process activity is benign.

## 12. Historical TCP Stream Analysis

Two historical TCP streams were identified for the selected external endpoint.

| TCP stream | Packets | Approximate outbound volume | Approximate inbound volume |
|---:|---:|---:|---:|
| 5 | 42 | 19 kB | 3 kB |
| 25 | 2 | 55 bytes | 66 bytes |

TCP stream 5 represented the majority of the observed communication volume.

The stream was selected for detailed payload and timing analysis.

    tcp.stream == 5

## 13. TCP Payload Directionality Analysis

TCP stream 5 was examined to identify packets containing transport-layer payload.

    tcp.stream == 5 && tcp.len > 0

### 13.1 Payload Distribution

| Metric | Outbound | Inbound |
|---|---:|---:|
| Payload-bearing packets | 17 | 7 |
| Observed TCP payload bytes | 17,947 | 1,373 |
| Mean payload per packet | 1,055.71 bytes | 196.14 bytes |

Total observed TCP payload: 19,320 bytes.

### 13.2 Traffic Asymmetry

| Metric | Result |
|---|---:|
| Outbound-to-inbound payload ratio | 13.07:1 |
| Outbound share of observed payload | 92.89% |
| Inbound share of observed payload | 7.11% |

The calculated payload volumes represent observed TCP segment payload lengths.

They do not represent decrypted application content or independently verified unique application data.

### 13.3 Security Interpretation

Outbound traffic asymmetry may warrant investigation for:

\- Data exfiltration.

\- Unauthorised file transfers.

\- Automated application uploads.

\- Telemetry transmission.

\- Cloud synchronisation.

\- Legitimate application requests.

Traffic asymmetry alone is insufficient to distinguish between these possibilities.

## 14. Outbound Payload Timing Investigation

The outbound payload-bearing packets were examined to identify repeated communication structures.

### 14.1 Observed Payload Sequence

| Frames | Payload characteristics |
|---|---|
| 23-28 | Six segments containing 1,380 bytes each |
| 29 | One segment containing 636 bytes |
| 42 | One segment containing 35 bytes |
| 113-118 | Six segments containing 1,380 bytes each |
| 119 | One segment containing 642 bytes |
| 120 | One segment containing 39 bytes |
| 137 | One segment containing 35 bytes |

### 14.2 Burst Comparison

| Metric | Observed result |
|---|---:|
| First selected burst | 8,916 bytes |
| Second selected burst | 8,922 bytes |
| Difference between bursts | 6 bytes |
| Interval between burst start times | 23.08 seconds |
| Segments containing 1,380 bytes | 12 |
| Combined payload of these segments | 16,560 bytes |
| Share of outbound payload | 92.27% |

The selected bursts exhibited similar payload structures.

Several segments shared identical capture timestamps.

Capture batching and transport-layer segmentation were considered possible contributors to the observed packet timing.

### 14.3 Beaconing Assessment

The observation of two similar bursts did not provide sufficient evidence to establish periodic command-and-control beaconing.

Reliable periodicity assessment would require additional observations across a substantially longer capture period.

No confirmed beaconing pattern was established.

## 15. Inbound Payload Analysis

Seven inbound payload-bearing packets were examined.

| Frame | TCP payload length |
|---:|---:|
| 38 | 713 bytes |
| 39 | 148 bytes |
| 40 | 31 bytes |
| 129 | 39 bytes |
| 133 | 354 bytes |
| 134 | 57 bytes |
| 135 | 31 bytes |
| Total | 1,373 bytes |

The inbound packets were identified as TLS 1.2 application data.

Application content was not decrypted.

No retransmission indicators were observed in the selected payload analysis.

The available evidence did not establish the nature or purpose of the transferred application data.

## 16. Potential Data Exfiltration Assessment

| Investigative indicator | Finding |
|---|---|
| High outbound payload ratio | Confirmed |
| Similar outbound payload bursts | Confirmed |
| Repeated periodic communication | Not established |
| Known malicious destination | Not established |
| Historical process attribution | Unresolved |
| Decrypted application content | Unavailable |
| Unauthorised data transfer | Not established |
| Confirmed data exfiltration | Not established |

### Disposition

The selected communication was classified as an investigated network anomaly without sufficient evidence to confirm malicious activity.

The available evidence did not justify blocking the shared external infrastructure or initiating endpoint containment.

Further monitoring and historical process correlation would be appropriate if the behaviour persisted.

## 17. Secondary TCP Stream Investigation

TCP stream 25 contained two observed packets.

    tcp.stream == 25

### 17.1 Packet Characteristics

| Frame | Direction | Observed characteristics |
|---:|---|---|
| 308 | Outbound | ACK with one byte of TCP payload |
| 309 | Inbound | ACK with selective acknowledgement information |

The inbound acknowledgement was observed approximately 142.97 milliseconds after the outbound packet.

The acknowledgement contained a selective acknowledgement range consistent with acknowledgement of duplicate data.

### 17.2 Interpretation

The observed packet exchange was consistent with possible connection maintenance or duplicate-byte handling.

However, Wireshark did not classify the selected traffic as a TCP keepalive.

No complete connection establishment or termination sequence was available within this stream.

The specific application purpose could not be established.

No confirmed malicious behaviour was identified.

## 18. ARP Security Investigation

Address Resolution Protocol traffic was examined to investigate local network address mapping consistency.

    arp

Observed matching packets: 6.

### 18.1 ARP Distribution

| ARP message type | Count |
|---|---:|
| Requests | 3 |
| Replies | 3 |
| Total | 6 |

### 18.2 Request-Response Correlation

| Request frame | Reply frame | Observed response interval |
|---:|---:|---:|
| 16 | 19 | 25.5 microseconds |
| 131 | 132 | 55.1 microseconds |
| 306 | 307 | 43.6 microseconds |

The three observed requests were associated with consistent replies.

The observed response intervals describe packet timing at the capture interface.

They do not independently measure endpoint processing latency.

## 19. ARP Mapping Consistency Validation

The observed ARP replies were examined for inconsistent hardware address mappings.

| Metric | Observed result |
|---|---:|
| ARP replies examined | 3 |
| Unique responding workstation MAC addresses | 1 |
| Observed conflicting workstation mappings | 0 |
| Duplicate-address indicators | 0 |
| Gratuitous ARP indicators | 0 |

The following investigative filters supported the assessment:

    arp.opcode == 2

    arp.duplicate-address-detected

    arp.isgratuitous

No conflicting address mappings were identified within the selected capture.

## 20. Local Network Adapter Verification

PowerShell was used to inspect local network adapter information.

The active wireless adapter was identified as a Realtek 8852BE wireless network adapter.

The hardware address associated with the active adapter matched the workstation hardware address observed in the historical ARP replies.

The wired Ethernet adapter was disconnected during the current inspection.

The investigation established consistency between the observed historical workstation hardware address and the currently inspected wireless adapter.

Current network configuration information was not assumed to represent the complete historical network configuration.

## 21. ARP Cache Investigation

The current IPv4 neighbour cache was examined using Windows PowerShell.

    Get-NetNeighbor -AddressFamily IPv4

The observed cache included:

\- A reachable gateway entry.

\- Broadcast address mappings.

\- Multicast address mappings.

\- An unreachable link-local address entry.

The current gateway hardware address was consistent with the requester hardware address observed in the historical ARP investigation.

However, the historical gateway IP address was not independently established.

### 21.1 Link-Local Address Investigation

The address 169.254.169.254 was observed in the current neighbour cache.

The entry was associated with an all-zero hardware address and an Unreachable state.

Additional investigation identified:

\- No current matching TCP connections.

\- No matching historical IPv4 packets.

\- No matching historical ARP packets.

The origin of the neighbour cache entry was not established.

The address was not actively probed.

No successful communication with the address was established.

### 21.2 ARP Security Disposition

No confirmed ARP poisoning, address impersonation or successful suspicious link-local communication was established.

The limited observation period does not exclude activity occurring outside the capture scope.

## 22. Unclassified UDP Traffic Investigation

Wireshark protocol hierarchy analysis identified four UDP packets containing generic Data protocol payloads.

    udp && data

Observed matching packets: 4.

### 22.1 Communication Characteristics

| Attribute | Observed result |
|---|---|
| External destination | 142.251.152.119 |
| Transport protocol | UDP |
| External service port | 443 |
| Outbound packets | 2 |
| Inbound packets | 2 |
| Wireshark QUIC classification | Not observed |
| Corresponding DNS A record | Not observed |

### 22.2 Payload Distribution

| Frame | Direction | UDP payload length |
|---:|---|---:|
| 1 | Outbound | 29 bytes |
| 2 | Inbound | 31 bytes |
| 177 | Outbound | 29 bytes |
| 178 | Inbound | 75 bytes |
| Metric | Observed result |
|---|---:|
| Total UDP payload | 164 bytes |
| Outbound payload | 58 bytes |
| Inbound payload | 106 bytes |
| Inbound-to-outbound payload ratio | 1.83:1 |

### 22.3 Communication Timing

| Observation | Interval |
|---|---:|
| First outbound-to-inbound exchange | 57.44 ms |
| Second outbound-to-inbound exchange | 177.14 ms |
| First inbound to second outbound packet | 26.96 seconds |

The observed communication exchanges did not establish a reliable periodicity pattern.

## 23. UDP Destination Threat Intelligence

The external UDP destination was investigated using VirusTotal.

| Attribute | Observed result |
|---|---|
| IP address | 142.251.152.119 |
| Associated organisation | Google LLC |
| Autonomous system | AS15169 |
| Associated network | 142.250.0.0/15 |
| Security vendor detections | 0 of 92 |
| Community score | -7 |

Related file intelligence included several files containing malware detections.

One selected file relationship was investigated further through a limited local endpoint indicator hunt.

The presence of malicious file relationships involving shared Google infrastructure did not establish that the captured UDP traffic was malicious.

Detailed threat intelligence and endpoint indicator findings are documented separately.

## 24. Probable QUIC Protocol Investigation

The unclassified UDP payloads were examined for characteristics consistent with QUIC communication.

The first payload bytes were:

| Frame | First payload byte |
|---:|---|
| 1 | 0x48 |
| 2 | 0x50 |
| 177 | 0x43 |
| 178 | 0x40 |

These values were consistent with possible QUIC short-header packet structures.

The two outbound packets also contained a matching eight-byte sequence immediately following their first payload byte.

This sequence was investigated as a possible connection identifier.

A byte-offset comparison filter identified both outbound packets.

The original sequence has been excluded from this public report.

### 24.1 Protocol Assessment

Supporting observations included:

\- Communication over UDP port 443.

\- Destination infrastructure associated with Google.

\- Possible QUIC short-header characteristics.

\- A repeated candidate connection identifier sequence.

\- Bidirectional communication exchanges.

However, the original QUIC handshake was unavailable.

The candidate connection identifier length and interpretation could not be independently confirmed.

Wireshark did not conclusively decode the selected packets as QUIC.

### Disposition

Probable QUIC communication, assessed with moderate confidence.

Definitive protocol and application identification remained unresolved.

No confirmed malicious UDP communication was established.

## 25. Unclassified TCP Data Investigation

Protocol hierarchy analysis identified one TCP packet containing generic Data protocol payload.

    tcp && data

Observed matching packets: 1.

The packet was investigated through its associated TCP stream.

### 25.1 Selected Packet Characteristics

| Attribute | Observed result |
|---|---|
| Frame | 68 |
| TCP stream | 11 |
| External destination | 172.217.76.188 |
| External service port | 5228 |
| TCP payload length | 1 byte |
| Payload value | 0x00 |
| TCP acknowledgement flag | Set |
| Connection establishment | Not captured |

TCP port 5228 is consistent with certain Google service communications.

The destination port alone did not establish the specific application responsible for the traffic.

### 25.2 Response Analysis

The corresponding inbound acknowledgement was identified in frame 71.

| Attribute | Observed result |
|---|---|
| Response frame | 71 |
| Response interval | 457.23 ms |
| TCP payload length | 0 bytes |
| TCP acknowledgement flag | Set |
| Selective acknowledgement information | Present |

The selective acknowledgement range corresponded to the acknowledged single-byte sequence.

This observation was consistent with a Duplicate Selective Acknowledgement, also known as D-SACK.

### 25.3 D-SACK Interpretation

D-SACK provides a mechanism for communicating receipt of duplicate TCP data.

The observed acknowledgement supported a duplicate-data interpretation.

It did not independently establish the cause of the duplicate data or the original application purpose.

Wireshark identified one D-SACK-related observation during the investigation.

The selected traffic was not classified as a confirmed TCP keepalive.

### Disposition

The observed exchange was consistent with TCP duplicate-data handling or connection maintenance behaviour.

No confirmed malicious TCP activity was established.

## 26. Network Investigation Methodology

The investigation followed a structured analytical workflow.

1\. Establish the network traffic baseline.

2\. Identify active endpoints and conversations.

3\. Prioritise unusual or high-volume communication.

4\. Isolate relevant packets using display filters.

5\. Examine protocol and transport-layer characteristics.

6\. Measure payload volumes and communication timing.

7\. Investigate external infrastructure reputation.

8\. Inspect current endpoint processes.

9\. Verify executable digital signatures.

10\. Correlate independent evidence sources.

11\. Identify evidence gaps and alternative explanations.

12\. Assign a proportionate security disposition.

13\. Document findings and investigation limitations.

This workflow supports evidence-based SOC alert triage and network threat hunting.

## 27. Investigation Findings and Dispositions

| Investigation | Finding | Disposition |
|---|---|---|
| IPv4 endpoint analysis | 23 endpoints identified | Baseline established |
| IPv4 conversation analysis | 22 conversations identified | Baseline established |
| TCP conversation analysis | 26 conversations identified | Baseline established |
| UDP conversation analysis | 11 conversations identified | Baseline established |
| External traffic asymmetry | 13.07:1 selected payload ratio | Investigated anomaly |
| Repeated outbound bursts | Two similar bursts | Periodicity not established |
| External IP reputation | Zero vendor detections for selected IPs | Contextual intelligence |
| Current Chrome attribution | Confirmed for current connections | Historical attribution unresolved |
| ARP mapping consistency | No observed conflicts | No confirmed ARP poisoning |
| Unreachable neighbour entry | No matching communication | Origin unresolved |
| Unclassified UDP traffic | Probable QUIC | Moderate confidence |
| Unclassified TCP data | D-SACK-related observation | No confirmed threat |
| Data exfiltration | Not established | No confirmed incident |
| Command-and-control activity | Not established | No confirmed incident |

## 28. Evidence Register

| Evidence filename | Investigation purpose |
|---|---|
| [07-IPv4-Endpoint-Analysis.png](evidence/07-IPv4-Endpoint-Analysis.png) | IPv4 endpoint distribution |
| [08-IPv4-Conversation-Analysis.png](evidence/08-IPv4-Conversation-Analysis.png) | Network conversation statistics |
| [09-IP-Threat-Intelligence-Analysis.png](evidence/09-IP-Threat-Intelligence-Analysis.png) | External IP reputation |
| 10-IP-Threat-Intelligence-Relations.png *(Not published)* | Related file intelligence |
| 11-Historical-TCP-Conversation-Analysis.png *(Not published)* | Historical TCP streams |
| [12-Executable-Digital-Signature-Verification.png](evidence/12-Executable-Digital-Signature-Verification.png) | Process signature verification |
| 13-Outbound-Payload-Timing-Analysis.png *(Not published)* | Outbound communication timing |
| 14-Inbound-Payload-Analysis.png *(Not published)* | Inbound payload investigation |
| 15-Secondary-TCP-Stream-Analysis.png *(Not published)* | Secondary TCP stream |
| 16-ARP-Address-Mapping-Analysis.png *(Not published)* | ARP request-response analysis |
| [17-ARP-Sender-MAC-Consistency-Validation.png](evidence/17-ARP-Sender-MAC-Consistency-Validation.png) | ARP mapping consistency |
| 18-Network-Adapter-MAC-Verification.png *(Not published)* | Local adapter verification |
| 19-IPv4-ARP-Cache-Analysis.png *(Not published)* | Neighbour cache investigation |
| 20-Unclassified-UDP-Traffic-Analysis.png *(Not published)* | Generic UDP payload investigation |
| 21-UDP-DNS-Correlation-Validation.png *(Not published)* | DNS correlation investigation |
| 22-Unclassified-UDP-IP-Threat-Intelligence.png *(Not published)* | UDP destination reputation |
| 23-Unclassified-UDP-Threat-Intelligence-Relations.png *(Not published)* | Related file intelligence |
| [31-QUIC-Connection-Identifier-Correlation.png](evidence/31-QUIC-Connection-Identifier-Correlation.png) | Candidate connection identifier |
| 32-Unclassified-TCP-Packet-Analysis.png *(Not published)* | Single-byte TCP payload |
| 33-Unclassified-TCP-Response-Analysis.png *(Not published)* | TCP acknowledgement analysis |

The evidence filenames correspond to the investigation evidence naming convention.

File availability, screenshot contents and sanitisation must be verified before public repository publication.

Original packet captures and unsanitised screenshots are excluded from public distribution.

## 29. Investigation Limitations

\- The original baseline capture covered approximately 42 seconds.

\- Historical connection establishment was unavailable for selected streams.

\- Historical process attribution was incomplete.

\- Current endpoint telemetry could not establish historical process identity.

\- Application payloads were not decrypted.

\- Observed TCP payload lengths may differ from unique application data volumes.

\- Rounded conversation statistics limit numerical precision.

\- Shared infrastructure reputation does not establish communication legitimacy.

\- Related malware files were not linked to the captured communications.

\- Long-term communication periodicity was not established.

\- Probable QUIC traffic was not conclusively decoded.

\- ARP observations were limited to the selected capture period.

\- No confirmed malicious network sample was used.

\- No automated exfiltration or beaconing detector was implemented.

\- Production detection accuracy was not evaluated.

## 30. Recommendations

1\. Extend network monitoring across representative observation periods.

2\. Establish application-specific communication baselines.

3\. Correlate packet captures with timestamped endpoint process telemetry.

4\. Monitor significant changes in outbound communication volumes.

5\. Investigate repeated traffic bursts using longer timing histories.

6\. Combine infrastructure reputation with independent behavioural evidence.

7\. Establish historical DNS-to-process-to-connection correlation.

8\. Monitor unexpected ARP mapping changes.

9\. Improve protocol visibility for encrypted UDP communications.

10\. Develop contextual detection logic for potential data exfiltration.

11\. Evaluate periodic communication detection against controlled datasets.

12\. Maintain privacy-aware evidence collection and retention procedures.

13\. Avoid unnecessary blocking of shared service infrastructure.

14\. Apply proportionate incident escalation based on corroborated evidence.

## 31. Conclusion

The endpoint and conversation investigation successfully demonstrated network baseline analysis, communication prioritisation, traffic directionality measurement, protocol investigation, threat intelligence enrichment and endpoint attribution techniques.

The investigation identified and examined a selected TCP stream exhibiting a 13.07:1 outbound-to-inbound payload ratio.

Additional analysis evaluated communication timing, historical attribution limitations, ARP mapping consistency, probable QUIC communications and TCP duplicate-data acknowledgement behaviour.

The investigation distinguished observable anomalies from confirmed malicious activity and maintained evidence-based security dispositions.

Network endpoint identification: PASS.

Network conversation analysis: PASS.

TCP payload directionality analysis: PASS.

Current endpoint process investigation: PASS.

Historical process attribution: Unresolved.

ARP mapping consistency investigation: PASS.

Unclassified transport-layer investigation: Completed with stated limitations.

Confirmed malicious activity: None established within investigation scope.

\---

Independent Cybersecurity Portfolio Project | November 2026


### Evidence publication and privacy notice

This public portfolio contains a curated selection of 20 sanitised laboratory screenshots. Evidence entries marked "Not published" identify screenshots referenced in the laboratory investigation but not included in this repository.

Published screenshots are indexed in [Evidence-Manifest.csv](evidence/Evidence-Manifest.csv), which records file sizes, SHA-256 hashes and PNG metadata validation results.

Privacy redaction conceals sensitive network identifiers. Consequently, some screenshots provide supporting evidence rather than independently reproducible proof of every reported analytical finding.

Raw packet captures and raw Windows Security event logs are not included in the public repository.


### Redacted evidence limitations

Evidence 07 and 08 conceal endpoint and conversation addresses. Their published versions preserve aggregate and directional traffic statistics but do not permit independent address-level attribution.

Evidence 17 conceals MAC and IP identifiers. It provides supporting evidence of the ARP investigation but does not independently establish sender MAC consistency.

Evidence 31 conceals the candidate QUIC connection identifier. The reported protocol classification remains an analytical hypothesis rather than definitive protocol identification.

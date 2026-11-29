# TCP and TLS Protocol Analysis

## 1. Executive Summary

This report documents a packet-level investigation of Transmission Control Protocol (TCP) and Transport Layer Security (TLS) communications within an authorised Windows workstation environment.

The investigation used Wireshark to examine connection establishment, transport-layer behaviour, encrypted communications, cryptographic negotiation and potentially anomalous network activity.

TCP stream analysis was combined with packet timing, sequence numbers, acknowledgement behaviour and TLS handshake metadata to establish evidence-based investigative conclusions.

No confirmed malicious activity was established within the investigated TCP and TLS communications.

A subsequent controlled laboratory experiment successfully validated five complete TCP three-way handshakes and correlated the observed connections with Windows Filtering Platform security telemetry.

## 2. Investigation Objectives

\- Analyse TCP connection establishment and termination.

\- Investigate TCP sequence and acknowledgement behaviour.

\- Identify retransmissions and duplicate acknowledgements.

\- Reconstruct selected TCP communication streams.

\- Investigate unusual outbound traffic patterns.

\- Examine TLS Client Hello and Server Hello messages.

\- Identify supported and negotiated cryptographic parameters.

\- Evaluate encrypted communication characteristics.

\- Correlate packet-level evidence with operating system security telemetry.

\- Distinguish protocol anomalies from confirmed security threats.

## 3. Technical Environment

| Technology | Investigation purpose |
|---|---|
| Wireshark 4.6.10 | Packet inspection and protocol analysis |
| Npcap 1.89 | Network packet acquisition |
| Windows PowerShell | Controlled connection generation and telemetry processing |
| Windows Filtering Platform | Process-level network connection evidence |
| Windows Security Event Logs | Security telemetry correlation |
| VirusTotal | External infrastructure reputation assessment |

## 4. TCP Baseline Analysis

The original network baseline contained 310 captured packets.

| Metric | Observed result |
|---|---:|
| Total captured packets | 310 |
| TCP packets | 253 |
| TCP percentage | 81.61% |
| TCP conversations | 26 |
| Initial TCP SYN packets | 6 |
| Distinct destinations associated with initial SYN packets | 4 |
| Distinct destination ports associated with initial SYN packets | 1 |
| Observed destination port | 443 |

The initial connection attempts were isolated using the following Wireshark display filter:

    tcp.flags.syn == 1 && tcp.flags.ack == 0

All six observed initial SYN packets targeted TCP port 443.

This observation was consistent with HTTPS-port communication and did not establish multi-port scanning activity.

The short capture duration limits the completeness of this assessment.

## 5. TCP Three-Way Handshake Analysis

TCP connection establishment was investigated through the SYN, SYN-ACK and ACK exchange.

| Stage | Direction | Purpose |
|---|---|---|
| SYN | Client to server | Initiate connection and synchronise sequence numbers |
| SYN-ACK | Server to client | Acknowledge initiation and provide server sequence information |
| ACK | Client to server | Acknowledge server sequence information and complete establishment |

### 5.1 Observed External Connection

A selected TCP connection to external IP address 52.200.120.96 was investigated.

| Attribute | Value |
|---|---|
| TCP stream | 19 |
| Client source port | 50870 |
| Server destination port | 443 |
| Transport protocol | TCP |

### 5.2 Packet-Level Evidence

| Frame | TCP flags | Relative capture time |
|---:|---|---:|
| 214 | SYN | 36.6821963 seconds |
| 226 | SYN-ACK | 36.9584178 seconds |
| 229 | ACK | 36.9589832 seconds |

The observed SYN-to-SYN-ACK interval was approximately 276.22 milliseconds.

The SYN-ACK-to-ACK interval was approximately 0.57 milliseconds.

The three-way handshake completed approximately 276.79 milliseconds after the initial SYN.

These intervals describe the observed packet timing at the capture interface and are not independent measurements of server processing time.

## 6. TCP Stream Reconstruction

TCP stream reconstruction was used to isolate related packets and investigate individual communication sessions.

Selected streams were examined for:

\- Connection establishment.

\- Packet direction.

\- TCP flags.

\- Sequence and acknowledgement numbers.

\- Transport payload lengths.

\- Retransmissions.

\- Duplicate acknowledgements.

\- Connection termination.

\- Encrypted application traffic.

Wireshark TCP stream identifiers were treated separately from IPv4 conversation and TLS stream identifiers.

This distinction prevented incorrect correlation between different protocol-layer statistics.

## 7. Outbound Traffic Behaviour Investigation

### 7.1 Investigation Target

| Attribute | Value |
|---|---|
| External IP address | 104.18.32.47 |
| Infrastructure provider | Cloudflare |
| Destination port | 443 |
| Selected TCP stream | 5 |
| Captured stream packets | 42 |
| Observed stream duration | Approximately 24 seconds |

The stream was selected following identification of an outbound-heavy communication pattern.

### 7.2 Payload Distribution

| Metric | Result |
|---|---:|
| Packets containing TCP payload | 24 |
| Outbound payload packets | 17 |
| Inbound payload packets | 7 |
| Outbound TCP payload bytes | 17,947 |
| Inbound TCP payload bytes | 1,373 |
| Combined TCP payload bytes | 19,320 |
| Outbound-to-inbound payload ratio | 13.07:1 |
| Outbound proportion of observed payload bytes | 92.89% |

These values represent observed TCP payload bytes rather than decrypted application content.

They should not automatically be interpreted as unique application data or evidence of data exfiltration.

### 7.3 Outbound Burst Analysis

Two similarly sized outbound payload bursts were identified.

| Metric | Observed result |
|---|---:|
| First burst | 8,916 bytes |
| Second burst | 8,922 bytes |
| Difference | 6 bytes |
| Interval between burst start times | Approximately 23.08 seconds |

Twelve outbound payload packets contained 1,380 bytes each.

These packets accounted for approximately 92.27% of the total observed outbound TCP payload.

### 7.4 Investigative Assessment

The similar burst sizes and outbound traffic asymmetry were investigated as possible indicators of automated communication.

However:

\- Only two comparable bursts were observed.

\- Encrypted application contents were unavailable.

\- Packet capture batching could influence observed timing.

\- Historical process attribution was incomplete.

\- No definitive periodic communication pattern was established.

The evidence was insufficient to confirm command-and-control beaconing or data exfiltration.

Disposition: No confirmed malicious activity.

## 8. TCP Retransmission and Acknowledgement Analysis

TCP retransmissions and duplicate acknowledgements were observed within the original network baseline.

The following display filters were relevant to the investigation:

    tcp.analysis.retransmission

    tcp.analysis.duplicate_ack

    tcp.analysis.fast_retransmission

Retransmissions may result from packet loss, network congestion, acknowledgement delays or other transport-layer conditions.

They are not independently reliable indicators of malicious activity.

No retransmissions were identified within the examined outbound and inbound payload subsets of TCP stream 5.

This finding applies only to the examined subsets.

## 9. Unclassified TCP Payload Investigation

### 9.1 Observed Communication

A TCP packet containing a single unclassified payload byte was investigated.

| Attribute | Observed value |
|---|---|
| External destination IP | 172.217.76.188 |
| Destination port | 5228 |
| TCP stream | 11 |
| Initial observed frame | 68 |
| Responding frame | 71 |
| Initial payload length | 1 byte |
| Response payload length | 0 bytes |
| Response interval | Approximately 457.23 milliseconds |

The initial observed packet contained an ACK flag and one byte of TCP payload.

The response acknowledged the transmitted sequence range and contained Selective Acknowledgement information.

### 9.2 Duplicate Selective Acknowledgement Analysis

The responding packet contained a Selective Acknowledgement block consistent with Duplicate Selective Acknowledgement behaviour.

The acknowledged sequence range corresponded to the observed one-byte payload.

This supported an interpretation involving duplicate-byte acknowledgement behaviour.

A TCP keepalive classification was considered but was not independently confirmed by Wireshark analysis.

### 9.3 Assessment

The exact application-level purpose of the communication remained unresolved.

The destination port was consistent with ports used by certain Google services, but the application identity was not established.

Disposition: No confirmed malicious activity.

## 10. TLS Protocol Analysis

TLS traffic was investigated to understand encrypted communication characteristics without decrypting application payloads.

| Metric | Observed result |
|---|---:|
| TLS packets | 89 |
| TLS protocol bytes | 47,963 |
| Selected TCP stream | 19 |
| Selected TLS stream | 17 |

The investigation examined handshake metadata and observable cryptographic negotiation parameters.

## 11. TLS Client Hello Investigation

The Client Hello message was reconstructed and inspected in frame 233.

| Attribute | Observed result |
|---|---|
| Frame number | 233 |
| Relative capture time | 36.9614551 seconds |
| Destination IP | 52.200.120.96 |
| Destination port | 443 |
| Server Name Indication | extension.femetrics.grammarly.io |
| Supported TLS versions | TLS 1.3 and TLS 1.2 |
| Cipher suite entries | 16 |
| Non-GREASE cipher suites | 15 |

### 11.1 Client Capabilities

The Client Hello contained information relating to:

\- Supported TLS versions.

\- Supported cipher suites.

\- Supported cryptographic groups.

\- Key share parameters.

\- Server Name Indication.

\- Application-Layer Protocol Negotiation.

\- Pre-shared key negotiation.

\- Encrypted Client Hello-related extension information.

\- GREASE values.

The presence of an extension does not independently establish that its associated capability was successfully negotiated or used.

### 11.2 GREASE Analysis

GREASE stands for Generate Random Extensions And Sustain Extensibility.

GREASE values help prevent protocol implementations from becoming incompatible with future TLS extensions and parameters.

GREASE entries were distinguished from genuine supported cryptographic parameters during fingerprint analysis.

Their presence was not considered evidence of malicious activity.

## 12. TLS Server Hello Investigation

The Server Hello message was observed in frame 260.

| Attribute | Negotiated value |
|---|---|
| Frame number | 260 |
| Relative capture time | 37.5429444 seconds |
| Negotiated TLS version | TLS 1.3 |
| Selected cipher suite | TLS_AES_128_GCM_SHA256 |
| Cipher suite identifier | 0x1301 |
| Selected key exchange group | X25519 |

The Server Hello established the selected cryptographic parameters for the observed session.

### 12.1 TLS Version Interpretation

The legacy TLS version field contained the value 0x0303, corresponding to TLS 1.2.

However, the supported_versions extension indicated that TLS 1.3 was negotiated.

The legacy version field was therefore interpreted as a compatibility mechanism rather than evidence of TLS 1.2 negotiation.

This distinction is important when investigating modern TLS communications.

### 12.2 Cipher Suite Interpretation

The selected cipher suite was:

    TLS_AES_128_GCM_SHA256

| Component | Purpose |
|---|---|
| AES-128 | Symmetric encryption algorithm |
| GCM | Authenticated encryption mode |
| SHA-256 | Hash function used in the TLS 1.3 key schedule and transcript processing |

The cipher suite provides authenticated encryption capabilities.

The cipher suite alone does not establish endpoint trustworthiness or the legitimacy of application activity.

## 13. Cryptographic Key Exchange Analysis

The Client Hello advertised key share capabilities that included:

\- X25519MLKEM768.

\- X25519.

The Server Hello selected X25519.

X25519 is an elliptic-curve Diffie-Hellman key agreement mechanism.

The advertised hybrid X25519MLKEM768 capability was not selected in the investigated handshake.

Consequently, the observed session should not be described as having negotiated hybrid post-quantum key exchange.

The investigation distinguished advertised cryptographic capabilities from parameters actually selected by the server.

## 14. Server Name Indication and Application Protocol Analysis

Server Name Indication provided observable domain information associated with the selected TLS Client Hello.

The observed SNI was:

    extension.femetrics.grammarly.io

Application-Layer Protocol Negotiation information was also examined.

The observed client fingerprint indicated an HTTP/2-related ALPN offering.

The advertised ALPN value was not treated as independent confirmation of the final negotiated application protocol.

SNI and ALPN metadata provided useful investigative context but did not independently establish application identity or malicious intent.

## 15. DNS-to-TLS Correlation

DNS response evidence was correlated with subsequent TCP and TLS activity.

| Frame | Event | Relative capture time |
|---:|---|---:|
| 209 | DNS A response | 36.6799217 seconds |
| 214 | Initial TCP SYN | 36.6821963 seconds |
| 226 | TCP SYN-ACK | 36.9584178 seconds |
| 229 | TCP ACK | 36.9589832 seconds |
| 233 | TLS Client Hello | 36.9614551 seconds |
| 260 | TLS Server Hello | 37.5429444 seconds |

The DNS response contained the external IPv4 address subsequently contacted by the workstation.

The TLS Client Hello contained the corresponding domain name in its SNI field.

This established a consistent observable sequence between DNS resolution, TCP connection establishment and TLS negotiation.

The correlation did not independently establish historical process identity.

## 16. TLS Fingerprint Analysis

JA3 and JA4 fingerprinting were used to compare observed TLS Client Hello characteristics.

Three distinct JA3 fingerprints were observed across three selected Client Hello messages.

All three messages shared the following JA4 fingerprint:

    t13d1518h2_8daaf6152771_e2d80978ab2e

Comparative analysis identified differences in TLS extension ordering.

The common JA4 fingerprint provided a useful correlation indicator despite variation in JA3 fingerprints.

Neither fingerprinting mechanism independently established application identity or malicious intent.

Detailed fingerprint analysis is documented separately in the JA3 and JA4 Fingerprint Analysis Report.

## 17. Controlled TCP Connection Lifecycle Validation

A controlled loopback experiment was conducted to examine a complete TCP connection lifecycle.

| Attribute | Value |
|---|---|
| Experiment date | 27 November 2026 |
| Source IP | 127.0.0.1 |
| Destination IP | 127.0.0.1 |
| Source port | 60566 |
| Destination port | 18080 |
| Application | powershell.exe |
| Process ID | 23048 |

### 17.1 Packet Sequence

| Frame | TCP flags | Observed function |
|---:|---|---|
| 18120 | SYN | Connection initiation |
| 18121 | SYN-ACK | Connection response |
| 18122 | ACK | Connection establishment |
| 18166 | FIN-ACK | Connection termination initiation |
| 18167 | ACK | Termination acknowledgement |
| 18170 | FIN-ACK | Reverse-direction termination |
| 18171 | ACK | Final acknowledgement |

The experiment demonstrated successful TCP connection establishment followed by graceful termination.

No application payload was transmitted during the controlled connection.

### 17.2 Operating System Telemetry Correlation

Two Windows Filtering Platform Event ID 5156 records were identified.

| Event record ID | Direction |
|---:|---|
| 173373 | Outbound |
| 173374 | Inbound |

Both records corresponded to the same logical TCP connection.

The records were consolidated while preserving their original event identifiers.

Validation result: PASS.

## 18. Controlled Live Multi-Port Connection Validation

A subsequent controlled laboratory experiment generated five successful TCP connections to distinct loopback destination ports.

### 18.1 Packet-Level Validation

| Destination port | Source port | SYN frame | SYN-ACK frame | ACK frame |
|---:|---:|---:|---:|---:|
| 18080 | 51281 | 15009 | 15010 | 15011 |
| 18081 | 51314 | 15480 | 15481 | 15482 |
| 18082 | 62022 | 15984 | 15986 | 15988 |
| 18083 | 49675 | 16480 | 16481 | 16482 |
| 18084 | 49715 | 16980 | 16981 | 16982 |

### 18.2 Validation Results

| Metric | Result |
|---|---:|
| Successful TCP connections | 5 |
| Verified SYN packets | 5 |
| Verified SYN-ACK packets | 5 |
| Verified final ACK packets | 5 |
| Verified handshake packets | 15 |
| Complete three-way handshakes | 5 |
| Handshake validation rate | 100% |
| Matching WFP events | 10 |
| Correlated logical connections | 5 |
| Behavioural detection alerts | 1 |

The experiment established a traceable relationship between packet-level observations, operating system security events and the resulting behavioural detection alert.

The generated activity was authorised and benign.

It represented a controlled multi-port connection pattern rather than an actual malicious port-scanning incident.

## 19. Wireshark Display Filters

| Investigation purpose | Display filter |
|---|---|
| TCP traffic | tcp |
| Initial SYN packets | tcp.flags.syn == 1 && tcp.flags.ack == 0 |
| SYN-ACK packets | tcp.flags.syn == 1 && tcp.flags.ack == 1 |
| TCP retransmissions | tcp.analysis.retransmission |
| Duplicate acknowledgements | tcp.analysis.duplicate_ack |
| Fast retransmissions | tcp.analysis.fast_retransmission |
| Selected TCP stream | tcp.stream == 19 |
| TCP payload packets | tcp.len > 0 |
| TLS traffic | tls |
| TLS Client Hello | tls.handshake.type == 1 |
| TLS Server Hello | tls.handshake.type == 2 |
| Selected external IP | ip.addr == 104.18.32.47 |
| Unclassified TCP data | tcp && data |

The following filter isolated initial SYN packets associated with the controlled multi-port experiment:

    ip.src == 127.0.0.1 && ip.dst == 127.0.0.1 &&

    tcp.dstport >= 18080 && tcp.dstport <= 18084 &&

    tcp.flags.syn == 1 && tcp.flags.ack == 0

The filter should be entered as a single expression in Wireshark.

Display filters isolate relevant packets from an existing capture. They do not prevent unrelated packets from being collected during acquisition.

## 20. Investigation Findings

| Investigation area | Finding | Disposition |
|---|---|---|
| Initial TCP connection attempts | Six SYN packets targeting port 443 | No observed multi-port scanning pattern |
| External TCP handshake | Successful connection establishment | Expected protocol behaviour |
| Outbound payload asymmetry | Ratio of approximately 13.07:1 | No confirmed exfiltration |
| Similar outbound bursts | Two comparable payload bursts | Periodic beaconing not established |
| TCP retransmissions | Observed within baseline | Not independently malicious |
| One-byte TCP payload | Duplicate acknowledgement behaviour | Application purpose unresolved |
| TLS negotiation | TLS 1.3 selected | Confirmed |
| Cipher suite negotiation | AES-128-GCM with SHA-256 | Confirmed |
| Key exchange | X25519 selected | Confirmed |
| DNS-to-TLS correlation | Consistent packet-level sequence | Confirmed |
| Controlled TCP lifecycle | Successful establishment and termination | PASS |
| Controlled multi-port handshakes | Five complete handshakes | PASS |

## 21. Key Evidence Register

| Evidence reference | Description |
|---|---|
| 11 | Historical TCP conversation analysis |
| 13 | Outbound payload timing analysis |
| 14 | Inbound payload analysis |
| 15 | Secondary TCP stream analysis |
| 32 | Unclassified TCP packet analysis |
| 33 | Unclassified TCP response analysis |
| 39 | Structured WFP event correlation |
| 40 | WFP security telemetry normalisation |
| 41 | WFP event correlation and deduplication |
| 55 | Controlled live TCP connection generation |
| 56 | Live TCP SYN detection validation |
| 57 | Live TCP SYN-ACK response validation |
| 58 | Live TCP three-way handshake validation |
| 59 | Live WFP telemetry normalisation |
| 60 | Live WFP event correlation and deduplication |
| 61 | Live behavioural detection alert |

Evidence references remain subject to availability verification and privacy sanitisation before public distribution.

## 22. Investigation Limitations

\- The original network baseline covered approximately 42 seconds.

\- Some observed connections were established before packet acquisition began.

\- Encrypted application payloads were not decrypted.

\- Historical process attribution was incomplete.

\- TLS fingerprints do not uniquely identify applications.

\- Advertised TLS capabilities do not necessarily represent negotiated parameters.

\- The intended restrictive capture filter was not successfully applied during the final live experiment.

\- Unrelated captured traffic was excluded using display filters.

\- Controlled live validation involved successful loopback connections only.

\- Failed and blocked TCP connection detection was not validated.

\- Laboratory results do not establish production detection performance.

## 23. Recommendations

1\. Extend network monitoring across representative observation periods.

2\. Correlate TCP and TLS observations with process-level endpoint telemetry.

3\. Establish application-specific communication baselines.

4\. Investigate repeated communication patterns across longer time windows.

5\. Combine TLS fingerprints with independent contextual indicators.

6\. Validate capture filters before initiating controlled experiments.

7\. Expand detection coverage to blocked and unsuccessful connection attempts.

8\. Maintain privacy-aware packet acquisition and evidence retention procedures.

## 24. Conclusion

The TCP and TLS investigation demonstrated practical packet-level analysis across connection establishment, transport-layer behaviour, encrypted communication and cryptographic negotiation.

The investigation successfully distinguished advertised TLS capabilities from negotiated security parameters and established observable correlation between DNS resolution, TCP connection establishment and TLS handshake activity.

Controlled laboratory experiments verified complete TCP connection lifecycles and successfully correlated five live TCP connections with Windows Filtering Platform telemetry.

No confirmed malicious activity was established within the observational investigation scope.

TCP protocol analysis: PASS.

TLS handshake analysis: PASS.

DNS-to-TLS correlation: PASS.

Controlled TCP lifecycle validation: PASS.

Controlled live multi-port handshake validation: PASS.

\---

Independent Cybersecurity Portfolio Project | November 2026


# Network Security Investigation & Threat Detection Report

## 1. Investigation Details

| Attribute | Description |
|---|---|
| Investigation reference | SOC-LAB-NET-001 |
| Investigation period | November 2026 |
| Investigation type | Network security monitoring and behavioural threat detection |
| Environment | Authorised Windows workstation laboratory |
| Classification | Independent cybersecurity portfolio project |
| Investigation status | Closed |
| Confirmed security compromise | None established within investigation scope |
| Controlled detection validation | Successful |

## 2. Executive Summary

A comprehensive network security investigation was conducted to evaluate observed network behaviour, identify potentially suspicious communication patterns, investigate indicators of compromise and develop a reusable behavioural threat detection capability.

The investigation combined Wireshark packet analysis, Windows Security Event Logs, Windows Filtering Platform telemetry, PowerShell automation and external threat intelligence.

An initial baseline of 310 network packets was examined across multiple protocols, including TCP, UDP, TLS, QUIC, DNS, mDNS and ARP.

Selected external communications were investigated using traffic characteristics, protocol behaviour, IP reputation, malware associations and targeted endpoint checks.

No confirmed malicious activity or endpoint compromise was established within the limited investigation scope.

A PowerShell-based behavioural detection engine was subsequently developed to identify potential TCP port-scanning activity. Eight automated regression scenarios passed successfully.

The detection engine was independently validated against controlled live network activity, generating one medium-severity security alert from actual Windows Filtering Platform telemetry.

The alert was classified as benign laboratory activity following evidence correlation and verification.

## 3. Investigation Objectives

\- Establish an observable network traffic baseline.

\- Identify unusual or potentially suspicious network communications.

\- Investigate network protocols and encrypted traffic characteristics.

\- Evaluate DNS tunnelling and command-and-control indicators.

\- Investigate external IP addresses using threat intelligence.

\- Conduct targeted endpoint indicator-of-compromise investigations.

\- Correlate network packets with operating system security telemetry.

\- Develop a configurable behavioural detection engine.

\- Validate detection logic using synthetic and controlled live activity.

\- Preserve structured investigation evidence.

\- Restore temporary laboratory security configurations.

## 4. Investigation Scope

### In Scope

\- Network traffic originating from or received by the authorised workstation.

\- Passive packet acquisition and protocol analysis.

\- External IP reputation and malware association research.

\- Targeted local process and file investigations.

\- Windows Security Event ID 5156.

\- Controlled TCP loopback connections.

\- PowerShell detection engineering and regression testing.

### Out of Scope

\- Unauthorised scanning of external systems.

\- Exploitation of third-party infrastructure.

\- Malware execution.

\- TLS traffic decryption.

\- Full forensic disk or memory acquisition.

\- Enterprise SIEM deployment.

\- Production-scale detection performance assessment.

## 5. Technical Environment

| Technology | Investigation purpose |
|---|---|
| Wireshark | Packet acquisition and protocol analysis |
| Npcap | Network and loopback packet capture |
| Windows PowerShell | Automation, telemetry processing and detection |
| Windows Filtering Platform | Network connection security telemetry |
| Windows Security Event Logs | Operating system security evidence |
| VirusTotal | External threat intelligence and IOC investigation |
| Microsoft Defender and McAfee | Endpoint security posture assessment |
| CSV | Structured detection evidence and reporting |

## 6. Investigation Methodology

The investigation followed an evidence-driven workflow:

1\. Network traffic acquisition.

2\. Baseline establishment.

3\. Protocol-level inspection.

4\. Suspicious activity identification.

5\. Threat intelligence enrichment.

6\. Targeted endpoint investigation.

7\. Security telemetry extraction.

8\. Data normalisation and correlation.

9\. Behavioural detection engineering.

10\. Detection regression testing.

11\. Controlled live validation.

12\. Alert classification and reporting.

13\. Security configuration restoration.

Investigative hypotheses were evaluated against available evidence rather than treated as confirmed security incidents.

## 7. Network Baseline Findings

### 7.1 Baseline Statistics

| Metric | Observed result |
|---|---:|
| Total captured packets | 310 |
| Total captured frame bytes | 78,066 |
| IPv4 packets | 302 |
| IPv6 packets | 2 |
| TCP packets | 253 |
| UDP packets | 51 |
| ARP packets | 6 |
| IPv4 endpoints | 23 |
| IPv4 conversations | 22 |
| TCP conversations | 26 |
| UDP conversations | 11 |
| Conventional DNS packets | 14 |
| mDNS packets | 4 |

Protocol counts are not necessarily mutually exclusive because application-layer protocols are encapsulated within transport and network-layer protocols.

### 7.2 Baseline Assessment

The observed traffic was predominantly associated with TCP-based and UDP-based communications, including encrypted application protocols.

TCP retransmissions and duplicate acknowledgements were observed. These characteristics were investigated as potential network anomalies but were not independently considered evidence of malicious activity.

The baseline represents a limited observation period and does not establish comprehensive normal behaviour for the workstation.

## 8. TCP and TLS Investigation

TCP connections were investigated through:

\- SYN, SYN-ACK and ACK flag analysis.

\- Connection establishment verification.

\- TCP stream reconstruction.

\- Sequence and acknowledgement number analysis.

\- Retransmission analysis.

\- Duplicate acknowledgement investigation.

\- Duplicate Selective Acknowledgement analysis.

\- Payload size and timing analysis.

TLS investigations examined:

\- Client Hello and Server Hello messages.

\- Supported and negotiated TLS versions.

\- Cipher suite negotiation.

\- Server Name Indication.

\- Application-Layer Protocol Negotiation.

\- Supported cryptographic groups.

\- Encrypted application traffic.

TLS 1.3 negotiation was observed in a selected connection.

The negotiated cipher suite was TLS_AES_128_GCM_SHA256, with X25519 selected for key agreement.

The presence of encrypted traffic did not establish malicious intent. Application payload contents remained unavailable for inspection.

## 9. JA3 and JA4 Fingerprint Investigation

TLS client fingerprinting was performed to evaluate similarities and differences between observed Client Hello messages.

Three distinct JA3 fingerprints were identified:

\- a03b4937b7cf223aed00b40c3c8b6f56

\- 8e8981a2d96c314c95f662a32dcbd7b6

\- 7fa8f2a25ce8652fff53a5feecfefd81

The three Client Hello messages shared the following JA4 fingerprint:

    t13d1518h2_8daaf6152771_e2d80978ab2e

Comparative analysis identified differences in TLS extension ordering while other relevant fingerprint components remained consistent.

The observed behaviour was consistent with TLS extension ordering variation.

### Assessment

JA3 fingerprint variation did not independently establish different applications or malicious activity.

The common JA4 fingerprint provided a useful correlation indicator but did not establish definitive application identity.

Fingerprint-based attribution should be supported by additional process, destination and behavioural evidence.

## 10. DNS Threat Hunting

DNS traffic was examined for indicators potentially associated with:

\- DNS tunnelling.

\- Command-and-control communications.

\- Unusual query types.

\- Excessively long domain names.

\- Abnormal subdomain structures.

\- Failed or unanswered queries.

\- Unusual response characteristics.

### DNS Investigation Results

| Metric | Result |
|---|---:|
| Conventional DNS queries | 7 |
| Conventional DNS responses | 7 |
| Correlated query-response pairs | 7 |
| Unanswered queries | 0 |
| Non-zero response codes | 0 |
| TXT queries | 0 |
| Queries exceeding 50 characters | 0 |
| Average response latency | 84.34 ms |
| Minimum response latency | 42.03 ms |
| Maximum response latency | 162.21 ms |

One successful DNS response contained no answer records for the requested record type. This was distinguished from an NXDOMAIN response.

DNS responses were also correlated with subsequent TCP connection establishment and TLS Client Hello messages.

### Assessment

No confirmed DNS tunnelling or command-and-control behaviour was established during the observation period.

The limited capture duration and potential use of encrypted DNS restrict the completeness of this assessment.

## 11. External IP and Threat Intelligence Investigation

### 11.1 External IP: 104.18.32.47

| Attribute | Finding |
|---|---|
| Infrastructure provider | Cloudflare |
| Autonomous system | AS13335 |
| Observed protocol | TCP |
| Observed destination port | 443 |
| Matching captured packets | 44 |
| VirusTotal IP detections at investigation time | 0/92 |

The IP address was investigated following the identification of relatively high outbound traffic volume within the baseline.

A selected TCP stream exhibited two similarly sized outbound payload bursts and an outbound-to-inbound TCP payload ratio of approximately 13.07:1.

No definitive periodic beaconing behaviour was established.

Current connections to the IP address were associated with a digitally signed Google Chrome executable. However, the current socket information did not match the historical captured connection ports.

Historical process attribution therefore remained unresolved.

VirusTotal contained malware-related file associations involving the same infrastructure. These associations were not considered evidence of local compromise because shared infrastructure can support both legitimate and malicious communications.

**Disposition:** No confirmed threat. Historical process attribution unresolved.

### 11.2 External IP: 142.251.152.119

| Attribute | Finding |
|---|---|
| Infrastructure provider | Google |
| Autonomous system | AS15169 |
| Observed protocol | UDP |
| Observed destination port | 443 |
| Matching captured packets | 4 |
| VirusTotal IP detections at investigation time | 0/92 |

The traffic was investigated because Wireshark initially classified its application payload as unclassified data.

Packet structure and repeated byte patterns were consistent with possible QUIC short-header traffic.

However, the absence of a captured protocol handshake prevented definitive protocol and application attribution.

VirusTotal research identified malware-related file associations, including an indicator associated with destructive malware classifications.

A targeted endpoint investigation was subsequently conducted.

**Disposition:** Probable QUIC traffic with moderate confidence. No confirmed malicious communication.

## 12. Endpoint Indicator-of-Compromise Investigation

The endpoint investigation included:

\- Process enumeration.

\- Targeted filename searches.

\- SHA-256 file hashing.

\- Comparison against a selected malware hash.

\- Executable digital signature verification.

\- Endpoint antivirus configuration assessment.

\- Antivirus service status verification.

\- Available quarantine and threat-detection checks.

### Targeted File Hash Results

| Metric | Result |
|---|---:|
| Executable files identified within selected search scope | 4 |
| Executable files successfully hashed | 4 |
| Hashing failures | 0 |
| Matching malware hashes | 0 |

The targeted search did not identify the investigated malware indicator.

McAfee was identified as the active antivirus provider, while Microsoft Defender was operating in passive mode.

The absence of a matching IOC within the selected search scope does not establish that the entire endpoint is free from compromise.

**Disposition:** No matching IOC identified within the investigated scope.

## 13. ARP Security Investigation

ARP traffic was examined to identify potential address spoofing, conflicting MAC address mappings and unsolicited address advertisements.

| Metric | Result |
|---|---:|
| ARP packets | 6 |
| ARP requests | 3 |
| ARP replies | 3 |
| Observed conflicting sender MAC mappings | 0 |
| Duplicate-address indicators | 0 |
| Gratuitous ARP indicators | 0 |

Observed address mappings were compared with available local network adapter information.

### Assessment

No confirmed ARP poisoning or spoofing activity was identified within the observed traffic.

The limited capture duration prevents conclusions regarding historical or intermittent ARP attacks.

## 14. Unclassified TCP Traffic Investigation

A selected TCP conversation involving a one-byte payload was investigated through sequence number analysis and acknowledgement behaviour.

The responding packet contained Selective Acknowledgement information consistent with a Duplicate Selective Acknowledgement.

The available evidence supported the presence of duplicate-byte acknowledgement behaviour.

A TCP keepalive classification was not independently confirmed.

**Disposition:** No confirmed malicious activity. Exact application-level purpose unresolved.

## 15. Windows Security Telemetry Investigation

Windows Filtering Platform connection auditing was temporarily configured to collect permitted network connection events.

Event ID 5156 was selected as the primary telemetry source for process-level network attribution.

Relevant event attributes included:

\- Event timestamp.

\- Event record ID.

\- Process ID.

\- Application path.

\- Connection direction.

\- Source IP address.

\- Source port.

\- Destination IP address.

\- Destination port.

\- Transport protocol.

PowerShell was used to parse event XML, extract structured attributes and normalise security telemetry.

Multiple event representations of the same laboratory connection were consolidated while preserving the original event record references.

## 16. Behavioural Detection Engineering

### Detection Rule

| Parameter | Configuration |
|---|---|
| Detection name | Potential TCP Port Scan |
| Detection method | Behavioural threshold |
| Default threshold | 5 distinct destination ports |
| Default time window | 60 seconds |
| Transport protocol | TCP |
| Default severity | Medium |
| Grouping | Process ID, source IP and destination IP |
| Implementation | PowerShell |
| Detection function | Find-PotentialPortScan |

The detection engine groups TCP connections by process and communication endpoints.

A sliding time window evaluates the number of distinct destination ports observed within the configured period.

When the configured threshold is reached, the engine generates a structured security alert.

Repeated connections to the same destination port do not independently satisfy the distinct-port threshold.

The detection function returns the first qualifying alert per group during each batch execution.

## 17. Detection Regression Testing

| Test ID | Scenario | Expected alerts | Result |
|---|---|---:|---|
| T01 | Single TCP connection | 0 | PASS |
| T02 | Repeated connections to one port | 0 | PASS |
| T03 | Four distinct destination ports | 0 | PASS |
| T04 | Five distinct destination ports within threshold window | 1 | PASS |
| T05 | Five distinct ports spread beyond threshold window | 0 | PASS |
| T06 | Connections distributed across different processes | 0 | PASS |
| T07 | Earlier qualifying burst followed by later activity | 1 | PASS |
| T08 | UDP traffic exclusion | 0 | PASS |

**Total tests:** 8

**Passed:** 8

**Failed:** 0

**Laboratory regression pass rate:** 100%

The saved detection script was independently loaded and evaluated using a standalone synthetic regression test suite.

Static PowerShell syntax validation also completed without parser errors.

These results establish correctness against the defined laboratory scenarios rather than production detection accuracy.

## 18. Controlled Live Detection Experiment

### 18.1 Experiment Objective

Validate the complete detection workflow using actual network connections and Windows Security telemetry rather than exclusively synthetic data.

Five temporary TCP listeners were established sequentially on the authorised workstation's loopback interface.

Five legitimate TCP client connections were generated using PowerShell.

### 18.2 Experiment Parameters

| Parameter | Value |
|---|---|
| Experiment date | 28 November 2026 |
| Source IP | 127.0.0.1 |
| Destination IP | 127.0.0.1 |
| Application | powershell.exe |
| Process ID | 23048 |
| Destination ports | 18080â€“18084 |
| Successful connections | 5 |
| Experiment duration | Approximately 10.1 seconds |

### 18.3 Packet-Level Evidence

| Destination port | Source port | SYN frame | SYN-ACK frame | ACK frame |
|---:|---:|---:|---:|---:|
| 18080 | 51281 | 15009 | 15010 | 15011 |
| 18081 | 51314 | 15480 | 15481 | 15482 |
| 18082 | 62022 | 15984 | 15986 | 15988 |
| 18083 | 49675 | 16480 | 16481 | 16482 |
| 18084 | 49715 | 16980 | 16981 | 16982 |

All five TCP three-way handshakes were independently verified.

The capture contained 57,864 packets, including unrelated loopback traffic. The intended restrictive capture filter was not successfully applied.

Relevant laboratory packets were subsequently isolated using display filters.

The complete raw capture is excluded from public distribution.

### 18.4 Windows Security Event Correlation

| Destination port | Outbound event record | Inbound event record |
|---:|---:|---:|
| 18080 | 317903 | 317904 |
| 18081 | 317988 | 317989 |
| 18082 | 318094 | 318095 |
| 18083 | 318192 | 318193 |
| 18084 | 318290 | 318291 |

### 18.5 Telemetry Processing Results

| Metric | Result |
|---|---:|
| Retrieved WFP events | 259 |
| Matching laboratory events | 10 |
| Unrelated events excluded | 249 |
| Unrelated telemetry exclusion rate | 96.14% |
| Correlated logical connections | 5 |
| Redundant connection representations consolidated | 5 |
| Matching event consolidation rate | 50% |
| Packet-to-connection correlation | 5/5 |

All five laboratory connections were correlated using process identity, IP addresses, transport protocol and source and destination ports.

## 19. Security Alert and Disposition

| Alert attribute | Value |
|---|---|
| Detection | Potential TCP Port Scan |
| Timestamp | 2026/11/28 16:38:54 |
| Severity | Medium |
| Application | powershell.exe |
| Process ID | 23048 |
| Source IP | 127.0.0.1 |
| Destination IP | 127.0.0.1 |
| Unique destination ports | 5 |
| Destination ports | 18080, 18081, 18082, 18083, 18084 |
| Detection window | 60 seconds |
| Logical connections | 5 |
| Alerts generated | 1 |
| Data source | WFP Event 5156 |
| Test mode | ControlledLive |
| Disposition | Benign Laboratory Activity |
| Validation result | PASS |

### Alert Triage

The alert satisfied the configured behavioural detection criteria.

The originating process and destination ports were consistent with the authorised laboratory experiment.

Independent Wireshark evidence confirmed successful TCP connection establishment.

No unauthorised target, malicious intent or external scanning activity was involved.

### Final Disposition

The alert was classified as a valid detection of the configured behavioural pattern, associated with benign laboratory activity.

No containment or remediation action was required.

The alert was exported to CSV, reimported and successfully validated.

## 20. Investigation Findings Summary

| Investigation area | Finding | Disposition |
|---|---|---|
| TCP retransmissions | Observed | No confirmed threat |
| TLS fingerprint variation | Observed | Consistent with extension ordering variation |
| DNS tunnelling | Not established | No confirmed threat |
| Cloudflare-associated communication | Outbound-heavy traffic | Historical attribution unresolved |
| Google-associated UDP traffic | Probable QUIC | Protocol attribution not definitive |
| Selected malware IOC | No matching hash found | Limited endpoint search |
| ARP poisoning | Not established | No confirmed threat |
| Unclassified TCP traffic | Duplicate acknowledgement behaviour | Application purpose unresolved |
| Behavioural detection rule | Threshold satisfied | Valid laboratory detection |
| Live security alert | Successfully generated | Benign laboratory activity |

## 21. Risk Assessment

| Risk or limitation | Potential impact | Recommended treatment |
|---|---|---|
| Short baseline capture | Incomplete behavioural visibility | Extend monitoring duration |
| Encrypted application traffic | Limited payload inspection | Correlate additional endpoint telemetry |
| Historical process attribution gap | Uncertain application identity | Implement appropriate connection telemetry collection |
| Shared infrastructure reputation | Incorrect threat attribution | Correlate multiple independent indicators |
| Restricted IOC search scope | Potential missed indicators | Expand authorised endpoint investigation |
| Permitted-connection detection scope | Missed unsuccessful scanning attempts | Evaluate blocked-connection telemetry |
| Batch-based detection | Delayed detection | Develop continuous monitoring capability |
| Simplified connection deduplication | Potential merging of separate connections | Implement temporal correlation safeguards |
| Fixed default severity | Limited contextual prioritisation | Introduce risk-based alert enrichment |
| Unvalidated production performance | Unknown operational scalability | Conduct representative load testing |

## 22. Recommendations

1\. Establish longer-duration network baselines to improve behavioural context.

2\. Evaluate Windows Filtering Platform Event ID 5157 as an additional detection source.

3\. Introduce configurable exclusions for known legitimate multi-port activity.

4\. Improve connection correlation using temporal and process-lifecycle attributes.

5\. Develop continuous or scheduled security telemetry collection.

6\. Implement alert suppression and duplicate alert management.

7\. Introduce contextual severity assessment.

8\. Evaluate integration with a SIEM platform.

9\. Conduct additional authorised detection validation scenarios.

10\. Maintain privacy-aware evidence collection and publication procedures.

These recommendations represent proposed future enhancements rather than implemented capabilities.

## 23. Key Evidence Register

| Evidence reference | Description |
|---|---|
| 06â€“08 | Protocol hierarchy, endpoint and conversation analysis |
| 09â€“15 | External IP investigation and TCP traffic analysis |
| 16â€“19 | ARP investigation and address mapping verification |
| 20â€“33 | Unclassified traffic, threat intelligence and endpoint investigation |
| 39â€“41 | WFP telemetry extraction, normalisation and correlation |
| 42â€“47 | Detection logic and regression testing |
| 48â€“54 | Audit restoration, script validation and synthetic alert reporting |
| 55 | Controlled live TCP connection generation |
| 56 | Live TCP SYN validation |
| 57 | Live TCP SYN-ACK validation |
| 58 | TCP three-way handshake validation |
| 59 | Live WFP telemetry normalisation |
| 60 | Live event correlation and deduplication |
| 61 | Live behavioural detection alert |
| 62 | Live security alert CSV validation |
| 63 | Final security configuration restoration |

### Structured Evidence Files

\- scripts/SOC-PortScan-Detector.ps1

\- tests/Test-PortScan-Detector.ps1

\- reports/PortScan-Regression-Results.csv

\- reports/PortScan-Synthetic-Alert.csv

\- reports/PortScan-Live-Alert.csv

Evidence references identify laboratory artefacts. Public availability is subject to sanitisation and privacy review.

## 24. Security Configuration Restoration

Temporary laboratory configurations were restored following the completion of practical testing.

| Configuration | Final verified state |
|---|---|
| WFP connection success auditing | Disabled |
| WFP connection failure auditing | Enabled |
| PowerShell MachinePolicy | Undefined |
| PowerShell UserPolicy | Undefined |
| PowerShell Process execution policy | Undefined |
| PowerShell CurrentUser execution policy | Undefined |
| PowerShell LocalMachine execution policy | Undefined |
| Remaining laboratory listeners | 0 |

The final configuration restoration verification passed.

## 25. Final Investigation Conclusion

The investigation successfully demonstrated an integrated security operations workflow encompassing network traffic analysis, threat intelligence, endpoint investigation, security telemetry processing and behavioural detection engineering.

No confirmed malicious activity or endpoint compromise was established within the defined observational investigation scope.

The developed PowerShell detection engine passed eight regression scenarios and successfully generated a structured security alert from controlled live Windows Security telemetry.

Independent packet-level and operating system evidence established a traceable relationship between the generated network activity, collected security events and resulting detection alert.

The project demonstrates practical competencies relevant to SOC analysis, network forensics, threat hunting, security automation and detection engineering.

**Investigation status:** Closed.

**Controlled live detection validation:** PASS.

**Final alert disposition:** Benign Laboratory Activity.

**Security configuration restoration:** PASS.

\---

*Independent Cybersecurity Portfolio Project â€” November 2026*


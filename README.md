# Network Traffic Analysis & Threat Detection Engineering

**SOC Operations | Network Forensics | Threat Hunting | Detection Engineering**

## Project Overview

This project demonstrates a practical Security Operations Centre (SOC) investigation workflow, combining network traffic analysis, endpoint security telemetry, threat intelligence and custom behavioural detection engineering.

The project progresses from passive network monitoring and protocol-level investigation to the development, testing and live validation of a PowerShell-based threat detection engine.

The primary objective is to identify potentially suspicious network behaviour, correlate independent security data sources and produce actionable, evidence-based security alerts.

## Key Achievements

| Metric | Result |
|---|---:|
| Baseline network packets analysed | 310 |
| Baseline IPv4 endpoints identified | 23 |
| Baseline TCP conversations identified | 26 |
| Conventional DNS query-response pairs correlated | 7 |
| Automated regression tests passed | 8/8 |
| Controlled live TCP connections established | 5/5 |
| TCP handshake packets independently verified | 15 |
| Live WFP security events retrieved | 259 |
| Matching laboratory security events | 10 |
| Correlated logical connections | 5 |
| Live security alerts generated and validated | 1 |

## Technical Environment

- Microsoft Windows

\- Wireshark

\- Npcap

\- Windows PowerShell

\- Windows Defender Firewall

\- Windows Filtering Platform (WFP)

\- Windows Security Event Logs

\- VirusTotal

\- CSV-based security reporting

\- GitHub

## Investigation Methodology

### 1. Network Baseline Analysis

Established a network traffic baseline through live packet acquisition, protocol hierarchy analysis, endpoint enumeration and conversation analysis.

Examined TCP, UDP, TLS, QUIC, DNS, mDNS and ARP traffic to establish observed network behaviour and identify activity requiring further investigation.

### 2. TCP and TLS Protocol Analysis

Investigated TCP connection establishment, retransmissions, duplicate acknowledgements, sequence numbers and encrypted application traffic.

Analysed TLS negotiation, cipher suites, Server Name Indication (SNI), Application-Layer Protocol Negotiation (ALPN) and supported protocol versions.

### 3. JA3 and JA4 Fingerprint Analysis

Extracted and compared TLS client fingerprints to investigate fingerprint consistency and variation.

Observed three distinct JA3 fingerprints sharing a common JA4 fingerprint, with differences consistent with TLS extension ordering variation.

Fingerprint matches were treated as investigative indicators rather than definitive application or malware attribution.

### 4. DNS Threat Hunting

Investigated DNS query-response relationships, response latency, query types, domain structure and potential tunnelling indicators.

Correlated DNS responses with subsequent TCP connections and TLS Client Hello messages.

No confirmed DNS tunnelling or command-and-control activity was identified within the observed capture.

### 5. Threat Intelligence and Endpoint Investigation

Investigated external IP addresses and associated malware indicators using VirusTotal.

Conducted targeted endpoint investigations involving:

\- Process enumeration

\- Executable digital signature verification

\- SHA-256 file hashing

\- Indicator of compromise matching

\- Endpoint security posture assessment

Threat intelligence associations were evaluated in context to avoid unsupported conclusions based solely on shared infrastructure.

### 6. ARP and Unclassified Traffic Investigation

Examined ARP address mappings, MAC address consistency and potential address spoofing indicators.

Investigated unclassified TCP and UDP traffic using packet structure, communication patterns and protocol characteristics.

No confirmed malicious activity was established within the limited investigation scope.

### 7. Security Telemetry Correlation

Collected Windows Filtering Platform Event ID 5156 records and correlated them with independently captured network traffic.

Implemented structured security data processing through:

\- XML event parsing

\- Process-level network attribution

\- Security telemetry normalisation

\- Multi-attribute event correlation

\- Connection-level deduplication

\- Original event record preservation

### 8. Behavioural Detection Engineering

Developed a reusable PowerShell detection function to identify potential TCP port-scanning behaviour.

The detection rule evaluates distinct TCP destination ports within a configurable sliding time window.

| Detection parameter | Default configuration |
|---|---|
| Detection name | Potential TCP Port Scan |
| Distinct destination port threshold | 5 |
| Detection window | 60 seconds |
| Protocol | TCP |
| Alert severity | Medium |
| Grouping attributes | Process ID, source IP, destination IP |

## Detection Architecture

```text
Controlled Network Activity
          |
          +-----------------------------+
          |                             |
          v                             v
Wireshark Packet Capture       Windows Security Events
          |                         WFP Event 5156
          v                             |
TCP Packet Analysis                     v
Handshake Validation           XML Parsing and Normalisation
          |                             |
          |                             v
          |                    Event Correlation and
          |                    Deduplication
          |                             |
          +-- Analyst Validation -------+
                                        |
                                        v
                               PowerShell Detection Engine
                                        |
                                        v
                               Structured Security Alert
                                        |
                                        v
                               CSV Export and Validation
```

Wireshark and Windows Filtering Platform provide independent
network and host telemetry sources.

Packet-level observations support analyst-led cross-validation
of controlled connection activity. The PowerShell detection
function consumes normalised and correlated WFP connection
records, not Wireshark packet captures.

Telemetry collection, normalisation and deduplication were
performed separately from the saved batch detection function.

The implementation is a laboratory detection prototype,
not a continuous production monitoring service.

## Detection Validation

The detection engine was evaluated through eight automated regression scenarios covering:

\- Single-connection activity

\- Repeated connections to the same port

\- Activity below the detection threshold

\- Activity meeting the detection threshold

\- Activity exceeding the detection time window

\- Process-level separation

\- Earlier qualifying connection bursts

\- UDP protocol exclusion

All eight regression scenarios passed.

### Controlled Live Validation

A controlled loopback experiment established five legitimate TCP connections to five distinct local listening ports.

Wireshark independently verified all five TCP three-way handshakes.

A total of 259 Windows Filtering Platform security events were retrieved within the experiment's time window. Ten matching security records were isolated and consolidated into five logical TCP connections.

The saved detection engine successfully generated one medium-severity alert using the correlated live security telemetry.

The resulting alert was exported to CSV, reimported and validated.

**Final live detection result: PASS**

## Repository Structure

```text
Network-Traffic-Threat-Detection/
|
|-- README.md
|-- Investigation-Report.md
|-- Network-Baseline-Analysis.md
|-- TCP-TLS-Analysis.md
|-- JA3-JA4-Fingerprint-Analysis.md
|-- DNS-Threat-Hunting.md
|-- Endpoint-Conversation-Analysis.md
|-- Threat-Intelligence-Analysis.md
|-- Detection-Logic.md
|-- Detection-Filters.md
|-- Test-Results.md
|-- Lessons-Learned.md
|
|-- scripts/
|   `-- SOC-PortScan-Detector.ps1
|
|-- tests/
|   `-- Test-PortScan-Detector.ps1
|
|-- reports/
|   |-- PortScan-Regression-Results.csv
|   |-- PortScan-Synthetic-Alert.csv
|   `-- PortScan-Live-Alert.csv
|
|-- evidence/
|   |-- 20 sanitised PNG screenshots
|   `-- Evidence-Manifest.csv
|
`-- .gitignore
```

The completed portfolio contains 39 files, including 12 Markdown documents, two PowerShell scripts, four CSV files, 20 sanitised screenshots and one Git exclusion configuration file.

## Portfolio Navigation

### Investigation and network analysis

| Document | Description |
| --- | --- |
| [Investigation Report](Investigation-Report.md) | Consolidated investigation findings and conclusions |
| [Network Baseline Analysis](Network-Baseline-Analysis.md) | Protocol distribution and baseline traffic characteristics |
| [TCP and TLS Analysis](TCP-TLS-Analysis.md) | Transport-layer behaviour and encrypted session analysis |
| [JA3 and JA4 Fingerprint Analysis](JA3-JA4-Fingerprint-Analysis.md) | TLS fingerprint comparison and correlation |
| [DNS Threat Hunting](DNS-Threat-Hunting.md) | DNS behaviour, response analysis and threat-hunting methodology |
| [Endpoint and Conversation Analysis](Endpoint-Conversation-Analysis.md) | Endpoint statistics, traffic flows and protocol investigation |
| [Threat Intelligence Analysis](Threat-Intelligence-Analysis.md) | IP reputation, malware indicators and scoped endpoint IOC hunting |

### Detection engineering and validation

| Artefact | Description |
| --- | --- |
| [Detection Logic](Detection-Logic.md) | Detection methodology, correlation and behavioural rule design |
| [Detection Filters](Detection-Filters.md) | Wireshark filters and threat-hunting expressions |
| [Test Results](Test-Results.md) | Laboratory validation and regression testing |
| [PowerShell Port Scan Detector](scripts/SOC-PortScan-Detector.ps1) | Batch behavioural detection function |
| [Automated Regression Tests](tests/Test-PortScan-Detector.ps1) | Eight reproducible synthetic test scenarios |
| [Regression Results CSV](reports/PortScan-Regression-Results.csv) | Recorded regression test outcomes |
| [Synthetic Alert CSV](reports/PortScan-Synthetic-Alert.csv) | Positive synthetic detection result |
| [Live Alert CSV](reports/PortScan-Live-Alert.csv) | Controlled benign loopback detection result |
| [Lessons Learned](Lessons-Learned.md) | Technical reflection, limitations and development priorities |

### Selected visual evidence

| Evidence | Demonstrated competency |
| --- | --- |
| [Protocol Hierarchy](evidence/06-Protocol-Hierarchy-Analysis.png) | Network traffic profiling |
| [IPv4 Endpoint Analysis](evidence/07-IPv4-Endpoint-Analysis.png) | Endpoint traffic analysis |
| [IPv4 Conversation Analysis](evidence/08-IPv4-Conversation-Analysis.png) | Directional traffic investigation |
| [Malware IOC Classification](evidence/24-Malware-IOC-Classification.png) | Threat intelligence interpretation |
| [SHA-256 Endpoint IOC Hunting](evidence/25-SHA256-Endpoint-IOC-Hunting.png) | Scoped indicator hunting |
| [WFP Telemetry Normalisation](evidence/40-WFP-Security-Telemetry-Normalisation.png) | Structured security telemetry processing |
| [Independent Regression Execution](evidence/52-Port-Scan-Detector-Independent-Execution.png) | Automated detection validation |
| [Live TCP SYN Validation](evidence/56-Live-TCP-SYN-Detection-Validation.png) | Packet-level validation |
| [Live WFP Event Deduplication](evidence/60-Live-WFP-Event-Correlation-Deduplication.png) | Security event correlation |
| [Live Detection Alert](evidence/61-Live-Port-Scan-Threat-Detection-Alert.png) | Controlled behavioural detection |
| [Security Configuration Restoration](evidence/63-Final-Security-Configuration-Restoration.png) | Laboratory configuration restoration |

The complete published screenshot inventory is available in the [evidence directory](evidence/).

## Evidence Integrity and Publication Controls

The public evidence collection contains 20 selected screenshots.

- Sensitive network identifiers have been redacted.
- 18 embedded PNG text metadata chunks were removed.
- All retained PNG chunks were verified against the reviewed source copies.
- No image re-encoding was performed during final metadata removal.
- SHA-256 hashes and file sizes are recorded in the [Evidence Manifest](evidence/Evidence-Manifest.csv).
- Unpublished screenshots are identified as such in the relevant investigation documents.
- Raw packet captures and raw Windows Security event logs are excluded.

Redacted screenshots support the documented findings but do not independently establish every original address-level, identifier-level or packet-level observation.

The live detection experiment used benign loopback TCP connections. Its results demonstrate laboratory rule behaviour rather than confirmed malicious activity or production detection accuracy.

Wireshark packet captures and Windows Filtering Platform security events were separate telemetry sources correlated during the controlled investigation. Wireshark did not generate the Windows security events.

## Running the Regression Tests

From the repository root, execute the following command using Windows PowerShell:

    powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File ".\\tests\\Test-PortScan-Detector.ps1"

The test suite evaluates the saved detection function against predefined synthetic scenarios and reports the validation results.

## Technical Competencies Demonstrated

\- Security Operations Centre fundamentals

\- Network traffic analysis and network forensics

\- TCP/IP protocol investigation

\- TLS fingerprint analysis

\- DNS threat hunting

\- Threat intelligence and IOC investigation

\- Windows Security Event Log analysis

\- Windows Filtering Platform telemetry analysis

\- PowerShell scripting and automation

\- Behavioural detection engineering

\- Security data extraction and transformation

\- Event correlation and deduplication

\- Automated detection regression testing

\- Security alert generation and reporting

\- Evidence-based security investigation

## Limitations

The detection engine currently operates as a batch-processing function rather than a continuous monitoring service.

The live validation uses permitted TCP connections and does not establish detection coverage for unsuccessful or blocked scanning attempts.

The controlled experiment reproduces a behavioural detection pattern using legitimate local network activity. It does not represent an actual malicious attack.

The regression test pass rate reflects the defined laboratory scenarios and should not be interpreted as production detection accuracy.

Production-scale performance, continuous monitoring, SIEM integration and real-world false-positive rates have not been evaluated.

## Security and Privacy

All active experiments were conducted within an authorised local laboratory environment.

Temporary Windows audit and PowerShell execution policy changes were restored after testing. All temporary laboratory listening sockets were closed.

Raw network captures containing unrelated or potentially sensitive traffic are excluded from public distribution.

## Project Conclusion

This project demonstrates the integration of network forensics, security telemetry analysis, threat hunting and behavioural detection engineering within an evidence-driven SOC workflow.

It establishes a practical foundation for security monitoring, alert investigation, detection development and future SIEM integration.

\---

*Independent Cybersecurity Portfolio Project | November 2026*


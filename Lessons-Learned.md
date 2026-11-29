# Network Threat Detection Engineering - Lessons Learned

## 1. Executive Summary

This document presents the technical lessons, investigative insights, professional competencies and development opportunities identified during an independent network traffic analysis and threat detection engineering project.

The project combined Wireshark packet analysis, network threat hunting, cyber threat intelligence, Windows security telemetry, PowerShell scripting, behavioural detection engineering and structured security reporting.

The investigation progressed from passive network traffic analysis to the development and controlled live validation of a reusable TCP port-scan detection prototype.

The project reinforced the importance of evidence-based investigation, contextual security analysis, reproducible testing, responsible evidence handling and continuous detection improvement.

## 2. Project Learning Objectives

The primary learning objectives were:

\- Develop practical network security analysis capabilities.

\- Understand network protocol behaviour.

\- Investigate potentially suspicious communications.

\- Apply structured cyber threat hunting methodologies.

\- Correlate network and endpoint security telemetry.

\- Develop reusable security detection logic.

\- Validate detection behaviour through systematic testing.

\- Produce professional security investigation documentation.

\- Understand the limitations of laboratory detection systems.

\- Develop competencies relevant to Security Operations Centre environments.

## 3. Network Visibility and Baselining

### Key Lesson

Effective threat detection begins with understanding normal network behaviour.

The baseline capture contained 310 packets collected over approximately 42 seconds.

Protocol hierarchy, endpoint statistics and conversation statistics provided an initial understanding of the observed network environment.

The investigation demonstrated that ordinary application activity can generate numerous encrypted connections, DNS transactions, retransmissions and background communications.

### Professional Application

A SOC analyst should establish an appropriate behavioural baseline before classifying activity as anomalous.

Baselines should account for:

\- Expected application behaviour.

\- Network architecture.

\- Endpoint roles.

\- Communication frequency.

\- Protocol distribution.

\- Traffic volume.

\- Time-dependent activity.

### Limitation

A short observation interval cannot establish a comprehensive production network baseline.

Longer observation periods and representative workloads would improve behavioural understanding.

## 4. Network Reconnaissance Investigation

### Key Lesson

Multiple TCP connection initiation packets do not independently establish network scanning.

The baseline investigation identified six initial TCP SYN packets involving four external destination addresses.

All observed initial connection attempts targeted TCP port 443.

This activity did not establish a multi-port scanning pattern.

### Professional Application

Reconnaissance investigations should consider:

\- Distinct destination ports.

\- Distinct destination hosts.

\- Connection frequency.

\- Observation windows.

\- Connection outcomes.

\- Source process identity.

\- Authorised vulnerability scanning activity.

The investigation reinforced the importance of distinguishing vertical port scanning, horizontal service discovery and ordinary application communication.

## 5. TCP Connection Analysis

### Key Lesson

Understanding TCP connection lifecycles improves the interpretation of network security telemetry.

The project examined:

\- Initial SYN packets.

\- SYN-ACK responses.

\- Final handshake acknowledgements.

\- Sequence numbers.

\- Acknowledgement numbers.

\- Payload lengths.

\- Connection termination.

\- Retransmissions.

\- Selective acknowledgements.

The controlled loopback experiments demonstrated successful TCP connection establishment through independently observable packet sequences.

### Professional Application

TCP handshake analysis can assist with determining whether an observed connection attempt received a response and progressed to connection establishment.

However, successful connection establishment does not independently establish the legitimacy of subsequent application activity.

## 6. Transport-Layer Anomalies

### Key Lesson

Network protocol anomalies are not necessarily security incidents.

TCP retransmissions, duplicate acknowledgements and selective acknowledgement behaviour may arise from legitimate transport-layer recovery mechanisms.

The investigation identified single-byte TCP exchanges and selective acknowledgement characteristics consistent with possible connection maintenance or duplicate-data handling.

Definitive application-level explanations were not established.

### Professional Application

Transport-layer anomalies should be investigated alongside network conditions, application behaviour and additional security evidence.

An analyst should avoid escalating ordinary network reliability issues as confirmed malicious activity without corroboration.

## 7. Encrypted Network Traffic Analysis

### Key Lesson

Encryption reduces payload visibility but does not eliminate investigative opportunities.

The project examined TLS handshake metadata, including:

\- Offered protocol versions.

\- Negotiated protocol versions.

\- Cipher suites.

\- Server Name Indication.

\- Supported groups.

\- Application-Layer Protocol Negotiation.

\- TLS fingerprint information.

The selected TLS handshake negotiated TLS 1.3.

The investigation demonstrated that legacy TLS version fields may differ from the negotiated protocol version.

### Professional Application

SOC analysts can use available encrypted communication metadata to support investigations without decrypting private application content.

Encrypted traffic should not be classified as malicious solely because its application payload is unreadable.

## 8. TLS Fingerprinting

### Key Lesson

TLS fingerprints provide useful behavioural characteristics but do not uniquely identify applications or malware.

The investigation identified three Client Hello messages with different JA3 fingerprints but a shared JA4 fingerprint.

Comparison of the JA3 source strings identified differences in TLS extension ordering.

The observed differences were consistent with extension ordering variation.

### Professional Application

TLS fingerprints can support:

\- Encrypted traffic clustering.

\- Threat intelligence enrichment.

\- Behavioural investigation.

\- Identification of potentially unusual TLS clients.

\- Correlation across network observations.

Fingerprint matches should be evaluated alongside destination information, endpoint telemetry and application context.

A fingerprint match alone does not establish malicious activity or common process identity.

## 9. DNS Threat Hunting

### Key Lesson

DNS analysis provides valuable visibility into network communication and application behaviour.

The baseline investigation identified seven conventional DNS queries and seven corresponding responses.

The investigation examined:

\- Query types.

\- Domain name structures.

\- DNS response codes.

\- Query and response correlation.

\- Response timing.

\- Answer records.

\- Domain label counts.

\- Potential tunnelling indicators.

No confirmed DNS tunnelling or malicious DNS communication was established.

### Professional Application

DNS threat hunting should combine multiple behavioural characteristics rather than relying on a single indicator.

Long domain names, unusual record types and repeated queries may have legitimate explanations.

Representative baselines and endpoint attribution are important for improving DNS investigation confidence.

## 10. DNS Response Interpretation

### Key Lesson

A DNS response without answer records is not necessarily a failed domain resolution.

The investigation identified a successful DNS response containing no answer records and relevant authority information.

The response was consistent with NODATA rather than NXDOMAIN.

The corresponding parallel address query returned IPv4 address records.

### Professional Application

Accurate DNS investigation requires distinguishing between:

\- Successful resolution.

\- Successful responses without requested records.

\- Nonexistent domain responses.

\- Server failures.

\- Refused requests.

\- Unanswered transactions.

Incorrect interpretation of DNS response codes can produce misleading security conclusions.

## 11. Cross-Protocol Correlation

### Key Lesson

Combining observations across protocols strengthens investigative conclusions.

The project correlated a DNS response containing an external IPv4 address with a subsequent TCP connection and TLS Client Hello involving the corresponding service.

This established a meaningful relationship between domain resolution and observed network communication.

### Professional Application

Cross-protocol correlation can support:

\- Destination identification.

\- Communication sequence reconstruction.

\- Investigation timeline development.

\- Encrypted traffic analysis.

\- Threat intelligence enrichment.

However, temporal and protocol correlation does not automatically establish the originating endpoint process.

Additional endpoint telemetry is required for stronger process attribution.

## 12. Endpoint and Conversation Analysis

### Key Lesson

Network traffic volume provides investigative context rather than direct evidence of compromise.

The baseline contained 23 observed IPv4 endpoints and 26 TCP conversations.

The investigation prioritised selected external communications using endpoint and conversation statistics.

These statistics provided visibility into:

\- Communication relationships.

\- Packet counts.

\- Traffic volumes.

\- Communication duration.

\- Traffic directionality.

### Professional Application

SOC analysts should prioritise unusual or high-impact communications while considering the expected operational role of the endpoint.

High traffic volume alone does not establish malicious activity.

## 13. Traffic Asymmetry and Potential Exfiltration

### Key Lesson

A substantial outbound-to-inbound traffic imbalance is an investigative indicator, not proof of data theft.

The selected TCP stream contained:

\- 17,947 bytes of observed outbound TCP payload.

\- 1,373 bytes of observed inbound TCP payload.

\- An outbound-to-inbound payload ratio of approximately 13.07 to 1.

The investigation also identified two similar outbound payload bursts.

No confirmed unauthorised data transfer was established.

### Professional Application

Potential exfiltration investigations should consider:

\- Destination reputation.

\- Endpoint process identity.

\- Application functionality.

\- Data sensitivity.

\- Historical communication patterns.

\- Transfer frequency.

\- User activity.

\- Authorised cloud services.

Encrypted transport payload measurements must not be represented as verified plaintext data volumes.

## 14. Historical Process Attribution

### Key Lesson

Current endpoint observations cannot automatically establish historical process ownership.

The investigation identified active connections associated with a legitimate browser process communicating with a previously observed external address.

However, the current connection tuples did not match the historical captured connections.

Historical successful connection auditing was unavailable for the relevant observation period.

Consequently, historical process attribution remained unresolved.

### Professional Application

Reliable historical attribution requires appropriately retained telemetry, including:

\- Connection timestamps.

\- Source and destination addresses.

\- Source and destination ports.

\- Process identifiers.

\- Executable information.

\- Relevant process creation records.

Analysts should explicitly document attribution gaps rather than infer certainty from incomplete evidence.

## 15. Cyber Threat Intelligence Interpretation

### Key Lesson

Threat intelligence findings require contextual interpretation.

The project investigated selected external infrastructure addresses using VirusTotal.

Both selected addresses returned zero vendor detections at the time of investigation.

Associated file relationship information nevertheless included files with malicious classifications.

These relationships did not establish local endpoint compromise.

### Professional Application

Threat intelligence should be treated as supporting evidence rather than a definitive verdict.

Shared infrastructure may be used by numerous unrelated legitimate and malicious applications.

An IP address with zero vendor detections is not guaranteed to be safe.

A malicious file associated with shared infrastructure does not independently establish that a local endpoint contains that file.

## 16. Indicator of Compromise Investigation

### Key Lesson

Indicator-based investigations must distinguish external intelligence from locally verified evidence.

The project investigated a selected malware-related file hash and associated filename.

Local process, filename and SHA256 hash searches did not identify a matching indicator within the examined scope.

The investigation did not establish local infection.

### Professional Application

IOC investigations should document:

\- Indicator source.

\- Indicator type.

\- Intelligence confidence.

\- Search scope.

\- Search methodology.

\- Matching results.

\- Unexamined locations.

\- Access restrictions.

\- Relevant investigation limitations.

A negative IOC search does not prove that an endpoint is free from compromise.

## 17. Endpoint Security Posture

### Key Lesson

Installed security software and active protection status are distinct concepts.

The investigation examined Windows Security, Microsoft Defender configuration and McAfee operational status.

Microsoft Defender was observed operating in passive mode while McAfee was identified as the active antivirus provider.

The examined McAfee quarantine interface contained no quarantined items.

### Professional Application

Endpoint security posture investigations should verify the actual operational state of protection mechanisms.

Relevant considerations include:

\- Active security provider.

\- Real-time protection status.

\- Security service availability.

\- Signature currency.

\- Tamper protection.

\- Available detection history.

\- Endpoint telemetry visibility.

An empty quarantine interface does not establish the absence of historical security incidents.

## 18. Executable Digital Signature Verification

### Key Lesson

Digital signatures provide useful information about executable identity and integrity.

The investigation verified digital signatures associated with selected legitimate Windows and browser executables.

Valid signatures supported the assessment of executable provenance.

### Professional Application

Executable investigations should combine:

\- Digital signature status.

\- Publisher information.

\- File location.

\- File hash.

\- Process behaviour.

\- Network communication.

\- Threat intelligence.

A valid digital signature does not guarantee that an executable is harmless or that its current behaviour is authorised.

## 19. ARP Security Investigation

### Key Lesson

Local network address mapping requires contextual investigation.

The baseline contained three ARP requests and three ARP replies.

The examined workstation replies contained a consistent hardware address.

No conflicting workstation mappings, duplicate-address indicators or gratuitous ARP indicators were observed.

No confirmed ARP poisoning was established.

### Professional Application

ARP investigations should consider:

\- Hardware address consistency.

\- IP-to-MAC mapping changes.

\- Gateway identity.

\- Duplicate-address indicators.

\- Gratuitous ARP activity.

\- Network configuration changes.

The absence of suspicious ARP observations within a short capture does not establish comprehensive protection against local network attacks.

## 20. Unclassified Network Communications

### Key Lesson

Traffic that is not recognised by a protocol dissector is not automatically malicious.

The project investigated four generic UDP packets communicating with an external address over UDP port 443.

Payload structure and repeated byte sequences supported a probable QUIC interpretation.

The original handshake and definitive protocol identification were unavailable.

The final assessment remained probable QUIC with moderate confidence.

### Professional Application

Unclassified traffic investigations should examine:

\- Transport protocol.

\- Service port.

\- Endpoint ownership.

\- Packet structure.

\- Communication direction.

\- Repeated payload characteristics.

\- Available handshake information.

\- Protocol dissector limitations.

Uncertainty should be documented explicitly rather than replaced with unsupported protocol attribution.

## 21. Windows Security Telemetry

### Key Lesson

Packet captures and endpoint security events provide complementary investigative visibility.

Wireshark provided packet-level evidence.

Windows Filtering Platform Event ID 5156 provided permitted connection telemetry containing process and connection information.

The controlled experiments demonstrated how these independent sources could be correlated.

### Professional Application

A SOC analyst should understand the capabilities and limitations of available telemetry sources.

Packet analysis supports network behaviour investigation.

Endpoint security events can provide additional process and connection context.

Neither source independently provides complete visibility into every security event.

## 22. Security Event Normalisation

### Key Lesson

Raw security event data must be transformed into consistent structures before reliable detection logic can be applied.

The project extracted and normalised relevant Windows Filtering Platform event attributes.

The resulting records represented timestamps, process information, network addresses, transport ports, protocol, direction and connection disposition.

### Professional Application

Normalisation improves:

\- Detection consistency.

\- Data quality.

\- Cross-source correlation.

\- Automated processing.

\- Structured reporting.

\- Investigative reproducibility.

Production normalisation pipelines should also validate missing fields, unexpected values and inconsistent timestamps.

## 23. Event Correlation and Deduplication

### Key Lesson

Multiple security events may represent the same underlying network activity.

The initial controlled experiment generated two matching security events representing one logical connection.

The final controlled experiment generated ten matching events representing five logical connections.

Correlation reduced the matching event count by 50 percent while retaining original event identifiers.

### Professional Application

Deduplication helps prevent misleading connection counts and inflated detection statistics.

Production correlation should additionally account for:

\- Temporal proximity.

\- Process identifier reuse.

\- Connection tuple reuse.

\- Host identity.

\- Event ordering.

\- Repeated legitimate connections.

The implemented laboratory correlation approach should not be applied indiscriminately across long observation periods.

## 24. Detection Engineering Principles

### Key Lesson

Effective behavioural detection requires clearly defined conditions and measurable acceptance criteria.

The implemented detection prototype evaluated five distinct TCP destination ports within a 60-second sliding observation window.

Connections were grouped by process identifier, source address and destination address.

The detection function generated a medium-severity alert when the configured condition was satisfied.

### Professional Application

Detection engineering should consider:

\- Detection objectives.

\- Required telemetry.

\- Grouping attributes.

\- Threshold selection.

\- Observation windows.

\- Alert severity.

\- Expected false positives.

\- Detection limitations.

\- Operational response requirements.

Detection logic should be understandable, reproducible and maintainable.

## 25. Distinct Value Counting

### Key Lesson

Total event volume and distinct behavioural characteristics are different detection measures.

The repeated-port test generated ten synthetic connections involving one destination port.

No alert was generated.

The positive scenario involved five distinct destination ports and generated one alert.

### Professional Application

Detection engineers should select aggregation methods that accurately represent the intended behaviour.

Incorrect aggregation may inflate alert volumes or fail to identify relevant activity.

Distinct destination port counting was appropriate for the defined laboratory detection condition.

## 26. Temporal Detection Logic

### Key Lesson

The timing of security events is fundamental to behavioural detection.

Five distinct destination ports distributed over 120 seconds did not satisfy the configured 60-second observation window.

An earlier qualifying burst was successfully detected even when later activity occurred outside the original qualifying interval.

### Professional Application

Sliding observation windows support retrospective behavioural detection.

Production implementations should additionally evaluate:

\- Exact boundary conditions.

\- Delayed event ingestion.

\- Out-of-order records.

\- Time zone consistency.

\- Clock synchronisation.

\- Persistent detection state.

\- Repeated alert suppression.

These additional conditions were not comprehensively validated during the project.

## 27. Process-Level Detection Isolation

### Key Lesson

Appropriate grouping prevents unrelated activity from being incorrectly combined.

The regression test involving five different process identifiers produced no alert because each process group contained only one distinct destination port.

### Professional Application

Grouping strategies should reflect the behaviour being detected.

Process-level grouping can reduce inappropriate aggregation.

However, it may also miss coordinated activity distributed across multiple processes.

Production detection systems may require complementary host-level, user-level and network-level detection rules.

## 28. Regression Testing

### Key Lesson

Detection logic should be validated against both positive and negative scenarios.

The project implemented eight regression scenarios.

All eight produced their expected alert counts.

The regression suite included:

\- Single-connection activity.

\- Repeated destination port activity.

\- Below-threshold activity.

\- Threshold-matching activity.

\- Temporal window separation.

\- Process isolation.

\- Earlier qualifying activity.

\- UDP protocol exclusion.

### Professional Application

Regression testing supports detection maintenance by identifying unintended changes in behaviour.

Tests should be repeated whenever detection logic, thresholds or telemetry processing components are modified.

The observed 100 percent laboratory pass rate does not establish production detection accuracy.

## 29. Reproducibility and Independent Execution

### Key Lesson

A security script should not depend unnecessarily on the state of an interactive development session.

The detection function was saved as a reusable PowerShell script.

A standalone regression test suite was created and executed in a separate PowerShell process.

Both scripts passed static syntax validation.

Independent regression execution completed with eight successful scenarios and a process exit code of zero.

### Professional Application

Reproducible security engineering benefits from:

\- Version-controlled scripts.

\- Explicit dependencies.

\- Relative repository paths.

\- Deterministic test fixtures.

\- Documented execution procedures.

\- Meaningful exit codes.

\- Repeatable acceptance criteria.

These practices improve maintainability and support collaborative development.

## 30. Controlled Live Detection Validation

### Key Lesson

Synthetic testing should be complemented by controlled live telemetry validation where appropriate.

The final controlled experiment generated five authorised TCP connections.

Wireshark independently verified fifteen TCP handshake packets.

Windows Filtering Platform telemetry processing identified ten matching security events from 259 retrieved records.

The matching records were correlated into five logical connections.

The detection prototype generated one expected medium-severity alert.

### Professional Application

Controlled live validation helps establish whether actual security telemetry can be transformed into records suitable for detection.

The experiment validated the defined laboratory workflow.

It did not establish continuous monitoring capability or comprehensive detection of real-world port scanning.

## 31. Alert Triage and Security Disposition

### Key Lesson

A technically correct detection alert does not necessarily represent a malicious incident.

The controlled live connections satisfied the implemented port-scan detection condition.

The resulting alert was investigated and classified as benign laboratory activity.

### Professional Application

SOC alert triage should distinguish between:

\- Detection rule activation.

\- Suspicious activity.

\- Authorised activity.

\- Confirmed malicious activity.

\- Confirmed security incidents.

An analyst should investigate context before recommending containment or escalation.

This distinction is essential for reducing unnecessary operational disruption.

## 32. Structured Security Reporting

### Key Lesson

Security detection results should be preserved in consistent and reviewable formats.

The project produced three structured CSV reports:

\- Regression test results.

\- Synthetic security alert.

\- Controlled live security alert.

The exported reports were reimported to verify record counts and selected attributes.

### Professional Application

Structured reporting supports:

\- Security alert review.

\- Investigation handover.

\- Detection validation.

\- Audit traceability.

\- Security metrics.

\- Future system integration.

Production reporting should also consider schema versioning, access controls, data retention and sensitive information handling.

## 33. Security Configuration Management

### Key Lesson

Temporary security configuration changes should be documented and reversed after authorised testing.

Successful Windows Filtering Platform connection auditing was temporarily enabled to support telemetry collection.

The original failure-only auditing configuration was restored after testing.

A temporary process-scoped PowerShell execution policy was also removed.

Final validation confirmed that no laboratory listeners remained active.

### Professional Application

Security testing should include:

\- Initial configuration verification.

\- Authorised change scope.

\- Temporary configuration documentation.

\- Defined rollback procedures.

\- Post-test verification.

\- Evidence of successful restoration.

These practices reduce the risk of unintended operational changes.

## 34. Operational Security and Evidence Privacy

### Key Lesson

Cybersecurity evidence may contain sensitive information even when the investigation is conducted for educational purposes.

Packet captures and security event exports may reveal private network addresses, hardware identifiers, user information and application metadata.

The intended restrictive capture filter was not successfully applied during the final live experiment.

The complete capture therefore contained unrelated traffic.

### Professional Application

Public portfolio evidence should be reviewed for:

\- Private network addresses.

\- Hardware addresses.

\- User account identifiers.

\- Personal filesystem paths.

\- Authentication information.

\- Session-related identifiers.

\- Unrelated network communications.

\- Sensitive endpoint configuration details.

Raw unsanitised packet captures and security event exports should not be publicly distributed.

## 35. Professional Documentation Quality

### Key Lesson

Technical documentation requires validation just as executable security code does.

The portfolio preparation process identified formatting corruption introduced during document copying.

Observed issues included:

\- Escaped Markdown formatting characters.

\- Broken Markdown table continuity.

\- HTML whitespace entities.

\- Altered regular expression characters.

Targeted corrections and structural validation procedures were introduced.

### Professional Application

Security documentation should undergo:

\- Technical content review.

\- Formatting validation.

\- Code example reconciliation.

\- Evidence reference verification.

\- Sensitive information review.

\- Final rendering inspection.

A successful structural validation does not independently establish complete technical accuracy.

## 36. Analytical Judgement and Investigation Confidence

### Key Lesson

Professional cybersecurity investigations require disciplined management of uncertainty.

Throughout the project, potentially suspicious observations were assessed alongside legitimate alternative explanations.

The investigation distinguished between:

\- Directly observed facts.

\- Supporting contextual evidence.

\- Investigative hypotheses.

\- Probable explanations.

\- Unresolved attribution.

\- Confirmed security findings.

### Professional Application

Security analysts should communicate conclusions using confidence levels appropriate to the available evidence.

Unsupported certainty can result in incorrect incident classification, unnecessary containment and misleading security reporting.

## 37. Integration of Data Analytics and Cybersecurity

### Key Lesson

Data analytics methodologies are directly transferable to security operations.

The project applied analytical techniques including:

\- Data extraction.

\- Data transformation.

\- Data validation.

\- Data normalisation.

\- Grouping and aggregation.

\- Distinct value counting.

\- Temporal analysis.

\- Ratio analysis.

\- Data quality assessment.

\- Structured reporting.

These techniques supported network investigations and behavioural detection engineering.

### Professional Application

An analytical background can strengthen SOC capabilities in security telemetry investigation, alert enrichment, detection tuning and security performance reporting.

The project demonstrated the practical application of data analysis principles within a cybersecurity laboratory.

## 38. MITRE ATT&CK Context

### Key Lesson

MITRE ATT&CK provides a structured vocabulary for describing adversary behaviour and investigative objectives.

The implemented port-scan detection prototype was conceptually associated with Network Service Discovery, technique T1046.

Other investigations considered potential contexts involving DNS communication, web protocols, data exfiltration and ARP manipulation.

### Professional Application

ATT&CK mappings should be supported by clearly defined detection objectives and relevant telemetry.

Mapping a detection condition to an adversary technique does not establish that an adversary performed that technique.

No confirmed adversary activity was established during this project.

## 39. Technical Competency Development

| Competency | Demonstrated laboratory application |
|---|---|
| Network traffic analysis | Protocol hierarchy and packet investigation |
| Wireshark | Display filtering and conversation analysis |
| TCP analysis | Handshake and transport behaviour investigation |
| TLS analysis | Handshake metadata inspection |
| TLS fingerprinting | JA3 and JA4 comparison |
| DNS threat hunting | Query structure and transaction investigation |
| Network baselining | Protocol and endpoint statistics |
| Threat intelligence | External indicator enrichment |
| IOC investigation | Filename, process and hash searches |
| Endpoint security analysis | Protection status and signature verification |
| Windows Security logs | WFP Event ID 5156 investigation |
| PowerShell scripting | Reusable detection function development |
| Security telemetry processing | Extraction and normalisation |
| Event correlation | Logical connection deduplication |
| Detection engineering | Threshold-based sliding window detection |
| Regression testing | Eight defined test scenarios |
| Live detection validation | Controlled loopback experiment |
| Alert triage | Evidence-based benign disposition |
| Security reporting | Structured CSV output |
| Technical documentation | Investigation and validation reports |
| Operational security | Privacy awareness and configuration restoration |

These competencies were demonstrated in an independent laboratory environment rather than a production SOC deployment.

## 40. Development Priorities

### Priority 1 - Generalised Telemetry Collection

Develop a reusable collection component capable of retrieving relevant Windows Security events without relying on known experimental connection tuples.

### Priority 2 - Input Validation

Introduce validation for missing fields, malformed records, unexpected protocols and invalid timestamps.

### Priority 3 - Improved Event Correlation

Introduce temporal safeguards and additional identifiers to reduce incorrect correlation caused by repeated connection tuples or process identifier reuse.

### Priority 4 - Blocked Connection Coverage

Evaluate appropriate blocked connection telemetry and determine how it can complement permitted connection observations.

### Priority 5 - Additional Detection Testing

Expand regression coverage to include exact temporal boundaries, multiple destination groups, configurable thresholds and malformed inputs.

### Priority 6 - Persistent Detection State

Investigate mechanisms for continuous observation, repeated alert handling and cross-execution suppression.

### Priority 7 - SIEM Integration

Explore integration with a suitable Security Information and Event Management platform.

### Priority 8 - Production Performance Evaluation

Evaluate detection efficiency, memory utilisation and processing latency against representative telemetry volumes.

### Priority 9 - Detection Accuracy Evaluation

Use appropriately labelled and representative datasets to evaluate detection precision, recall and operational false-positive behaviour.

These priorities represent future development opportunities.

They were not implemented as part of the completed project.

## 41. Proposed Professional Development Roadmap

| Development area | Proposed activity |
|---|---|
| SIEM operations | Security event ingestion and investigation |
| Endpoint detection | Process and network event correlation |
| Detection rule development | Structured detection rule formats |
| Threat hunting | Hypothesis-driven investigation |
| Incident response | Investigation and escalation workflows |
| Network security monitoring | Network metadata and protocol analysis |
| Security automation | Reusable telemetry processing pipelines |
| Detection validation | Expanded automated regression testing |
| Security analytics | Alert metrics and detection performance analysis |
| Threat intelligence | Indicator enrichment and confidence assessment |

The roadmap provides a progression from foundational SOC laboratory experience towards more advanced security operations and detection engineering competencies.

## 42. Measurable Project Outcomes

| Metric | Observed result |
|---|---:|
| Baseline capture packets | 310 |
| Observed IPv4 endpoints | 23 |
| TCP conversations | 26 |
| Conventional DNS transaction pairs | 7 |
| Regression scenarios | 8 |
| Successful regression scenarios | 8 |
| Laboratory regression pass rate | 100% |
| Controlled live TCP connections | 5 |
| Verified live handshake packets | 15 |
| Retrieved live WFP events | 259 |
| Matching laboratory security events | 10 |
| Correlated logical connections | 5 |
| Generated live alerts | 1 |
| Structured CSV reports | 3 |
| Remaining laboratory listeners | 0 |

The reported metrics describe the completed laboratory activities.

They must not be interpreted as production SOC performance indicators.

## 43. Project Limitations

The project had the following limitations:

\- Short baseline observation period.

\- Incomplete historical process attribution.

\- Limited visibility into encrypted application payloads.

\- Incomplete protocol handshake visibility for selected communications.

\- Limited endpoint IOC search scope.

\- No independently labelled production threat dataset.

\- No confirmed malicious network activity.

\- No comprehensive blocked connection detection.

\- No continuous monitoring service.

\- No production SIEM integration.

\- No production-scale performance benchmarking.

\- Supplementary Wireshark filters not fully validated.

\- Final evidence availability and publication sanitisation requiring verification.

These limitations define the scope of the demonstrated competencies and the opportunities for future development.

## 44. Professional Reflection

This project strengthened my understanding of the relationship between network behaviour, endpoint telemetry, security detection logic and investigative decision-making.

I developed practical experience in examining network communications, evaluating potentially suspicious indicators and correlating observations across multiple security data sources.

The project reinforced that effective cybersecurity investigation requires more than identifying unusual traffic.

It requires understanding the technical context, considering legitimate explanations, validating hypotheses and communicating conclusions supported by evidence.

Developing and testing a reusable detection function demonstrated the value of applying data analytics, structured problem-solving and automation to security operations.

The controlled live experiment provided practical insight into the challenges of security telemetry collection, event normalisation, correlation and alert generation.

I also developed a stronger appreciation for detection limitations, false-positive management, reproducibility, operational security and responsible evidence handling.

These experiences provide a practical foundation for continued development in SOC operations, cyber threat hunting, security analytics and detection engineering.

## 45. Conclusion

The network traffic analysis and threat detection engineering project successfully combined foundational cybersecurity concepts with practical investigation, analytical problem-solving and security automation.

The project demonstrated the importance of understanding network protocols, evaluating security telemetry, correlating evidence and systematically validating detection logic.

The completed regression and controlled live experiments established a functional laboratory detection prototype with clearly documented limitations.

The most significant professional lesson was that effective cybersecurity investigation depends on evidence quality, analytical judgement and the ability to distinguish suspicious indicators from confirmed malicious activity.

The project provides a foundation for continued professional development in Security Operations Centre environments and related cybersecurity disciplines.

\---

Independent Cybersecurity Portfolio Project | November 2026


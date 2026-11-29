# Cyber Threat Intelligence and Endpoint IOC Investigation

## 1. Executive Summary

This report documents a cyber threat intelligence and endpoint Indicator of Compromise (IOC) investigation conducted within an authorised Windows workstation environment.

The investigation combined network traffic analysis, external infrastructure reputation assessment, malware classification, cryptographic hash comparison, endpoint process inspection and security posture verification.

Two external IPv4 addresses were investigated using VirusTotal. Both addresses returned zero security vendor detections out of 92 participating vendors at the time of investigation.

Related file intelligence identified several files containing malware detections. One selected malware-related SHA-256 indicator was investigated through a limited local endpoint hunt.

Four local executable files were successfully hashed and compared against the selected indicator. No matching hashes were identified.

Endpoint security posture analysis established that Microsoft Defender was operating in passive mode while McAfee reported active real-time protection.

No confirmed endpoint compromise was established within the defined investigation scope.

## 2. Investigation Objectives

\- Enrich network observations with external threat intelligence.

\- Investigate external IP address reputation.

\- Identify associated autonomous systems and network infrastructure.

\- Examine relationships between network infrastructure and detected malware files.

\- Interpret malware classification information.

\- Extract and investigate a selected SHA-256 indicator.

\- Conduct process-based and filename-based IOC hunting.

\- Perform cryptographic hash comparisons.

\- Verify executable digital signatures.

\- Assess endpoint antivirus protection.

\- Establish evidence-based security dispositions.

\- Document investigation limitations and escalation criteria.

## 3. Technical Environment

| Attribute | Description |
|---|---|
| Operating system | Microsoft Windows |
| Network analysis tool | Wireshark 4.6.10 |
| Capture driver | Npcap 1.89 |
| Threat intelligence platform | VirusTotal |
| Endpoint investigation tool | Windows PowerShell |
| Hashing algorithm | SHA-256 |
| Signature verification | Windows Authenticode |
| Endpoint protection | McAfee and Microsoft Defender |
| Investigation methodology | Passive network analysis and local endpoint inspection |
| Malware execution | Not performed |
| Malware sample acquisition | Not performed |

Sensitive workstation identifiers and personal filesystem paths have been excluded from this report.

## 4. Cyber Threat Intelligence Fundamentals

Cyber Threat Intelligence provides contextual information about potential threats, malicious infrastructure, adversary behaviour and security indicators.

Threat intelligence can support security operations through:

\- Alert enrichment.

\- Indicator validation.

\- Incident prioritisation.

\- Infrastructure attribution.

\- Malware classification.

\- Threat hunting.

\- Detection engineering.

\- Incident response decision-making.

Threat intelligence findings require contextual interpretation.

An infrastructure reputation result or malware relationship does not independently establish that a particular endpoint has been compromised.

## 5. Indicator of Compromise Classification

The investigation considered several indicator categories.

| Indicator category | Investigative purpose |
|---|---|
| IPv4 address | External infrastructure identification |
| Domain name | Service and destination context |
| SHA-256 hash | Exact file identity comparison |
| Filename | Preliminary endpoint discovery |
| Process name | Running process investigation |
| Digital signature | Executable publisher and integrity context |
| Network behaviour | Communication pattern assessment |
| Security product telemetry | Endpoint protection context |

Indicators were evaluated alongside independent evidence sources.

No individual indicator was treated as sufficient proof of compromise.

## 6. Investigation Workflow

The investigation followed a structured analytical process.

1\. Identify network communication requiring additional investigation.

2\. Isolate the relevant external destination.

3\. Retrieve external IP reputation information.

4\. Identify infrastructure ownership and autonomous system information.

5\. Examine related file intelligence.

6\. Select a relevant malware indicator.

7\. Investigate malware classification information.

8\. Search the local endpoint for matching process names.

9\. Search selected filesystem locations for matching filenames.

10\. Calculate SHA-256 hashes for selected local executables.

11\. Compare calculated hashes against the selected indicator.

12\. Assess endpoint protection status.

13\. Evaluate evidence gaps and alternative explanations.

14\. Assign a proportionate security disposition.

## 7. External Infrastructure Investigation

Two external IPv4 addresses were selected for threat intelligence enrichment.

| Indicator | Investigation trigger |
|---|---|
| 104.18.32.47 | High-volume TCP communication and outbound traffic asymmetry |
| 142.251.152.119 | Unclassified UDP communication over port 443 |

The selection criteria represented investigative priorities rather than confirmed malicious activity.

## 8. Cloudflare Infrastructure Investigation

### 8.1 Selected Indicator

    104.18.32.47

### 8.2 Network Context

The selected address represented the highest-volume external IPv4 endpoint within the original baseline capture.

| Attribute | Observed result |
|---|---|
| Transport protocol | TCP |
| External service port | 443 |
| Observed packets | 44 |
| Approximate traffic volume | 22 kB |
| Selected TCP stream payload ratio | 13.07:1 outbound to inbound |

The outbound traffic asymmetry justified additional investigation but did not independently establish data exfiltration.

### 8.3 VirusTotal Reputation Results

| Attribute | Observed result |
|---|---|
| IP address | 104.18.32.47 |
| Associated organisation | Cloudflare |
| Autonomous system | AS13335 |
| Associated network | 104.16.0.0/14 |
| Security vendor detections | 0 of 92 |
| Community score | -3 |
| Communicating file relationships | Approximately 4,200 |

These values represent historical observations recorded during the investigation.

They should not be interpreted as current reputation information.

### 8.4 Infrastructure Assessment

Cloudflare provides shared network infrastructure supporting numerous online services.

The same infrastructure may be associated with legitimate websites, applications and malicious services.

A zero-detection reputation result does not guarantee that every service using the infrastructure is trustworthy.

Similarly, a negative community score does not independently establish malicious activity.

## 9. Cloudflare Related File Intelligence

The VirusTotal relationship information displayed several files containing security vendor detections.

Selected observations included:

| Related file description | Vendor detections |
|---|---:|
| Android file with hash-like filename | 29 of 65 |
| chatGPT PREMIUM.apk | 25 of 67 |
| Android file with hash-like filename | 3 of 66 |
| Sora_v1.2025.307(2530704)_antisplit.apk | 1 of 67 |

The detection ratios describe the related files rather than the investigated IP address.

Different file analyses may involve different participating vendor counts.

The observed relationships did not establish that these files were downloaded, executed or present on the investigated workstation.

No related malware sample was downloaded or executed.

### Disposition

The related file information was retained as contextual threat intelligence.

No direct relationship between the detected files and the captured local communications was established.

## 10. Google Infrastructure Investigation

### 10.1 Selected Indicator

    142.251.152.119

### 10.2 Network Context

The selected address was associated with four UDP packets containing generic Data protocol payloads.

| Attribute | Observed result |
|---|---|
| Transport protocol | UDP |
| External service port | 443 |
| Observed packets | 4 |
| Outbound payload | 58 bytes |
| Inbound payload | 106 bytes |
| Total observed payload | 164 bytes |
| Protocol assessment | Probable QUIC |
| Protocol identification confidence | Moderate |

The original QUIC handshake was unavailable.

Wireshark did not conclusively identify the selected packets as QUIC.

### 10.3 VirusTotal Reputation Results

| Attribute | Observed result |
|---|---|
| IP address | 142.251.152.119 |
| Associated organisation | Google LLC |
| Autonomous system | AS15169 |
| Associated network | 142.250.0.0/15 |
| Security vendor detections | 0 of 92 |
| Community score | -7 |
| Communicating file relationships | Approximately 362,700 |

These values represent the information displayed during the original investigation.

### 10.4 Infrastructure Assessment

The destination was associated with shared Google infrastructure.

The infrastructure ownership and reputation results provided useful context but did not establish the specific application responsible for the captured communication.

The observed UDP traffic was not independently classified as malicious.

## 11. Google Related File Intelligence

Several related files contained security vendor detections.

| Related file description | Vendor detections |
|---|---:|
| HTML file associated with VirusShare naming | 2 of 61 |
| Android file with hash-like filename | 28 of 68 |
| Android Python-related APK | 8 of 68 |
| Windows executable named 7nm9go.exe | 58 of 70 |

The Windows executable was selected for additional investigation because of its substantial vendor detection count and relevance to the Windows endpoint environment.

The selection did not imply that the file was present on the local workstation.

## 12. Selected Malware Indicator

### 12.1 Indicator Details

| Attribute | Observed result |
|---|---|
| Filename | 7nm9go.exe |
| File category | Windows executable |
| Security vendor detections | 58 of 70 |
| Indicator type | SHA-256 |
| Classification context | Trojan and dropper |
| Associated malware labels | KillMBR, Killer and Gil |

### 12.2 SHA-256 Indicator

    0000b27cc03e487f37fb3c61aff580766ee086c6ac48bd34e7424f608b6dcce4

The hash was used as an exact file identity indicator during the local endpoint investigation.

The indicator was obtained from threat intelligence information.

The corresponding executable was not downloaded or executed.

## 13. Malware Classification Analysis

VirusTotal displayed malware classification information associated with the selected executable.

Observed classification labels included:

\- Trojan.

\- Dropper.

\- KillMBR.

\- Killer.

\- Gil.

These labels represent security vendor classification information.

Malware family naming conventions may differ between vendors.

The classification results were not independently verified through static or dynamic malware analysis.

### 13.1 Potential Malware Impact

KillMBR-related malware classifications may indicate destructive capabilities involving disk structures or boot records.

Potential impacts associated with such behaviour may include:

\- Operating system boot failure.

\- Loss of system availability.

\- Disk structure corruption.

\- Business interruption.

\- Data recovery requirements.

These impacts describe potential malware capabilities rather than observed effects on the investigated workstation.

No destructive activity was observed during the local investigation.

## 14. MITRE ATT&CK Contextual Mapping

The selected malware classification was considered against the MITRE ATT&CK framework.

| Attribute | Proposed mapping |
|---|---|
| Tactic | Impact |
| Parent technique | Disk Wipe |
| Technique identifier | T1561 |
| Sub-technique | Disk Structure Wipe |
| Sub-technique identifier | T1561.002 |

This mapping was considered a plausible analytical hypothesis based on the malware classification.

The selected executable was not executed or reverse engineered.

No direct behavioural evidence established that the file implemented the mapped technique.

The mapping must not be interpreted as confirmed adversary activity on the local workstation.

## 15. Endpoint IOC Hunting Strategy

The selected malware indicator was investigated through three complementary methods.

### 15.1 Process-Based Hunting

Search running processes for a name matching the selected executable.

### 15.2 Filename-Based Hunting

Search selected filesystem locations for files matching the known filename.

### 15.3 Hash-Based Hunting

Calculate SHA-256 hashes for selected local executable files and compare them with the known indicator.

Each method provides different investigative coverage.

Process and filename matching can identify obvious indicator occurrences but may fail when files are renamed or inactive.

Hash matching can identify an exact file independently of its filename.

However, hash matching does not identify modified malware variants with different hashes.

## 16. Running Process Investigation

Windows PowerShell was used to inspect running processes for the selected malware filename.

A representative investigation command is:

    Get-Process -Name '7nm9go' -ErrorAction SilentlyContinue

### Results

| Metric | Observed result |
|---|---:|
| Selected process name indicators | 1 |
| Matching running processes | 0 |

No matching running process was identified at the time of inspection.

### Limitations

The investigation did not establish whether the executable had previously run.

A process-name search cannot reliably identify renamed processes, injected code or all forms of fileless execution.

## 17. Filesystem IOC Investigation

Selected filesystem locations were examined for the known executable filename.

The investigation included:

\- Downloads.

\- Desktop.

\- Local application data.

\- Roaming application data.

\- Temporary files.

Recursive filename searches were performed using Windows PowerShell.

### Results

| Metric | Observed result |
|---|---:|
| Selected filename indicators | 1 |
| Matching filenames identified | 0 |

No matching filename was identified within the searched locations.

### Limitations

The search was not a comprehensive forensic examination of every storage location.

Access errors were suppressed during the search.

Consequently, the number of inaccessible locations was not independently established.

Renamed files and files outside the selected search locations may not have been identified.

## 18. SHA-256 Hash-Based IOC Hunting

Selected executable files were examined using cryptographic hash comparison.

The search focused on executable files located within:

\- Downloads.

\- Desktop.

\- Temporary files.

The PowerShell Get-FileHash cmdlet was used to calculate SHA-256 values.

Representative syntax:

    Get-FileHash -LiteralPath $filePath -Algorithm SHA256

Calculated hashes were compared with the selected malware indicator.

### 18.1 Validation Results

| Metric | Observed result |
|---|---:|
| Executable files discovered | 4 |
| Executable files successfully hashed | 4 |
| Hash calculation failures | 0 |
| Matching SHA-256 indicators | 0 |
| Non-matching executable hashes | 4 |

Hash calculation completion rate: 100%.

Observed exact indicator matches: 0%.

These percentages describe the four selected files only.

They do not establish endpoint-wide malware detection accuracy.

### 18.2 Investigative Interpretation

No exact SHA-256 match was identified among the four examined executable files.

This result reduced the evidence supporting the presence of the selected malware sample within the examined files.

It did not establish the absence of malware elsewhere on the endpoint.

## 19. Executable Digital Signature Verification

Executable signature verification was performed as part of the associated network and endpoint investigation.

Windows Authenticode was used to examine publisher and signature information.

Representative syntax:

    Get-AuthenticodeSignature -FilePath $executablePath

### 19.1 Google Chrome Verification

| Attribute | Observed result |
|---|---|
| Executable | chrome.exe |
| Publisher | Google LLC |
| Signature status | Valid |
| Investigation context | Current connections to Cloudflare infrastructure |

The signature verification provided supporting publisher and file integrity information.

Current Chrome connections could not be conclusively linked to the historical captured network streams because their source ports differed.

### 19.2 Signature Interpretation

A valid digital signature does not independently establish that every action performed by a signed executable is legitimate.

Signed applications may be abused, compromised or used to access malicious content.

Signature information should be evaluated alongside process behaviour and network evidence.

## 20. Microsoft Defender Security Posture Investigation

Microsoft Defender configuration and protection status were examined using PowerShell.

Relevant investigative commands included:

    Get-MpComputerStatus

    Get-MpThreatDetection

### 20.1 Observed Defender Status

| Security attribute | Observed result |
|---|---|
| Operating mode | Passive Mode |
| Antimalware service enabled | True |
| Antivirus enabled | True |
| Real-time protection enabled | False |
| Behaviour monitoring enabled | False |
| Tamper protection enabled | True |
| Signature update date | 27 November 2026 |
| Threat detection command output | No records returned |

The observed configuration indicated that Microsoft Defender was not operating as the primary real-time antivirus provider.

The absence of returned threat detection records did not establish that no historical threats had ever occurred.

## 21. Registered Endpoint Security Providers

Windows Security Center information was examined to identify registered antivirus products.

The investigation identified:

\- Microsoft Defender Antivirus.

\- McAfee endpoint protection.

The registration of multiple security products required additional examination to determine which product was providing active real-time protection.

The presence of a registered antivirus product does not independently establish that every protection component is operational.

## 22. McAfee Service Investigation

McAfee-related Windows services were examined to assess operational status.

| Observed service or component | Status | Startup configuration |
|---|---|---|
| McAfee WebAdvisor | Running | Automatic |
| mc-fw-host | Running | Automatic |
| McAfee scheduled task-related service | Stopped | Manual |
| mc-wps-update | Stopped | Manual |

The running services provided supporting evidence of active McAfee components.

Stopped manually configured services were not independently classified as security failures.

Some security product components may operate on demand.

Service status alone was insufficient to establish complete antivirus protection.

## 23. Active Antivirus Protection Verification

Windows Security and the McAfee application interface were inspected to verify the active protection provider.

### 23.1 Observed Protection Status

| Security attribute | Observed result |
|---|---|
| Windows Security antivirus provider | McAfee |
| McAfee protection status | On |
| Windows Security action requirement | No action reported |
| McAfee real-time scanning | Reported active |
| McAfee scan status | Reported up to date |

These observations supported the assessment that McAfee was providing active endpoint antivirus protection.

The observed Microsoft Defender passive configuration was consistent with the presence of another active antivirus provider.

### 23.2 Security Posture Assessment

Microsoft Defender real-time protection being disabled was not independently classified as an endpoint protection failure.

The complete endpoint protection architecture was evaluated using multiple information sources.

No independent antivirus effectiveness testing was performed.

## 24. McAfee Quarantine Investigation

The McAfee quarantine interface was inspected for retained threat items.

| Attribute | Observed result |
|---|---|
| Quarantine entries displayed | 0 |
| Selected malware filename present | Not observed |
| Selected malware hash present | Not established through quarantine metadata |

The quarantine interface did not display retained threat items at the time of inspection.

An empty quarantine does not establish that no historical detections occurred.

Previously removed items, expired records and detections recorded elsewhere may not be represented in the current quarantine interface.

A comprehensive historical McAfee detection log was not obtained.

## 25. Consolidated IOC Investigation Results

| Investigation method | Result | Interpretation |
|---|---|---|
| External IP reputation | Zero vendor detections for both selected IPs | Contextual intelligence |
| Related file investigation | Multiple detected files | Indirect infrastructure relationships |
| Selected malware classification | KillMBR-related labels | Threat intelligence classification |
| Running process search | Zero matching processes | Limited negative result |
| Filename search | Zero matching filenames | Limited negative result |
| SHA-256 comparison | Zero matches across four files | No exact match in examined files |
| Executable signature verification | Valid Chrome signature | Supporting publisher context |
| Microsoft Defender investigation | Passive Mode | Secondary protection context |
| McAfee protection verification | Reported active | Primary antivirus context |
| McAfee quarantine | Zero retained entries displayed | Limited current-state observation |
| Confirmed endpoint compromise | Not established | No confirmed incident |

## 26. Threat Intelligence Reliability Assessment

Threat intelligence information was evaluated according to its relevance and evidential limitations.

### 26.1 Direct Observations

Direct observations included:

\- Captured network packets.

\- Observed external destination addresses.

\- Current running process information.

\- Calculated local file hashes.

\- Executable signature status.

\- Reported endpoint security product configuration.

### 26.2 External Intelligence

External intelligence included:

\- VirusTotal IP reputation information.

\- Autonomous system information.

\- Communicating file relationships.

\- Security vendor malware classifications.

\- Community reputation scores.

### 26.3 Analytical Hypotheses

Analytical hypotheses included:

\- Possible data exfiltration associated with asymmetric traffic.

\- Probable QUIC communication.

\- Potential destructive malware capabilities.

\- Proposed MITRE ATT&CK technique mapping.

Analytical hypotheses were not presented as confirmed incidents.

The investigation maintained a distinction between observed facts, external intelligence and analytical interpretation.

## 27. Security Alert Triage and Disposition

### 27.1 Investigative Summary

The selected external network communications contained characteristics warranting additional investigation.

However, the available evidence did not establish:

\- A direct relationship between the captured communications and the selected malware executable.

\- Execution of the selected malware sample.

\- An exact malware hash match within the examined local files.

\- Confirmed malicious command-and-control activity.

\- Confirmed destructive disk activity.

\- Confirmed unauthorised data transfer.

\- Confirmed endpoint compromise.

### 27.2 Final Disposition

Investigated network observations with no confirmed malicious activity within the defined scope.

### 27.3 Response Decision

Immediate endpoint isolation, destructive remediation or blocking of shared Cloudflare and Google infrastructure was not justified by the available evidence.

Additional monitoring would be appropriate if corroborating indicators or suspicious behaviour emerged.

This disposition does not represent a comprehensive endpoint security clearance.

## 28. Escalation Criteria

Further incident investigation would be appropriate if additional evidence established:

\- An exact match to a known malicious file hash.

\- Execution of a confirmed malicious executable.

\- Unexpected process creation associated with suspicious network activity.

\- Repeated communications with independently confirmed malicious infrastructure.

\- Endpoint protection alerts associated with the investigated activity.

\- Unauthorised access to sensitive information.

\- Confirmed destructive disk modifications.

\- Corroborated data exfiltration indicators.

\- Evidence of persistence or unauthorised privilege escalation.

Escalation decisions should consider the reliability, relevance and independence of the supporting evidence.

## 29. Evidence Register

| Evidence filename | Investigation purpose |
|---|---|
| [09-IP-Threat-Intelligence-Analysis.png](evidence/09-IP-Threat-Intelligence-Analysis.png) | Cloudflare IP reputation |
| 10-IP-Threat-Intelligence-Relations.png *(Not published)* | Cloudflare related file intelligence |
| [12-Executable-Digital-Signature-Verification.png](evidence/12-Executable-Digital-Signature-Verification.png) | Chrome executable signature verification |
| 22-Unclassified-UDP-IP-Threat-Intelligence.png *(Not published)* | Google IP reputation |
| 23-Unclassified-UDP-Threat-Intelligence-Relations.png *(Not published)* | Google related file intelligence |
| [24-Malware-IOC-Classification.png](evidence/24-Malware-IOC-Classification.png) | Selected malware classification |
| [25-SHA256-Endpoint-IOC-Hunting.png](evidence/25-SHA256-Endpoint-IOC-Hunting.png) | Local SHA-256 indicator comparison |
| 26-Endpoint-Security-Posture-Validation.png *(Not published)* | Microsoft Defender protection status |
| 27-McAfee-Service-Operational-Validation.png *(Not published)* | McAfee service investigation |
| 28-Active-Antivirus-Protection-Verification.png *(Not published)* | Active antivirus provider verification |
| 29-McAfee-Real-Time-Scanning-Verification.png *(Not published)* | McAfee real-time protection status |
| 30-McAfee-Historical-Threat-Detection-Analysis.png *(Not published)* | Current McAfee quarantine inspection |

The final screenshot filename reflects the original evidence naming convention.

Its contents represent quarantine inspection rather than a comprehensive historical threat detection log.

Evidence availability, contents and sanitisation must be verified before public repository publication.

Original packet captures and unsanitised screenshots are excluded from public distribution.

## 30. Investigation Limitations

\- Threat intelligence results represent historical observations.

\- External infrastructure reputation may change over time.

\- Shared infrastructure relationships do not establish direct malicious communication.

\- Malware classification was based on external vendor information.

\- The selected malware sample was not downloaded or executed.

\- Static malware reverse engineering was not performed.

\- Dynamic malware analysis was not performed.

\- MITRE ATT&CK mapping remained hypothetical.

\- Process inspection represented a current-state observation.

\- Filename searches covered selected locations only.

\- Filesystem access errors were suppressed.

\- Only four executable files were hashed.

\- Modified malware variants were not covered by exact hash comparison.

\- Memory forensics was not performed.

\- Comprehensive persistence hunting was not performed.

\- Historical process attribution remained incomplete.

\- Comprehensive antivirus detection history was unavailable.

\- Antivirus effectiveness was not independently tested.

\- No automated threat intelligence ingestion pipeline was implemented.

\- No production SIEM integration was implemented.

Negative findings must be interpreted within these investigation boundaries.

## 31. Recommendations

1\. Establish repeatable threat intelligence enrichment procedures.

2\. Record indicator collection timestamps and intelligence sources.

3\. Correlate infrastructure reputation with independent network behaviour.

4\. Maintain timestamped endpoint process and connection telemetry.

5\. Expand authorised IOC hunting coverage.

6\. Record inaccessible filesystem locations during future investigations.

7\. Combine exact hash matching with behavioural detection techniques.

8\. Investigate suspicious executable signatures within their operational context.

9\. Review endpoint security product detection histories where available.

10\. Establish documented incident escalation criteria.

11\. Introduce threat intelligence enrichment into future SIEM workflows.

12\. Develop automated IOC comparison capabilities.

13\. Maintain secure and privacy-aware evidence retention.

14\. Avoid unnecessary blocking of shared service infrastructure.

15\. Reassess investigative dispositions when new evidence becomes available.

## 32. Demonstrated Technical Competencies

The investigation demonstrated practical experience in:

\- Cyber Threat Intelligence enrichment.

\- External IP reputation analysis.

\- Autonomous system identification.

\- Shared infrastructure risk assessment.

\- Malware relationship interpretation.

\- Indicator of Compromise extraction.

\- SHA-256 cryptographic hash comparison.

\- Process-based threat hunting.

\- Filename-based IOC hunting.

\- PowerShell endpoint investigation.

\- Executable digital signature verification.

\- Antivirus security posture assessment.

\- MITRE ATT&CK contextual mapping.

\- Evidence-based security alert triage.

\- Investigation limitation documentation.

\- Proportionate incident escalation assessment.

These competencies were demonstrated within an independent cybersecurity laboratory environment.

They do not represent production SOC employment experience.

## 33. Conclusion

The cyber threat intelligence investigation successfully demonstrated the integration of network analysis, external reputation intelligence, malware classification and local endpoint IOC hunting.

Two external IP addresses were investigated, with both returning zero security vendor detections at the time of assessment.

Related malware intelligence was examined without treating indirect infrastructure relationships as proof of compromise.

One selected SHA-256 malware indicator was investigated through process inspection, filename searches and cryptographic hash comparison.

Four local executable files were successfully hashed, with no exact indicator matches identified.

Endpoint security posture analysis established that McAfee reported active real-time protection while Microsoft Defender operated in passive mode.

The investigation maintained a clear distinction between potential threats, observed indicators and confirmed malicious activity.

External IP reputation investigation: PASS.

Related file intelligence investigation: PASS.

Selected malware IOC extraction: PASS.

Process-based IOC hunting: Completed with stated limitations.

Filename-based IOC hunting: Completed with stated limitations.

SHA-256 hash comparison: PASS.

Endpoint security posture assessment: PASS.

Confirmed endpoint compromise: None established within investigation scope.

\---

Independent Cybersecurity Portfolio Project | November 2026


### Evidence publication and privacy notice

This public portfolio contains a curated selection of 20 sanitised laboratory screenshots. Evidence entries marked "Not published" identify screenshots referenced in the laboratory investigation but not included in this repository.

Published screenshots are indexed in [Evidence-Manifest.csv](evidence/Evidence-Manifest.csv), which records file sizes, SHA-256 hashes and PNG metadata validation results.

Privacy redaction conceals sensitive network identifiers. Consequently, some screenshots provide supporting evidence rather than independently reproducible proof of every reported analytical finding.

Raw packet captures and raw Windows Security event logs are not included in the public repository.

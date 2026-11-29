# Network Threat Detection Engineering - Test Results

## 1. Executive Summary

This report documents the technical testing and validation of a PowerShell-based TCP port-scan detection prototype developed within an authorised Windows cybersecurity laboratory.

The testing programme evaluated detection logic, security telemetry processing, event correlation, script integrity, structured alert reporting and controlled live network activity.

All eight defined regression test scenarios passed successfully.

Independent execution of the standalone regression test suite returned a successful process exit code.

A controlled live experiment generated five authorised TCP connections, which were independently verified through Wireshark packet analysis and correlated Windows Filtering Platform security events.

The detection engine generated one expected medium-severity security alert.

The alert was successfully exported, reimported and classified as benign laboratory activity.

The results demonstrate successful laboratory validation rather than established production detection accuracy.

## 2. Test Objectives

\- Validate the implemented detection algorithm.

\- Verify configurable detection thresholds.

\- Verify sliding time window behaviour.

\- Confirm distinct destination port counting.

\- Evaluate positive and negative detection scenarios.

\- Verify process-level grouping.

\- Verify TCP protocol filtering.

\- Validate security telemetry extraction.

\- Validate event normalisation.

\- Validate event correlation and deduplication.

\- Confirm PowerShell script syntax integrity.

\- Validate independent script execution.

\- Verify controlled live network connections.

\- Validate structured security alert generation.

\- Confirm CSV export and reimport integrity.

\- Verify laboratory security configuration restoration.

\- Identify detection limitations and future testing requirements.

## 3. Test Environment

| Component | Configuration |
|---|---|
| Operating system | Microsoft Windows |
| Packet analysis platform | Wireshark 4.6.10 |
| Capture driver | Npcap 1.89 |
| Scripting environment | Windows PowerShell |
| Security telemetry | Windows Filtering Platform |
| Live security event identifier | 5156 |
| Controlled network interface | Loopback |
| Source address | 127.0.0.1 |
| Destination address | 127.0.0.1 |
| Laboratory service ports | 18080 through 18084 |
| Detection threshold | 5 distinct TCP destination ports |
| Detection window | 60 seconds |
| Alert severity | Medium |
| Testing period | November 2026 |
| Test environment classification | Authorised independent laboratory |

## 4. Test Scope

The testing programme covered the following components:

\- Detection function behaviour.

\- Positive and negative detection scenarios.

\- Temporal detection logic.

\- Process isolation.

\- Protocol exclusion.

\- Static script syntax validation.

\- Saved implementation validation.

\- Independent regression execution.

\- Windows Security event extraction.

\- Structured event normalisation.

\- Logical connection correlation.

\- Live packet-level verification.

\- Live security alert generation.

\- CSV reporting.

\- Laboratory cleanup.

The testing programme did not establish:

\- Production-scale detection performance.

\- Real-world malicious activity classification accuracy.

\- Comprehensive adversary technique coverage.

\- Continuous security monitoring reliability.

\- Production SIEM integration.

\- Detection coverage for every blocked or unsuccessful connection attempt.

## 5. Test Artefacts

| Artefact | Purpose |
|---|---|
| scripts/SOC-PortScan-Detector.ps1 | Reusable detection function |
| tests/Test-PortScan-Detector.ps1 | Standalone regression test suite |
| reports/PortScan-Regression-Results.csv | Saved-script regression results |
| reports/PortScan-Synthetic-Alert.csv | Synthetic positive alert |
| reports/PortScan-Live-Alert.csv | Controlled live alert |
| Detection-Logic.md | Detection engineering specification |
| Detection-Filters.md | Packet investigation reference |
| Test-Results.md | Technical validation report |

## 6. Testing Methodology

The project employed multiple complementary validation approaches.

### 6.1 Functional Testing

Individual detection scenarios were evaluated against predefined expected alert counts.

### 6.2 Regression Testing

Previously evaluated scenarios were repeated following implementation of the reusable detection function.

### 6.3 Static Syntax Testing

PowerShell scripts were examined using the PowerShell Abstract Syntax Tree parser.

### 6.4 Independent Execution Testing

The standalone regression test suite was executed within a separate PowerShell process.

### 6.5 Controlled Live Testing

Authorised TCP connections were generated within the local loopback environment.

Wireshark independently verified packet-level connection establishment.

Windows Filtering Platform provided the endpoint security telemetry used for detection.

### 6.6 Reporting Validation

Generated CSV files were reimported and examined to verify expected record counts and alert attributes.

### 6.7 Configuration Restoration Testing

Temporary laboratory configuration changes were reversed and the resulting system configuration was verified.

## 7. Detection Acceptance Criteria

| Acceptance criterion | Required outcome |
|---|---|
| Single TCP connection | No alert |
| Repeated communication with one port | No alert |
| Four distinct TCP destination ports | No alert |
| Five distinct TCP destination ports within window | One alert |
| Five ports distributed outside window | No alert |
| Connections distributed across processes | No alert |
| Earlier qualifying burst | One alert |
| UDP-only communication | No alert |
| Detection script syntax | Zero parser errors |
| Regression script syntax | Zero parser errors |
| Independent test execution | Successful exit |
| Controlled live connections | Five verified connections |
| Live detection output | One expected alert |
| Structured CSV reporting | Successful export and reimport |
| Laboratory cleanup | Original relevant configuration restored |

## 8. Detection Rule Under Test

Detection name: Potential TCP Port Scan.

The detection function evaluates TCP connection records grouped by process identifier, source IP address and destination IP address.

An alert is generated when at least five distinct TCP destination ports are observed within an inclusive sliding observation window of 60 seconds.

The detection threshold and observation window are configurable.

The current implementation generates the first qualifying alert per group during each batch execution.

The function does not independently determine malicious intent.

## 9. Initial Telemetry Validation

An initial controlled loopback connection was generated to establish the relationship between packet-level observations and Windows Filtering Platform security telemetry.

### 9.1 Packet-Level Results

| Metric | Observed result |
|---|---:|
| Logical TCP connections | 1 |
| Relevant captured packets | 7 |
| Initial SYN packets | 1 |
| SYN-ACK responses | 1 |
| Final handshake ACK packets | 1 |
| Graceful termination packets | 4 |
| Application payload transfer | 0 |

The packet capture demonstrated successful TCP connection establishment and graceful connection termination.

### 9.2 Security Event Results

| Metric | Observed result |
|---|---:|
| Matching Event ID 5156 records | 2 |
| Outbound observations | 1 |
| Inbound observations | 1 |
| Correlated logical connections | 1 |

### 9.3 Event Traceability

The two matching Windows Security event record identifiers were:

\- 173373.

\- 173374.

Both records corresponded to the same controlled logical TCP connection.

### 9.4 Validation Outcome

Packet-level connection validation: PASS.

Security event extraction: PASS.

Event correlation: PASS.

Logical connection deduplication: PASS.

## 10. Telemetry Normalisation Testing

Raw Windows Security event fields were transformed into consistent structured connection records.

The normalisation process extracted and represented:

\- Event timestamp.

\- Process identifier.

\- Executable name.

\- Source IP address.

\- Source port.

\- Destination IP address.

\- Destination port.

\- Transport protocol.

\- Connection direction.

\- Connection disposition.

\- Original event record identifier.

### 10.1 Protocol Mapping

| Raw value | Expected value | Result |
|---|---|---|
| 6 | TCP | PASS |

UDP protocol mapping was included in the normalisation design, but the controlled live connection experiment used TCP.

### 10.2 Direction Mapping

| Raw value | Expected value | Result |
|---|---|---|
| %%14592 | Inbound | PASS |
| %%14593 | Outbound | PASS |

### 10.3 Normalisation Outcome

The matching laboratory events were successfully converted into structured records suitable for subsequent correlation and detection.

Comprehensive malformed-input handling was not independently tested.

## 11. Event Deduplication Testing

The initial loopback experiment demonstrated that inbound and outbound Windows Filtering Platform records could represent a single logical connection.

The correlation workflow grouped matching records using connection and process attributes.

Original event record identifiers were retained in the correlated objects.

| Metric | Result |
|---|---:|
| Original matching records | 2 |
| Correlated logical connections | 1 |
| Record count reduction | 50% |
| Preserved original record identifiers | 2 |

Validation outcome: PASS.

The result applies to the controlled laboratory connection.

Long-duration connection tuple reuse and process identifier reuse were not independently tested.

## 12. Regression Test Catalogue

| Test ID | Scenario | Expected alerts |
|---|---|---:|
| T01 | Single TCP connection | 0 |
| T02 | Repeated communication with one port | 0 |
| T03 | Four distinct destination ports | 0 |
| T04 | Five distinct destination ports within window | 1 |
| T05 | Five ports distributed outside window | 0 |
| T06 | Connections distributed across processes | 0 |
| T07 | Earlier qualifying burst followed by later activity | 1 |
| T08 | UDP protocol exclusion | 0 |

The regression catalogue contains two expected-positive scenarios and six expected-negative scenarios.

The standalone regression suite uses synthetic fixtures.

The original interactive testing also incorporated a previously correlated live connection for the single-connection scenario.

## 13. T01 - Single TCP Connection

### Objective

Verify that one logical TCP connection does not trigger the detection threshold.

### Test Conditions

| Parameter | Value |
|---|---|
| Transport protocol | TCP |
| Logical connections | 1 |
| Distinct destination ports | 1 |
| Detection threshold | 5 |
| Observation window | 60 seconds |

### Expected Outcome

No security alert.

### Actual Outcome

Zero security alerts.

### Result

PASS.

### Interpretation

The detection function did not incorrectly classify an isolated TCP connection as threshold-matching port-scanning behaviour.

## 14. T02 - Repeated Destination Port

### Objective

Verify that repeated connections to the same destination port do not inflate the distinct port count.

### Test Conditions

| Parameter | Value |
|---|---|
| Transport protocol | TCP |
| Synthetic connections | 10 |
| Distinct destination ports | 1 |
| Destination port | 18080 |
| Detection threshold | 5 |

### Expected Outcome

No security alert.

### Actual Outcome

Zero security alerts.

### Result

PASS.

### Interpretation

The detection function correctly evaluated unique destination ports rather than total connection volume.

## 15. T03 - Below-Threshold Activity

### Objective

Verify that activity immediately below the configured threshold does not generate an alert.

### Test Conditions

| Parameter | Value |
|---|---|
| Transport protocol | TCP |
| Distinct destination ports | 4 |
| Destination port range | 18080 through 18083 |
| Detection threshold | 5 |
| Observation window | 60 seconds |

### Expected Outcome

No security alert.

### Actual Outcome

Zero security alerts.

### Result

PASS.

### Interpretation

The function correctly enforced the minimum distinct destination port threshold.

## 16. T04 - Threshold-Matching Activity

### Objective

Verify that five distinct TCP destination ports within the configured observation window generate a security alert.

### Test Conditions

| Parameter | Value |
|---|---|
| Transport protocol | TCP |
| Distinct destination ports | 5 |
| Destination port range | 18080 through 18084 |
| Detection threshold | 5 |
| Observation window | 60 seconds |

### Expected Outcome

One medium-severity security alert.

### Actual Outcome

One medium-severity security alert.

### Result

PASS.

### Interpretation

The function successfully identified activity satisfying the configured behavioural detection condition.

The positive test fixture represented simulated threshold-matching activity rather than a confirmed malicious incident.

## 17. T05 - Temporal Window Separation

### Objective

Verify that connections distributed outside the configured observation window do not incorrectly trigger the detection threshold.

### Test Conditions

| Parameter | Value |
|---|---|
| Transport protocol | TCP |
| Distinct destination ports | 5 |
| Approximate connection spacing | 30 seconds |
| Overall activity duration | 120 seconds |
| Detection window | 60 seconds |

### Expected Outcome

No security alert.

### Actual Outcome

Zero security alerts.

### Result

PASS.

### Interpretation

The detection function correctly enforced the temporal condition.

Although five distinct ports existed across the complete dataset, no evaluated 60-second window contained all five ports.

The final inclusive observation window contained three distinct destination ports.

## 18. T06 - Process Isolation

### Objective

Verify that connections associated with unrelated process identifiers are not combined into a single detection group.

### Test Conditions

| Parameter | Value |
|---|---|
| Transport protocol | TCP |
| Distinct process identifiers | 5 |
| Distinct destination ports across dataset | 5 |
| Maximum distinct ports per process group | 1 |
| Detection threshold | 5 |

### Expected Outcome

No security alert.

### Actual Outcome

Zero security alerts.

### Result

PASS.

### Interpretation

The detection function correctly evaluated process-level connection groups independently.

The current implementation does not provide distributed detection across multiple process groups.

## 19. T07 - Historical Qualifying Burst

### Objective

Verify that the detection function identifies earlier qualifying activity within a batch even when subsequent activity occurs outside the original qualifying window.

### Test Conditions

The synthetic dataset contained an earlier threshold-matching burst followed by later connection activity.

### Expected Outcome

One security alert associated with the earlier qualifying observation window.

### Actual Outcome

One security alert.

### Result

PASS.

### Interpretation

The function evaluated historical sliding windows throughout the supplied dataset.

It did not restrict detection to the final observation window.

This test validated an important requirement for retrospective batch-based security analysis.

## 20. T08 - UDP Protocol Exclusion

### Objective

Verify that UDP connection records do not trigger the TCP-specific detection rule.

### Test Conditions

| Parameter | Value |
|---|---|
| Transport protocol | UDP |
| Detection rule protocol | TCP |

### Expected Outcome

No security alert.

### Actual Outcome

Zero security alerts.

### Result

PASS.

### Interpretation

The protocol filtering logic correctly excluded UDP records.

This result confirms protocol isolation within the tested scenarios.

It does not establish UDP scanning detection capability.

## 21. Consolidated Regression Results

| Test ID | Expected alerts | Actual alerts | Result |
|---|---:|---:|---|
| T01 | 0 | 0 | PASS |
| T02 | 0 | 0 | PASS |
| T03 | 0 | 0 | PASS |
| T04 | 1 | 1 | PASS |
| T05 | 0 | 0 | PASS |
| T06 | 0 | 0 | PASS |
| T07 | 1 | 1 | PASS |
| T08 | 0 | 0 | PASS |

### 21.1 Regression Performance Summary

| Metric | Result |
|---|---:|
| Total scenarios | 8 |
| Passed scenarios | 8 |
| Failed scenarios | 0 |
| Expected-positive scenarios | 2 |
| Expected-negative scenarios | 6 |
| Laboratory regression pass rate | 100% |

### 21.2 Pass Rate Calculation

Passed scenarios divided by total scenarios, multiplied by 100.

8 divided by 8, multiplied by 100.

Laboratory regression pass rate: 100%.

## 22. Expected Versus Observed Detection Outcomes

The regression results can be represented using a confusion matrix based on predefined rule expectations.

| Expected outcome | Alert generated | No alert generated |
|---|---:|---:|
| Positive | 2 | 0 |
| Negative | 0 | 6 |

### 22.1 Laboratory Classification Counts

| Metric | Result |
|---|---:|
| True positives against test expectations | 2 |
| True negatives against test expectations | 6 |
| False positives against test expectations | 0 |
| False negatives against test expectations | 0 |

### 22.2 Interpretation

These counts describe agreement between expected and observed rule behaviour.

The test fixtures were deliberately constructed to evaluate the implemented detection conditions.

They do not constitute an independently labelled dataset of malicious and benign production network activity.

The controlled live experiment also demonstrated that authorised activity can satisfy the detection condition.

Consequently, the regression results must not be presented as evidence of perfect real-world threat classification.

## 23. Static Detection Script Validation

The reusable detection function was saved to:

scripts/SOC-PortScan-Detector.ps1

The saved script was examined using the PowerShell Abstract Syntax Tree parser.

| Validation criterion | Result |
|---|---|
| Script availability | Confirmed |
| PowerShell parser errors | 0 |
| Static syntax validation | PASS |

Successful parsing established that the saved script was syntactically valid.

Static syntax validation alone does not establish functional correctness.

## 24. Saved Implementation Regression Testing

The previously loaded detection function was removed from the active PowerShell session.

The saved implementation was subsequently loaded from the repository script.

The eight original regression scenarios were repeated.

| Metric | Result |
|---|---:|
| Scenarios executed | 8 |
| Passed scenarios | 8 |
| Failed scenarios | 0 |
| Regression pass rate | 100% |

Validation outcome: PASS.

The saved implementation retained the expected detection behaviour.

## 25. Standalone Regression Test Script

A reusable regression test script was created at:

tests/Test-PortScan-Detector.ps1

The test script was designed to:

\- Load the detection function using a relative repository path.

\- Construct reproducible synthetic connection fixtures.

\- Use a fixed reference timestamp.

\- Execute eight predefined scenarios.

\- Compare actual alert counts against expected alert counts.

\- Report individual scenario outcomes.

\- Report the overall test result.

\- Return a failure condition when test expectations are not satisfied.

The standalone test suite does not require access to live Windows Security event records.

## 26. Static Regression Script Validation

The standalone regression test script was examined using the PowerShell Abstract Syntax Tree parser.

| Validation criterion | Result |
|---|---|
| Test script availability | Confirmed |
| PowerShell parser errors | 0 |
| Static syntax validation | PASS |

## 27. Independent Test Execution

The standalone regression test suite was executed in a separate PowerShell process.

The execution used the NoProfile option and a process-specific RemoteSigned execution policy.

### 27.1 Independent Execution Results

| Metric | Result |
|---|---:|
| Scenarios executed | 8 |
| Passed scenarios | 8 |
| Failed scenarios | 0 |
| Regression pass rate | 100% |
| Process exit code | 0 |

Validation outcome: PASS.

### 27.2 Interpretation

Independent execution demonstrated that the regression suite did not depend on the detection function remaining loaded in the original interactive PowerShell session.

The test suite successfully loaded the saved implementation and evaluated its defined synthetic fixtures.

The result establishes reproducibility within the tested Windows PowerShell environment.

Cross-platform compatibility was not independently evaluated.

## 28. Regression CSV Report Validation

The saved-script regression results were exported to:

reports/PortScan-Regression-Results.csv

The exported report was reimported to verify the stored results.

| Validation criterion | Expected | Actual | Result |
|---|---:|---:|---|
| Regression records | 8 | 8 | PASS |
| Passed records | 8 | 8 | PASS |
| Failed records | 0 | 0 | PASS |

The CSV report represents the saved-script regression run.

The independent standalone test execution was separately validated through its console output and process exit code.

## 29. Synthetic Security Alert Validation

The threshold-matching synthetic scenario was executed to generate a structured security alert.

The resulting alert was exported to:

reports/PortScan-Synthetic-Alert.csv

### 29.1 Synthetic Alert Characteristics

| Attribute | Observed value |
|---|---|
| Detection | Potential TCP Port Scan |
| Severity | Medium |
| Source address | 127.0.0.1 |
| Destination address | 127.0.0.1 |
| Distinct destination ports | 5 |
| Destination port range | 18080 through 18084 |
| Observation window | 60 seconds |
| Connection count | 5 |
| TestMode | Synthetic |

### 29.2 CSV Validation

| Validation criterion | Result |
|---|---|
| Alert records exported | 1 |
| Alert records reimported | 1 |
| Expected severity | PASS |
| Expected distinct port count | PASS |
| Synthetic test classification | PASS |
| Overall CSV validation | PASS |

The synthetic alert demonstrated successful structured reporting of a qualifying detection condition.

## 30. Controlled Live Experiment

Following regression validation, a controlled live experiment was conducted on 28 November 2026.

The experiment generated five authorised TCP connections within the local loopback environment.

### 30.1 Experimental Configuration

| Parameter | Value |
|---|---|
| Source address | 127.0.0.1 |
| Destination address | 127.0.0.1 |
| Application | powershell.exe |
| Transport protocol | TCP |
| Destination ports | 18080 through 18084 |
| Expected logical connections | 5 |
| Approximate connection spacing | 2 seconds |
| Detection threshold | 5 distinct ports |
| Detection window | 60 seconds |

### 30.2 Safety Conditions

The experiment was restricted to locally controlled TCP listeners.

No external systems were scanned.

No malicious software was executed.

No unauthorised network activity was performed.

## 31. Live Connection Generation Results

| Connection | Source port | Destination port | Outcome |
|---|---:|---:|---|
| 1 | 51281 | 18080 | Successful |
| 2 | 51314 | 18081 | Successful |
| 3 | 62022 | 18082 | Successful |
| 4 | 49675 | 18083 | Successful |
| 5 | 49715 | 18084 | Successful |

### 31.1 Connection Generation Summary

| Metric | Result |
|---|---:|
| Expected connections | 5 |
| Successful connections | 5 |
| Failed connections | 0 |
| Distinct destination ports | 5 |
| Approximate total generation duration | 10.1 seconds |

Connection generation validation: PASS.

The total generation duration includes the final waiting interval.

It is distinct from the first-to-last observed SYN interval.

## 32. Wireshark Initial SYN Validation

Wireshark display filters isolated the five initial TCP SYN packets associated with the controlled experiment.

| Destination port | Frame identifier |
|---:|---:|
| 18080 | 15009 |
| 18081 | 15480 |
| 18082 | 15984 |
| 18083 | 16480 |
| 18084 | 16980 |

Expected initial SYN packets: 5.

Observed initial SYN packets: 5.

Validation outcome: PASS.

## 33. Wireshark SYN-ACK Validation

The corresponding TCP SYN-ACK responses were isolated and examined.

| Source service port | Frame identifier |
|---:|---:|
| 18080 | 15010 |
| 18081 | 15481 |
| 18082 | 15986 |
| 18083 | 16481 |
| 18084 | 16981 |

Expected SYN-ACK packets: 5.

Observed SYN-ACK packets: 5.

Validation outcome: PASS.

## 34. Wireshark Final ACK Validation

The corresponding final TCP handshake acknowledgements were isolated.

| Destination port | Frame identifier |
|---:|---:|
| 18080 | 15011 |
| 18081 | 15482 |
| 18082 | 15988 |
| 18083 | 16482 |
| 18084 | 16982 |

Expected final handshake ACK packets: 5.

Observed final handshake ACK packets: 5.

Validation outcome: PASS.

## 35. TCP Three-Way Handshake Correlation

| Destination port | SYN | SYN-ACK | Final ACK | Result |
|---:|---:|---:|---:|---|
| 18080 | 15009 | 15010 | 15011 | PASS |
| 18081 | 15480 | 15481 | 15482 | PASS |
| 18082 | 15984 | 15986 | 15988 | PASS |
| 18083 | 16480 | 16481 | 16482 | PASS |
| 18084 | 16980 | 16981 | 16982 | PASS |

### 35.1 Packet-Level Summary

| Metric | Result |
|---|---:|
| Initial SYN packets | 5 |
| SYN-ACK packets | 5 |
| Final ACK packets | 5 |
| Verified handshake packets | 15 |
| Verified TCP connections | 5 |

Packet-level connection validation: PASS.

The fifteen handshake packets independently verified the establishment of five controlled TCP connections.

## 36. Live Connection Timing Analysis

The observed initial SYN packets occurred at approximately two-second intervals.

| Connection transition | Observed interval |
|---|---:|
| Connection 1 to 2 | 2.0255445 seconds |
| Connection 2 to 3 | 2.0097163 seconds |
| Connection 3 to 4 | 2.0177442 seconds |
| Connection 4 to 5 | 2.0099856 seconds |

### 36.1 Timing Summary

| Metric | Result |
|---|---:|
| First-to-last initial SYN interval | Approximately 8.063 seconds |
| Mean interconnection interval | Approximately 2.016 seconds |
| Configured detection window | 60 seconds |
| Distinct destination ports within window | 5 |

The packet-level timing observations independently confirmed that the five connection initiations occurred within the configured detection window.

Temporal validation: PASS.

## 37. Live Capture Scope Limitation

The intended restrictive capture filter was not successfully applied during the controlled live experiment.

Consequently, the complete capture contained unrelated network traffic.

The relevant laboratory packets were subsequently isolated using Wireshark display filters.

This limitation did not prevent validation of the identified laboratory handshake packets.

However, the complete unsanitised capture is unsuitable for public portfolio distribution.

The absence of reported capture drops does not establish that every network event was observable.

## 38. Live Windows Security Event Retrieval

Windows Filtering Platform Event ID 5156 records were retrieved from the Windows Security event log.

The retrieval interval included the controlled experiment and a small surrounding observation buffer.

| Metric | Result |
|---|---:|
| Retrieved Event ID 5156 records | 259 |
| Matching laboratory records | 10 |
| Nonmatching records excluded | 249 |

Event retrieval validation: PASS.

The complete retrieved event population was not independently classified.

## 39. Live Telemetry Filtering

The retrieved security events were matched against known laboratory connection attributes.

Matching criteria included:

\- Process identifier.

\- Source IP address.

\- Source port.

\- Destination IP address.

\- Destination port.

\- TCP protocol identifier.

### 39.1 Filtering Performance

| Metric | Result |
|---|---:|
| Retrieved records | 259 |
| Retained laboratory records | 10 |
| Excluded nonmatching records | 249 |
| Percentage retained | 3.86% |
| Percentage excluded | 96.14% |

The percentages describe the laboratory filtering process.

They do not represent malicious activity prevalence, production detection precision or false-positive reduction.

Filtering validation: PASS.

## 40. Live Event Normalisation

The ten matching security events were transformed into structured connection records.

| Validation criterion | Result |
|---|---|
| Matching event records | 10 |
| Normalised records | 10 |
| Transport protocol | TCP |
| Connection disposition | Allowed |
| Source address | 127.0.0.1 |
| Destination address | 127.0.0.1 |
| Distinct destination ports | 5 |
| Normalisation validation | PASS |

## 41. Live Event Correlation

The ten normalised event records were correlated into five logical TCP connections.

| Destination port | Original event record identifiers | Event count |
|---:|---|---:|
| 18080 | 317903, 317904 | 2 |
| 18081 | 317988, 317989 | 2 |
| 18082 | 318094, 318095 | 2 |
| 18083 | 318192, 318193 | 2 |
| 18084 | 318290, 318291 | 2 |

### 41.1 Correlation Summary

| Metric | Result |
|---|---:|
| Matching security events | 10 |
| Correlated logical connections | 5 |
| Event records per connection | 2 |
| Original event identifiers preserved | 10 |
| Record count reduction | 50% |

Correlation and deduplication validation: PASS.

The correlation results were consistent with the five independently verified TCP connections.

## 42. Live Detection Engine Validation

The five correlated logical connection records were supplied to the reusable detection function.

The detection engine evaluated the records using the default threshold of five distinct destination ports within 60 seconds.

### 42.1 Expected Outcome

One medium-severity security alert.

### 42.2 Actual Outcome

One medium-severity security alert.

### 42.3 Observed Alert Attributes

| Attribute | Value |
|---|---|
| Detection | Potential TCP Port Scan |
| Severity | Medium |
| Alert timestamp | 28 November 2026, 16:38:54 |
| Application | powershell.exe |
| Source IP | 127.0.0.1 |
| Destination IP | 127.0.0.1 |
| UniquePorts | 5 |
| Ports | 18080, 18081, 18082, 18083, 18084 |
| WindowSeconds | 60 |
| ConnectionCount | 5 |

### 42.4 Validation Outcome

Expected alerts: 1.

Actual alerts: 1.

Live detection validation: PASS.

## 43. Live Security Alert Disposition

The generated alert was investigated in the context of the authorised laboratory experiment.

The observed behaviour satisfied the implemented detection condition.

However, the activity originated from intentionally generated local TCP connections.

### Final Disposition

Benign laboratory activity.

### Investigation Interpretation

The detection engine correctly identified the configured behavioural pattern.

The alert did not establish malicious network reconnaissance.

The result demonstrates why contextual investigation is necessary before escalating behavioural security alerts as confirmed incidents.

## 44. Live Security Alert CSV Validation

The generated live alert was exported to:

reports/PortScan-Live-Alert.csv

The report included additional experimental context.

| Reporting attribute | Value |
|---|---|
| TestMode | ControlledLive |
| DataSource | WFP Event 5156 |
| Disposition | Benign Laboratory Activity |

### 44.1 Export and Reimport Results

| Validation criterion | Expected | Actual | Result |
|---|---|---|---|
| Alert records | 1 | 1 | PASS |
| Severity | Medium | Medium | PASS |
| Distinct destination ports | 5 | 5 | PASS |
| TestMode | ControlledLive | ControlledLive | PASS |

Structured live alert reporting: PASS.

The additional reporting fields were assigned during CSV export.

They are not native fields generated by the core detection function.

## 45. End-to-End Live Validation Summary

| Processing stage | Observed count |
|---|---:|
| Generated TCP connections | 5 |
| Independently verified handshake packets | 15 |
| Retrieved Windows Security events | 259 |
| Matching laboratory events | 10 |
| Normalised laboratory events | 10 |
| Correlated logical connections | 5 |
| Distinct destination ports | 5 |
| Generated security alerts | 1 |
| Exported live alert records | 1 |
| Reimported live alert records | 1 |

The results demonstrate successful execution of the controlled laboratory detection workflow.

Telemetry collection and preprocessing were performed separately from the reusable detection function.

The workflow was not implemented as a continuously running autonomous monitoring service.

## 46. Security Configuration Restoration

Temporary laboratory configuration changes were reversed following testing.

### 46.1 Windows Filtering Platform Audit Configuration

| Configuration | Final observed state |
|---|---|
| Successful connection auditing | Disabled |
| Failed connection auditing | Enabled |
| Filtering Platform Connection audit state | Failure |

Audit configuration restoration: PASS.

### 46.2 PowerShell Execution Policy

The temporary process-scoped RemoteSigned execution policy was removed.

All execution policy scopes were subsequently observed as Undefined.

Execution policy restoration: PASS.

### 46.3 Laboratory Listener Cleanup

The laboratory service port range was examined for remaining listeners.

| Metric | Result |
|---|---:|
| Remaining laboratory listeners | 0 |

Listener cleanup validation: PASS.

## 47. Test Defects and Limitations

### TD-001 - Restrictive Capture Filter Not Applied

Status: Documented limitation.

The intended capture filter was not successfully applied.

Impact:

The complete capture included unrelated network traffic.

Resolution:

Relevant laboratory packets were isolated using display filters.

The original unsanitised capture must not be published.

### TD-002 - Initial Script Loading Restriction

Status: Resolved for laboratory execution.

The saved detection function initially encountered a PowerShell execution policy restriction.

Resolution:

A temporary process-scoped RemoteSigned execution policy was applied.

The saved function was successfully loaded and tested.

The temporary configuration was restored after testing.

### TD-003 - Production Telemetry Generalisation

Status: Outstanding development requirement.

Live telemetry filtering relied on known laboratory connection attributes.

A generalised production event collection and preprocessing component was not implemented.

### TD-004 - Blocked Connection Coverage

Status: Not implemented.

The live experiment used permitted connection telemetry.

Comprehensive detection of blocked or unsuccessful scanning attempts was not established.

### TD-005 - Production Performance Testing

Status: Not evaluated.

The implementation was not benchmarked against high-volume production security telemetry.

### TD-006 - Real-World Detection Accuracy

Status: Not evaluated.

The regression fixtures were designed around predefined detection expectations.

No independently labelled malicious and benign production dataset was used.

## 48. Additional Recommended Test Scenarios

The following scenarios represent future testing requirements.

| Test ID | Proposed scenario | Status |
|---|---|---|
| FT01 | Connection exactly at the 60-second boundary | Not independently tested |
| FT02 | Connection immediately outside the boundary | Not independently tested |
| FT03 | Empty connection dataset | Not independently tested |
| FT04 | Missing connection attributes | Not independently tested |
| FT05 | Invalid timestamp values | Not independently tested |
| FT06 | Unsorted input records | Not independently tested |
| FT07 | Duplicate connection records | Not independently tested |
| FT08 | Reused process identifiers | Not independently tested |
| FT09 | Multiple destination host groups | Not independently tested |
| FT10 | Multiple qualifying process groups | Not independently tested |
| FT11 | Repeated qualifying bursts within one group | Not independently tested |
| FT12 | Configurable threshold variations | Not independently tested |
| FT13 | Configurable time window variations | Not independently tested |
| FT14 | High-volume telemetry performance | Not independently tested |
| FT15 | Blocked connection telemetry | Not implemented |
| FT16 | Persistent cross-execution alert suppression | Not implemented |
| FT17 | Production SIEM integration | Not implemented |
| FT18 | Independently labelled threat dataset | Not evaluated |

These scenarios are proposed enhancements.

They must not be represented as completed tests.

## 49. Evidence Register

| Evidence filename | Validation purpose |
|---|---|
| [39-Structured-WFP-Event-Correlation.png](evidence/39-Structured-WFP-Event-Correlation.png) | Initial event extraction |
| [40-WFP-Security-Telemetry-Normalisation.png](evidence/40-WFP-Security-Telemetry-Normalisation.png) | Initial normalisation |
| [41-WFP-Event-Correlation-Deduplication.png](evidence/41-WFP-Event-Correlation-Deduplication.png) | Initial correlation |
| 42-Port-Scan-Detection-Negative-Test.png *(Not published)* | Single-connection testing |
| 43-Port-Scan-Detection-Repeated-Port-Test.png *(Not published)* | Repeated-port testing |
| 44-Port-Scan-Detection-Below-Threshold-Test.png *(Not published)* | Below-threshold testing |
| [45-Port-Scan-Detection-Positive-Test.png](evidence/45-Port-Scan-Detection-Positive-Test.png) | Positive detection testing |
| 46-Port-Scan-Detection-Temporal-Window-Test.png *(Not published)* | Temporal window testing |
| 47-Port-Scan-Detection-Regression-Test-Suite.png *(Not published)* | Regression test results |
| 48-WFP-Audit-Policy-Rollback-Verification.png *(Not published)* | Audit policy rollback |
| 49-Port-Scan-Detector-Static-Syntax-Validation.png *(Not published)* | Detector syntax validation |
| 50-Port-Scan-Detector-Saved-Script-Regression.png *(Not published)* | Saved implementation testing |
| 51-Port-Scan-Test-Script-Syntax-Validation.png *(Not published)* | Test script syntax validation |
| [52-Port-Scan-Detector-Independent-Execution.png](evidence/52-Port-Scan-Detector-Independent-Execution.png) | Independent execution |
| 53-Port-Scan-Regression-CSV-Validation.png *(Not published)* | Regression CSV validation |
| 54-Port-Scan-Security-Alert-CSV-Validation.png *(Not published)* | Synthetic alert validation |
| 55-Controlled-Live-TCP-Connection-Generation.png *(Not published)* | Controlled live connections |
| [56-Live-TCP-SYN-Detection-Validation.png](evidence/56-Live-TCP-SYN-Detection-Validation.png) | Initial SYN validation |
| 57-Live-TCP-SYN-ACK-Response-Validation.png *(Not published)* | SYN-ACK validation |
| [58-Live-TCP-Three-Way-Handshake-Validation.png](evidence/58-Live-TCP-Three-Way-Handshake-Validation.png) | Final ACK validation |
| [59-Live-WFP-Telemetry-Normalisation.png](evidence/59-Live-WFP-Telemetry-Normalisation.png) | Live event normalisation |
| [60-Live-WFP-Event-Correlation-Deduplication.png](evidence/60-Live-WFP-Event-Correlation-Deduplication.png) | Live event correlation |
| [61-Live-Port-Scan-Threat-Detection-Alert.png](evidence/61-Live-Port-Scan-Threat-Detection-Alert.png) | Live detection alert |
| 62-Live-Security-Alert-CSV-Validation.png *(Not published)* | Live alert CSV validation |
| [63-Final-Security-Configuration-Restoration.png](evidence/63-Final-Security-Configuration-Restoration.png) | Final laboratory cleanup |

The filenames represent the established evidence naming convention.

Actual screenshot availability, content integrity and privacy sanitisation must be verified before publication.

## 50. Final Test Acceptance Matrix

| Validation category | Result |
|---|---|
| Initial TCP connection validation | PASS |
| Initial WFP event extraction | PASS |
| Telemetry normalisation | PASS |
| Logical connection correlation | PASS |
| Event deduplication | PASS |
| Single-connection negative test | PASS |
| Repeated-port negative test | PASS |
| Below-threshold negative test | PASS |
| Threshold-matching positive test | PASS |
| Temporal window negative test | PASS |
| Process isolation test | PASS |
| Historical qualifying burst test | PASS |
| UDP exclusion test | PASS |
| Detection script syntax validation | PASS |
| Regression script syntax validation | PASS |
| Saved implementation regression | PASS |
| Independent test execution | PASS |
| Regression CSV validation | PASS |
| Synthetic alert CSV validation | PASS |
| Controlled live connection generation | PASS |
| Initial SYN verification | PASS |
| SYN-ACK verification | PASS |
| Final ACK verification | PASS |
| Live connection timing validation | PASS |
| Live security event retrieval | PASS |
| Live telemetry filtering | PASS |
| Live event normalisation | PASS |
| Live event correlation | PASS |
| Live security alert generation | PASS |
| Live alert CSV validation | PASS |
| Audit configuration restoration | PASS |
| Execution policy restoration | PASS |
| Laboratory listener cleanup | PASS |
| Restrictive capture filter application | Not successful |
| Production-scale performance | Not evaluated |
| Real-world threat classification accuracy | Not evaluated |
| Continuous monitoring capability | Not implemented |
| Production SIEM integration | Not implemented |

## 51. Demonstrated Technical Competencies

The testing programme demonstrated practical experience in:

\- Security detection validation.

\- Functional testing.

\- Regression testing.

\- Positive and negative test design.

\- Boundary-oriented test design.

\- Expected and actual result comparison.

\- PowerShell script testing.

\- Static syntax analysis.

\- Independent execution validation.

\- Windows Security event investigation.

\- Security telemetry normalisation.

\- Event correlation and deduplication.

\- Network packet analysis.

\- TCP handshake validation.

\- Temporal behavioural analysis.

\- Structured security alert reporting.

\- CSV data integrity validation.

\- Test defect documentation.

\- Evidence-based alert disposition.

\- Laboratory security configuration restoration.

These competencies were demonstrated within an independent cybersecurity laboratory.

They do not represent production SOC employment experience.

## 52. Final Test Summary

| Key performance indicator | Observed result |
|---|---|
| Regression scenarios passed | 8 of 8 |
| Laboratory regression pass rate | 100% |
| Detection script parser errors | 0 |
| Regression script parser errors | 0 |
| Independent execution exit code | 0 |
| Controlled live TCP connections | 5 |
| Verified TCP handshake packets | 15 |
| Retrieved Windows Security events | 259 |
| Matching laboratory security events | 10 |
| Correlated logical connections | 5 |
| Generated live security alerts | 1 |
| Structured CSV reports | 3 |
| Remaining laboratory listeners | 0 |
| Confirmed malicious incidents | None established |

## 53. Conclusion

The network threat detection engineering testing programme successfully validated the implemented PowerShell TCP port-scan detection prototype against its defined laboratory requirements.

All eight regression scenarios produced their expected detection outcomes.

The saved detection function and standalone regression test script passed static syntax validation.

Independent regression execution completed successfully.

The controlled live experiment generated five authorised TCP connections.

Wireshark independently verified fifteen TCP handshake packets associated with those connections.

Windows Filtering Platform telemetry processing isolated ten relevant security events from 259 retrieved records.

Event correlation consolidated the ten matching records into five logical TCP connections.

The detection function generated one expected medium-severity security alert.

The alert was successfully exported and reimported and was dispositioned as benign laboratory activity.

Temporary laboratory security configuration changes were restored successfully.

The results establish a functional and reproducible laboratory detection prototype with clearly documented operational limitations.

Regression testing: PASS.

Independent script execution: PASS.

Controlled live detection validation: PASS.

Structured security reporting: PASS.

Laboratory security configuration restoration: PASS.

Overall status: Successfully implemented and laboratory validated.

\---

Independent Cybersecurity Portfolio Project | November 2026


### Evidence publication and privacy notice

This public portfolio contains a curated selection of 20 sanitised laboratory screenshots. Evidence entries marked "Not published" identify screenshots referenced in the laboratory investigation but not included in this repository.

Published screenshots are indexed in [Evidence-Manifest.csv](evidence/Evidence-Manifest.csv), which records file sizes, SHA-256 hashes and PNG metadata validation results.

Privacy redaction conceals sensitive network identifiers. Consequently, some screenshots provide supporting evidence rather than independently reproducible proof of every reported analytical finding.

Raw packet captures and raw Windows Security event logs are not included in the public repository.


### Additional published detection evidence

The following artefacts support the reported detection engineering and validation results:

- [Automated regression results](reports/PortScan-Regression-Results.csv)
- [Synthetic detection alert](reports/PortScan-Synthetic-Alert.csv)
- [Controlled live detection alert](reports/PortScan-Live-Alert.csv)
- [PowerShell detection function](scripts/SOC-PortScan-Detector.ps1)
- [Independent regression test suite](tests/Test-PortScan-Detector.ps1)
- [Independent test execution screenshot](evidence/52-Port-Scan-Detector-Independent-Execution.png)

These artefacts support the laboratory findings but do not replace every unpublished screenshot or establish production detection performance.


### Live validation evidence limitations

Evidence 58 contains redacted TCP handshake information. It supports the reported controlled connection experiment but does not independently demonstrate every packet-level handshake field.

The controlled live experiment generated benign loopback TCP connections. It did not involve a confirmed malicious port scan. Detection results demonstrate laboratory rule behaviour, not production detection accuracy.

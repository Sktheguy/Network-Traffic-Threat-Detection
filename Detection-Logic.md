# TCP Port Scan Detection Engineering and Logic

## 1. Executive Summary

This report documents the design, implementation and validation of a PowerShell-based TCP port-scan detection prototype developed within an authorised Windows cybersecurity laboratory.

The detection engine analyses normalised network connection telemetry to identify processes communicating with multiple distinct TCP destination ports within a configurable sliding time window.

Windows Filtering Platform Event ID 5156 provided the live security telemetry used during the controlled laboratory experiment.

Wireshark provided independent packet-level verification of the generated TCP connections.

The detection engine successfully passed eight defined regression test scenarios and generated a medium-severity security alert during a controlled live experiment involving five distinct TCP destination ports.

The project demonstrates practical security detection engineering, telemetry normalisation, event correlation, deduplication, behavioural analysis, automated testing and structured security alert reporting.

The implementation is a batch-based detection prototype rather than a continuous production monitoring system.

## 2. Detection Engineering Objectives

\- Develop a reusable behavioural security detection function.

\- Understand Windows Filtering Platform security telemetry.

\- Extract structured information from Windows Security events.

\- Normalise network connection telemetry.

\- Correlate related inbound and outbound events.

\- Prevent duplicate event records from inflating connection counts.

\- Implement configurable sliding-window detection logic.

\- Identify distinct TCP destination ports.

\- Generate structured security alerts.

\- Validate positive and negative detection scenarios.

\- Conduct independent script execution tests.

\- Validate detection logic against controlled live telemetry.

\- Export security alerts and regression results.

\- Document operational limitations and future improvements.

## 3. Detection Rule Specification

| Parameter | Configuration |
|---|---|
| Detection name | Potential TCP Port Scan |
| Detection category | Behavioural network detection |
| Detection identifier | SOC-NET-001 |
| Implementation language | PowerShell |
| Live telemetry source | Windows Security event log |
| Event identifier | 5156 |
| Transport protocol | TCP |
| Default threshold | 5 distinct destination ports |
| Default observation window | 60 seconds |
| Window methodology | Sliding time window |
| Grouping attributes | Process ID, source IP, destination IP |
| Alert severity | Medium |
| Execution model | Batch processing |
| Output format | PowerShell structured objects |
| Reporting format | CSV |
| Detection status | Laboratory validated |

SOC-NET-001 is a documentation identifier assigned to the detection rule.

It is not a field emitted by the current detection function.

## 4. Threat Detection Context

Network port scanning may be associated with attempts to identify accessible network services.

Potential adversary objectives include:

\- Network reconnaissance.

\- Service discovery.

\- Identification of accessible systems.

\- Identification of potentially vulnerable services.

\- Preparation for subsequent unauthorised activity.

However, communication with multiple destination ports can also occur during legitimate administrative and application activity.

The detection engine identifies a behavioural pattern requiring contextual investigation.

It does not independently establish malicious intent.

## 5. MITRE ATT&CK Mapping

| Attribute | Mapping |
|---|---|
| Framework | MITRE ATT&CK Enterprise |
| Tactic | Discovery |
| Technique | Network Service Discovery |
| Technique identifier | T1046 |

The implemented detection logic is relevant to behavioural patterns associated with Network Service Discovery.

The mapping describes the potential security relevance of the detected behaviour.

The controlled laboratory activity did not constitute confirmed adversary activity.

The detection engine does not provide comprehensive coverage of technique T1046.

## 6. Detection Architecture

The laboratory architecture used two complementary evidence sources.

### 6.1 Packet-Level Evidence

Wireshark captured and independently verified the controlled TCP communications.

Packet-level evidence supported:

\- TCP connection initiation verification.

\- SYN packet identification.

\- SYN-ACK response verification.

\- TCP three-way handshake validation.

\- Destination port verification.

\- Communication timing analysis.

### 6.2 Endpoint Security Telemetry

Windows Filtering Platform generated security events describing permitted network connections.

These events provided:

\- Process identifiers.

\- Application paths.

\- Source addresses.

\- Source ports.

\- Destination addresses.

\- Destination ports.

\- Transport protocol information.

\- Connection direction.

\- Event timestamps.

\- Event record identifiers.

### 6.3 Processing Architecture

    Controlled TCP connections

              |

              +---- Wireshark packet capture

              |       |

              |       +---- Independent packet validation

              |

              +---- Windows Filtering Platform

                      |

                      v

                Event ID 5156

                      |

                      v

                Event extraction

                      |

                      v

                Laboratory event filtering

                      |

                      v

                Telemetry normalisation

                      |

                      v

                Event correlation and deduplication

                      |

                      v

                Sliding-window detection

                      |

                      v

                Structured security alert

                      |

                      v

                CSV reporting

                      |

                      v

                SOC investigation and disposition

Wireshark does not directly supply input to the implemented PowerShell detection function.

Packet capture and Windows security telemetry represent independent observation mechanisms.

## 7. Windows Filtering Platform Telemetry

Windows Filtering Platform provides infrastructure for network filtering and connection authorisation within Windows.

Security auditing can expose events associated with permitted and blocked network activity.

### 7.1 Relevant Security Events

| Event ID | Description | Project usage |
|---|---|---|
| 5156 | Windows Filtering Platform permitted a connection | Live detection telemetry |
| 5157 | Windows Filtering Platform blocked a connection | Relevant future enhancement |

The implemented live detection experiment used Event ID 5156.

Event ID 5157 was not incorporated into the validated port-scan detection workflow.

Consequently, the current implementation does not provide comprehensive visibility into unsuccessful or blocked scanning attempts.

## 8. Security Audit Configuration

Successful connection auditing was temporarily enabled for the controlled experiment.

The relevant audit subcategory was:

    Filtering Platform Connection

The audit configuration was examined using:

    auditpol /get /subcategory:"Filtering Platform Connection"

Successful connection auditing was enabled while failure auditing remained enabled.

Following the controlled experiments, the original failure-only audit configuration was restored.

The restoration was independently verified.

### Security Considerations

Successful connection auditing can generate substantial event volumes.

Production deployment would require consideration of:

\- Security event log capacity.

\- Event retention policies.

\- Collection infrastructure.

\- Endpoint performance.

\- Storage requirements.

\- Data privacy.

\- Telemetry filtering.

\- Operational monitoring requirements.

## 9. Security Event Extraction

Windows Security events were retrieved using the PowerShell Get-WinEvent cmdlet.

The controlled live investigation restricted event retrieval to Event ID 5156 and a defined laboratory observation interval.

Representative extraction logic:

    $events = Get-WinEvent -FilterHashtable @{

        LogName   = 'Security'

        ID        = 5156

        StartTime = $startTime

        EndTime   = $endTime

    }

The live experiment retrieved 259 matching event identifiers within the selected time interval.

These records included laboratory-related and unrelated network activity.

The complete retrieved event collection was not passed directly into the detection function.

## 10. Structured Event Parsing

Windows Security events were converted into XML representations to extract named event data fields.

The investigation used structured event fields rather than relying exclusively on human-readable event descriptions.

Relevant extracted attributes included:

| Event attribute | Investigative purpose |
|---|---|
| ProcessID | Process-level connection attribution |
| Application | Executable identification |
| SourceAddress | Source network identity |
| SourcePort | Source transport endpoint |
| DestAddress | Destination network identity |
| DestPort | Destination service identification |
| Protocol | Transport protocol classification |
| Direction | Inbound or outbound event interpretation |
| TimeCreated | Temporal correlation |
| RecordId | Original event traceability |

Structured XML parsing supports repeatable extraction and reduces reliance on formatted event message text.

## 11. Laboratory Telemetry Filtering

The live experiment generated five known TCP connections within an isolated loopback environment.

Retrieved security events were filtered against the known laboratory connection attributes.

Matching criteria included:

\- Expected PowerShell process identifier.

\- Expected source address.

\- Expected source port.

\- Expected destination address.

\- Expected destination port.

\- TCP protocol identifier.

### 11.1 Filtering Results

| Metric | Observed result |
|---|---:|
| Retrieved Event ID 5156 records | 259 |
| Matching laboratory event records | 10 |
| Nonmatching event records excluded | 249 |
| Percentage of nonmatching records excluded | 96.14% |

The filtering process isolated the known laboratory communications.

The excluded records were not independently classified as benign or malicious.

### 11.2 Operational Limitation

Exact matching against known connection tuples was appropriate for controlled experimental validation.

A production detection system cannot assume that suspicious connection tuples are known in advance.

Production deployment would require a generalised telemetry ingestion and filtering strategy.

## 12. Telemetry Normalisation

Raw Windows event fields were transformed into a consistent connection record structure.

### 12.1 Normalised Data Schema

| Field | Description |
|---|---|
| Timestamp | Observed event creation time |
| ProcessID | Associated Windows process identifier |
| Application | Normalised executable name |
| SourceIP | Source IP address |
| SourcePort | Source TCP or UDP port |
| DestinationIP | Destination IP address |
| DestinationPort | Destination service port |
| Protocol | Normalised transport protocol |
| Direction | Inbound or outbound |
| Action | Connection disposition |
| RecordID | Original Windows event record identifier |

### 12.2 Protocol Normalisation

| Raw protocol identifier | Normalised value |
|---:|---|
| 6 | TCP |
| 17 | UDP |

The implemented detection function evaluates records whose normalised protocol value is TCP.

### 12.3 Direction Normalisation

| Raw direction identifier | Normalised value |
|---|---|
| %%14592 | Inbound |
| %%14593 | Outbound |

### 12.4 Application Normalisation

Full executable paths were reduced to executable filenames for the normalised records.

For example:

    powershell.exe

This transformation improves readability.

However, executable filenames alone do not uniquely establish application identity.

Full executable paths, digital signatures and process creation information would provide additional production context.

## 13. Event Correlation and Deduplication

The controlled loopback investigation demonstrated that a single logical TCP connection could generate both inbound and outbound Windows Filtering Platform events.

Counting every event as a separate connection would inflate the number of logical connections.

### 13.1 Correlation Attributes

Events were grouped using the following attributes:

\- ProcessID.

\- Application.

\- SourceIP.

\- SourcePort.

\- DestinationIP.

\- DestinationPort.

\- Protocol.

\- Action.

Matching records were consolidated into a logical connection object.

### 13.2 Correlated Connection Schema

| Field | Description |
|---|---|
| Timestamp | Earliest correlated event timestamp |
| ProcessID | Associated process identifier |
| Application | Associated executable name |
| SourceIP | Source IP address |
| SourcePort | Source transport port |
| DestinationIP | Destination IP address |
| DestinationPort | Destination transport port |
| Protocol | Transport protocol |
| Action | Connection disposition |
| Directions | Combined observed event directions |
| EventCount | Number of correlated event records |
| RecordIDs | Original correlated event record identifiers |

### 13.3 Single-Connection Validation

An initial controlled loopback connection generated two relevant Windows Filtering Platform events.

| Metric | Result |
|---|---:|
| Matching security events | 2 |
| Logical connections | 1 |
| Correlated directions | Inbound and outbound |
| Correlation validation | PASS |

### 13.4 Multiple-Connection Validation

The subsequent five-connection experiment generated ten matching event records.

| Metric | Result |
|---|---:|
| Matching event records | 10 |
| Correlated logical connections | 5 |
| Event records per logical connection | 2 |
| Record count reduction | 50% |
| Correlation validation | PASS |

Original event record identifiers were preserved within the correlated connection objects.

### 13.5 Correlation Limitations

The grouping strategy was appropriate for the isolated laboratory experiment.

Production implementations would require additional temporal safeguards to prevent separate connections reusing identical connection tuples from being incorrectly merged.

Process identifier reuse would also require consideration.

The current deduplication workflow was not validated against long-duration production telemetry.

## 14. Detection Function Design

The reusable detection function was named:

    Find-PotentialPortScan

The function accepts an array of normalised connection objects.

It returns structured alert objects when the configured behavioural threshold is satisfied.

The function does not directly retrieve Windows Security events.

Event extraction, normalisation and deduplication are performed before invoking the function.

## 15. Detection Function Parameters

| Parameter | Data type | Default |
|---|---|---|
| Connections | Object array | Supplied by caller |
| Threshold | Integer | 5 |
| WindowSeconds | Integer | 60 |

### 15.1 Threshold Validation

The Threshold parameter accepts integer values between 1 and 65535.

### 15.2 Time Window Validation

The WindowSeconds parameter accepts integer values between 1 and 86400.

These parameter ranges prevent unsupported numerical values from being supplied.

The default threshold and observation window were selected for laboratory validation.

They were not derived from representative production network baselines.

## 16. Detection Grouping Strategy

Connection records are grouped using:

    ProcessID, SourceIP, DestinationIP

This grouping strategy evaluates communication behaviour associated with a specific process and source-to-destination relationship.

### Example

    Process A -> Destination X

    Process A -> Destination Y

    Process B -> Destination X

Each grouping is evaluated independently.

Connections from unrelated processes are not combined to satisfy the same threshold.

### Grouping Limitations

The current implementation does not detect distributed scanning across multiple processes or multiple destination hosts unless an individual group independently satisfies the threshold.

The grouping strategy also does not include process creation timestamps.

Process identifier reuse could affect attribution during longer observation periods.

## 17. Sliding Time Window Methodology

The detection engine sorts connection records chronologically within each group.

For every observed connection timestamp, the engine evaluates records occurring within the preceding configured observation window.

### 17.1 Window Calculation

    WindowStart = CurrentTimestamp - WindowSeconds

A connection is included when its timestamp satisfies both conditions:

    Timestamp >= WindowStart

    Timestamp <= CurrentTimestamp

The window boundaries are inclusive.

### 17.2 Distinct Destination Port Counting

Destination ports within the current window are sorted and deduplicated.

The detection engine counts unique destination ports rather than total connection records.

Repeated communication with the same destination port does not independently satisfy the detection threshold.

### 17.3 Alert Condition

    UniqueDestinationPorts >= Threshold

An alert is generated when the number of distinct TCP destination ports meets or exceeds the configured threshold.

### 17.4 Alert Suppression Behaviour

The current function generates the first qualifying alert for each process-source-destination group during a single execution.

After generating an alert, it stops evaluating additional windows within that group.

This behaviour limits repeated alerts within a batch.

It is not a persistent cross-execution alert suppression mechanism.

## 18. Detection Algorithm

The implemented algorithm follows this sequence:

1\. Accept normalised connection records.

2\. Retain records classified as TCP.

3\. Group records by process ID, source IP and destination IP.

4\. Sort each group by timestamp.

5\. Evaluate each connection timestamp.

6\. Calculate the beginning of the sliding window.

7\. Select connections within the inclusive window boundaries.

8\. Extract destination port values.

9\. Remove duplicate destination port values.

10\. Count distinct destination ports.

11\. Compare the count against the configured threshold.

12\. Generate a structured alert when the threshold is satisfied.

13\. Stop evaluating additional windows for the qualifying group.

14\. Continue evaluating remaining groups.

## 19. Detection Pseudocode

    FUNCTION Find-PotentialPortScan

        INPUT connections, threshold, windowSeconds

        FILTER connections WHERE protocol equals TCP

        GROUP connections BY:

            processID

            sourceIP

            destinationIP

        FOR EACH group:

            SORT connections BY timestamp

            FOR EACH current connection:

                windowStart =

                    current.timestamp - windowSeconds

                window =

                    connections between windowStart

                    and current.timestamp

                uniquePorts =

                    DISTINCT destination ports in window

                IF COUNT(uniquePorts) >= threshold:

                    GENERATE structured alert

                    STOP evaluating current group

        RETURN generated alerts

The pseudocode describes the implemented detection behaviour.

## 20. Detection Function Implementation

The reusable PowerShell implementation is stored in:

    scripts/SOC-PortScan-Detector.ps1

The core function implements the following logic:

```powershell
function Find-PotentialPortScan {

    param(
        [object[]]$Connections,

        [ValidateRange(1,65535)]
        [int]$Threshold = 5,

        [ValidateRange(1,86400)]
        [int]$WindowSeconds = 60
    )

    $groups = $Connections |
        Where-Object { $_.Protocol -eq 'TCP' } |
        Group-Object ProcessID, SourceIP, DestinationIP

    foreach ($group in $groups) {

        $ordered = @(
            $group.Group | Sort-Object Timestamp
        )

        foreach ($current in $ordered) {

            $windowStart = $current.Timestamp.AddSeconds(
                -$WindowSeconds
            )

            $window = @(
                $ordered | Where-Object {
                    $_.Timestamp -ge $windowStart -and
                    $_.Timestamp -le $current.Timestamp
                }
            )

            $ports = @(
                $window.DestinationPort |
                Sort-Object -Unique
            )

            if ($ports.Count -ge $Threshold) {

                [PSCustomObject]@{
                    Detection = 'Potential TCP Port Scan'
                    Severity = 'Medium'
                    Timestamp = $current.Timestamp
                    ProcessID = $current.ProcessID
                    Application = $current.Application
                    SourceIP = $current.SourceIP
                    DestinationIP = $current.DestinationIP
                    UniquePorts = $ports.Count
                    Ports = $ports -join ', '
                    WindowSeconds = $WindowSeconds
                    ConnectionCount = $window.Count
                }

                break
            }
        }
    }

}
```

The repository script remains the authoritative executable implementation.

The code presented in this report is formatted for documentation readability.

## 21. Structured Security Alert Schema

| Alert field | Description |
|---|---|
| Detection | Detection rule name |
| Severity | Assigned alert severity |
| Timestamp | Timestamp of the first qualifying window |
| ProcessID | Associated process identifier |
| Application | Associated executable name |
| SourceIP | Source network address |
| DestinationIP | Destination network address |
| UniquePorts | Number of distinct destination ports |
| Ports | Distinct destination port list |
| WindowSeconds | Configured observation window |
| ConnectionCount | Number of connection records within the qualifying window |

The alert identifies the behavioural condition that triggered the detection.

It does not independently establish whether the behaviour was authorised or malicious.

Original event record identifiers are preserved in the upstream correlated records but are not emitted directly by the current detection function.

## 22. Severity Classification

The detection engine assigns a fixed Medium severity to qualifying alerts.

This classification was selected to represent potentially suspicious network service discovery behaviour requiring investigation.

The current implementation does not dynamically calculate severity using:

\- Destination criticality.

\- Threat intelligence reputation.

\- Process reputation.

\- Asset sensitivity.

\- Connection success or failure ratios.

\- User identity.

\- Historical behavioural baselines.

\- Additional endpoint security alerts.

Dynamic risk scoring represents a potential future enhancement.

## 23. Regression Testing Strategy

The detection engine was evaluated against eight defined test scenarios.

The test scenarios examined:

\- Normal single-connection behaviour.

\- Repeated communication with one destination port.

\- Behaviour below the detection threshold.

\- Behaviour meeting the detection threshold.

\- Connections distributed outside the observation window.

\- Process isolation.

\- Earlier qualifying activity within a larger batch.

\- Exclusion of UDP traffic.

### 23.1 Regression Test Results

| Test | Scenario | Expected alerts | Actual alerts | Result |
|---|---|---:|---:|---|
| T01 | Single TCP connection | 0 | 0 | PASS |
| T02 | Repeated connections to one port | 0 | 0 | PASS |
| T03 | Four distinct TCP ports | 0 | 0 | PASS |
| T04 | Five distinct TCP ports within window | 1 | 1 | PASS |
| T05 | Five ports distributed outside window | 0 | 0 | PASS |
| T06 | Connections distributed across processes | 0 | 0 | PASS |
| T07 | Earlier qualifying burst followed by later activity | 1 | 1 | PASS |
| T08 | UDP traffic exclusion | 0 | 0 | PASS |

### 23.2 Regression Summary

| Metric | Result |
|---|---:|
| Total defined scenarios | 8 |
| Passed scenarios | 8 |
| Failed scenarios | 0 |
| Expected positive scenarios | 2 |
| Expected negative scenarios | 6 |
| Laboratory regression pass rate | 100% |

The results demonstrate agreement with the defined laboratory test expectations.

They do not establish production detection accuracy, real-world precision, recall or false-positive rates.

## 24. Negative Detection Validation

Negative test scenarios were designed to ensure that ordinary or insufficient communication patterns did not incorrectly satisfy the implemented detection condition.

### 24.1 Single Connection

One logical TCP connection was supplied to the detection engine.

Expected alerts: 0.

Observed alerts: 0.

Result: PASS.

### 24.2 Repeated Destination Port

Ten synthetic connections targeted the same destination port.

Although the connection count exceeded the configured threshold, only one distinct destination port was present.

Expected alerts: 0.

Observed alerts: 0.

Result: PASS.

### 24.3 Below-Threshold Behaviour

Four distinct destination ports were observed within the configured time window.

Expected alerts: 0.

Observed alerts: 0.

Result: PASS.

### 24.4 Temporal Window Separation

Five distinct destination ports were distributed across approximately 120 seconds.

No evaluated 60-second window contained five distinct destination ports.

Expected alerts: 0.

Observed alerts: 0.

Result: PASS.

### 24.5 Process Isolation

Five destination ports were distributed across different process identifiers.

No individual process-source-destination group satisfied the threshold.

Expected alerts: 0.

Observed alerts: 0.

Result: PASS.

### 24.6 Protocol Exclusion

UDP connection records were supplied to the detection engine.

The records were excluded by the TCP protocol filter.

Expected alerts: 0.

Observed alerts: 0.

Result: PASS.

## 25. Positive Detection Validation

### 25.1 Threshold-Matching Scenario

Five distinct TCP destination ports were supplied within the configured observation window.

The detection engine generated one medium-severity alert.

Expected alerts: 1.

Observed alerts: 1.

Result: PASS.

### 25.2 Earlier Qualifying Window Scenario

A qualifying burst of connections was followed by later activity.

The detection engine identified the earlier qualifying observation window rather than evaluating only the final portion of the dataset.

Expected alerts: 1.

Observed alerts: 1.

Result: PASS.

This scenario validated the importance of evaluating historical sliding windows throughout the supplied batch.

## 26. Static PowerShell Syntax Validation

The saved detection script was examined using the PowerShell Abstract Syntax Tree parser.

| Validation criterion | Result |
|---|---|
| Detection script parser errors | 0 |
| Regression test script parser errors | 0 |
| Detection script syntax validation | PASS |
| Regression test script syntax validation | PASS |

Static syntax validation establishes that the scripts can be parsed successfully.

It does not independently establish correct behaviour under every possible input condition.

## 27. Saved Script Regression Validation

The detection function was saved as a reusable PowerShell script.

The previously loaded function was removed from the current session and the saved implementation was subsequently loaded.

The eight regression scenarios were repeated against the saved implementation.

| Metric | Result |
|---|---:|
| Regression scenarios executed | 8 |
| Passed scenarios | 8 |
| Failed scenarios | 0 |
| Saved implementation validation | PASS |

This process verified that the saved implementation retained the expected laboratory detection behaviour.

## 28. Independent Test Execution

A standalone regression test script was created at:

    tests/Test-PortScan-Detector.ps1

The test script loads the detection function using a relative repository path.

The standalone test suite uses synthetic connection fixtures and a fixed reference timestamp.

It does not require live Windows Security event retrieval.

### 28.1 Execution Command

From the repository root:

    powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File ".\\tests\\Test-PortScan-Detector.ps1"

### 28.2 Independent Execution Results

| Metric | Result |
|---|---:|
| Test scenarios executed | 8 |
| Passed scenarios | 8 |
| Failed scenarios | 0 |
| Test pass rate | 100% |
| Process exit code | 0 |

The standalone test suite successfully executed in a separate PowerShell process.

The exported regression CSV represents the earlier saved-script regression run rather than a separate export of the independent process results.

## 29. Controlled Live Detection Experiment

Following synthetic and regression validation, the detection engine was evaluated using live Windows Filtering Platform telemetry.

The experiment generated five authorised TCP connections within the local loopback environment.

### 29.1 Laboratory Configuration

| Attribute | Configuration |
|---|---|
| Source address | 127.0.0.1 |
| Destination address | 127.0.0.1 |
| Application | powershell.exe |
| Transport protocol | TCP |
| Destination ports | 18080 through 18084 |
| Connections generated | 5 |
| Approximate interval between connections | 2 seconds |
| Detection threshold | 5 distinct ports |
| Detection window | 60 seconds |

The listeners and client connections were created locally for the controlled experiment.

No external systems were scanned.

No malicious activity was performed.

## 30. Independent Wireshark Validation

Wireshark was used to verify the controlled TCP connection establishment sequence.

### 30.1 Initial SYN Verification

| Destination port | SYN frame |
|---:|---:|
| 18080 | 15009 |
| 18081 | 15480 |
| 18082 | 15984 |
| 18083 | 16480 |
| 18084 | 16980 |

Five initial SYN packets were identified.

### 30.2 SYN-ACK Verification

| Service port | SYN-ACK frame |
|---:|---:|
| 18080 | 15010 |
| 18081 | 15481 |
| 18082 | 15986 |
| 18083 | 16481 |
| 18084 | 16981 |

Five corresponding SYN-ACK packets were identified.

### 30.3 Final ACK Verification

| Destination port | Final ACK frame |
|---:|---:|
| 18080 | 15011 |
| 18081 | 15482 |
| 18082 | 15988 |
| 18083 | 16482 |
| 18084 | 16982 |

Five corresponding final ACK packets were identified.

### 30.4 Packet Validation Summary

| Metric | Result |
|---|---:|
| Initial SYN packets | 5 |
| SYN-ACK responses | 5 |
| Final ACK packets | 5 |
| Verified handshake packets | 15 |
| Verified TCP connections | 5 |

The first-to-last initial SYN interval was approximately 8.06 seconds.

All five connections were established within the configured 60-second detection window.

The overall packet capture contained unrelated traffic because the intended restrictive capture filter was not successfully applied.

The relevant laboratory packets were isolated using Wireshark display filters.

The complete unsanitised capture is excluded from public distribution.

## 31. Live Windows Security Event Correlation

The controlled experiment produced ten matching Windows Filtering Platform Event ID 5156 records.

### 31.1 Original Event Record Traceability

| Destination port | Correlated event record IDs |
|---:|---|
| 18080 | 317903, 317904 |
| 18081 | 317988, 317989 |
| 18082 | 318094, 318095 |
| 18083 | 318192, 318193 |
| 18084 | 318290, 318291 |

Each logical connection was associated with two relevant security event records.

The paired records represented inbound and outbound observations within the controlled loopback experiment.

### 31.2 Live Telemetry Processing Summary

| Processing stage | Record count |
|---|---:|
| Retrieved security events | 259 |
| Matching laboratory events | 10 |
| Normalised matching records | 10 |
| Correlated logical connections | 5 |
| Distinct destination ports | 5 |
| Generated security alerts | 1 |

The resulting five logical connection objects were supplied to the detection function.

## 32. Live Security Alert Validation

The detection function generated the following alert characteristics.

| Alert attribute | Observed value |
|---|---|
| Detection | Potential TCP Port Scan |
| Severity | Medium |
| Timestamp | 28 November 2026, 16:38:54 |
| Application | powershell.exe |
| Source IP | 127.0.0.1 |
| Destination IP | 127.0.0.1 |
| Unique destination ports | 5 |
| Destination ports | 18080, 18081, 18082, 18083, 18084 |
| Observation window | 60 seconds |
| Connection count | 5 |
| Alerts generated | 1 |

The observed alert satisfied the defined detection condition.

### 32.1 Live Validation Outcome

Expected alerts: 1.

Observed alerts: 1.

Detection validation: PASS.

### 32.2 Security Disposition

Benign laboratory activity.

The alert correctly identified the configured behavioural pattern.

The activity was authorised and did not represent an actual malicious port-scanning incident.

The distinction between successful rule execution and confirmed malicious activity is essential to SOC alert triage.

## 33. Structured Security Reporting

The project generated three CSV reports.

| Report | Purpose |
|---|---|
| PortScan-Regression-Results.csv | Saved-script regression results |
| PortScan-Synthetic-Alert.csv | Synthetic positive detection alert |
| PortScan-Live-Alert.csv | Controlled live detection alert |

The reports are stored in the repository reports directory.

### 33.1 Regression Report Validation

| Metric | Result |
|---|---:|
| Exported test records | 8 |
| Reimported test records | 8 |
| Passed test records | 8 |
| Failed test records | 0 |

### 33.2 Synthetic Alert Report Validation

| Attribute | Result |
|---|---|
| Alert records | 1 |
| Severity | Medium |
| Unique destination ports | 5 |
| TestMode | Synthetic |
| CSV validation | PASS |

### 33.3 Live Alert Report Validation

| Attribute | Result |
|---|---|
| Alert records | 1 |
| Severity | Medium |
| Unique destination ports | 5 |
| TestMode | ControlledLive |
| DataSource | WFP Event 5156 |
| Disposition | Benign Laboratory Activity |
| CSV validation | PASS |

The TestMode, DataSource and Disposition fields were added during reporting.

They are not native fields emitted by the core detection function.

## 34. False-Positive Considerations

The implemented detection rule may identify legitimate activities that communicate with multiple destination ports.

Potential examples include:

\- Authorised vulnerability assessments.

\- Network administration utilities.

\- Application diagnostics.

\- Service discovery mechanisms.

\- Infrastructure monitoring.

\- Automated integration testing.

\- Security laboratory experiments.

\- Legitimate applications using multiple service ports.

The controlled live experiment itself demonstrates that authorised activity can satisfy the detection condition.

A qualifying alert must therefore undergo contextual investigation.

## 35. False-Negative Considerations

The current detection logic may fail to identify activity that does not satisfy its grouping and threshold conditions.

Potential coverage limitations include:

\- Scanning activity below the configured threshold.

\- Activity distributed across observation windows.

\- Activity distributed across multiple processes.

\- Activity distributed across multiple destination hosts.

\- UDP-based scanning.

\- Blocked connection attempts.

\- Unsuccessful connection attempts without suitable telemetry.

\- Missing or incomplete security event records.

\- Incorrectly normalised input records.

These limitations describe the boundaries of the implemented detection model.

Additional detection rules and telemetry sources would be required to improve coverage.

## 36. Detection Performance Considerations

The implementation prioritises readability, correctness against defined test scenarios and educational reproducibility.

For each connection timestamp, the function evaluates the relevant connection group to construct the observation window.

This repeated filtering can result in approximately quadratic processing behaviour for large groups.

Production-scale performance was not benchmarked.

Potential optimisation approaches include:

\- Incremental sliding-window processing.

\- Efficient timestamp-ordered queues.

\- Destination port frequency tracking.

\- Streaming event processing.

\- Persistent detection state.

\- Indexed telemetry storage.

\- Parallel processing where appropriate.

These enhancements were not implemented during the current project.

## 37. Operational Security Considerations

The controlled experiment temporarily modified Windows audit configuration and process-scoped PowerShell execution policy.

Following testing:

\- Successful connection auditing was disabled.

\- Failure auditing remained enabled.

\- The original audit configuration was verified.

\- The temporary process execution policy was restored.

\- Remaining laboratory listeners were checked.

\- No remaining listeners were identified on the laboratory ports.

The project did not require permanent relaxation of system-wide PowerShell execution policy.

Raw packet captures and unsanitised security evidence must not be published.

## 38. Detection Engineering Limitations

\- The implementation is batch-based rather than continuously running.

\- The core detection function does not directly collect security events.

\- Telemetry preprocessing was performed separately.

\- Live event filtering relied on known laboratory connection tuples.

\- Event correlation was validated within isolated laboratory conditions.

\- The current implementation assumes correctly normalised input records.

\- Comprehensive malformed-input validation was not implemented.

\- Only TCP connection records are evaluated.

\- Live validation used permitted connection events.

\- Blocked and unsuccessful scanning coverage was not established.

\- Detection thresholds were selected for laboratory testing.

\- Production behavioural baselines were not established.

\- Severity classification is fixed.

\- Only the first qualifying alert per group is emitted during a batch.

\- Persistent alert suppression was not implemented.

\- Process identifier reuse safeguards were not implemented.

\- Production-scale performance was not evaluated.

\- No automated threat intelligence enrichment was implemented.

\- No production SIEM integration was implemented.

\- No malicious scanning dataset was used.

\- Real-world detection precision and recall were not measured.

The successful laboratory results must be interpreted within these boundaries.

## 39. Future Detection Engineering Roadmap

### 39.1 Telemetry Collection

Develop a reusable event collection component supporting configurable observation intervals and structured XML parsing.

### 39.2 Event Normalisation

Introduce explicit schema validation, malformed-record handling and timestamp consistency checks.

### 39.3 Correlation Improvements

Introduce temporal correlation safeguards, process lifetime context and stronger connection identity tracking.

### 39.4 Detection Coverage

Evaluate additional Windows security event types, including blocked connection telemetry.

Develop separate detection logic for UDP and distributed network discovery behaviour.

### 39.5 Threshold Tuning

Establish representative network baselines and evaluate alternative detection thresholds against authorised datasets.

### 39.6 Risk Scoring

Introduce contextual severity classification using asset importance, process reputation and corroborating security indicators.

### 39.7 Alert Management

Implement persistent alert identifiers, suppression intervals and investigation status tracking.

### 39.8 Performance Optimisation

Replace repeated full-window filtering with incremental sliding-window processing.

### 39.9 SIEM Integration

Evaluate integration with appropriate security monitoring platforms.

Potential future platforms include Microsoft Sentinel, Splunk and Elastic Security.

These integrations represent future development objectives rather than completed project capabilities.

## 40. Evidence Register

| Evidence filename | Validation purpose |
|---|---|
| [39-Structured-WFP-Event-Correlation.png](evidence/39-Structured-WFP-Event-Correlation.png) | Structured event extraction |
| [40-WFP-Security-Telemetry-Normalisation.png](evidence/40-WFP-Security-Telemetry-Normalisation.png) | Event normalisation |
| [41-WFP-Event-Correlation-Deduplication.png](evidence/41-WFP-Event-Correlation-Deduplication.png) | Single-connection correlation |
| 42-Port-Scan-Detection-Negative-Test.png *(Not published)* | Negative detection validation |
| 43-Port-Scan-Detection-Repeated-Port-Test.png *(Not published)* | Distinct port counting |
| 44-Port-Scan-Detection-Below-Threshold-Test.png *(Not published)* | Threshold validation |
| [45-Port-Scan-Detection-Positive-Test.png](evidence/45-Port-Scan-Detection-Positive-Test.png) | Positive detection validation |
| 46-Port-Scan-Detection-Temporal-Window-Test.png *(Not published)* | Temporal window validation |
| 47-Port-Scan-Detection-Regression-Test-Suite.png *(Not published)* | Eight-scenario regression testing |
| 48-WFP-Audit-Policy-Rollback-Verification.png *(Not published)* | Audit policy restoration |
| 49-Port-Scan-Detector-Static-Syntax-Validation.png *(Not published)* | Detection script syntax validation |
| 50-Port-Scan-Detector-Saved-Script-Regression.png *(Not published)* | Saved implementation validation |
| 51-Port-Scan-Test-Script-Syntax-Validation.png *(Not published)* | Test script syntax validation |
| [52-Port-Scan-Detector-Independent-Execution.png](evidence/52-Port-Scan-Detector-Independent-Execution.png) | Independent test execution |
| 53-Port-Scan-Regression-CSV-Validation.png *(Not published)* | Regression report validation |
| 54-Port-Scan-Security-Alert-CSV-Validation.png *(Not published)* | Synthetic alert reporting |
| 55-Controlled-Live-TCP-Connection-Generation.png *(Not published)* | Live connection generation |
| [56-Live-TCP-SYN-Detection-Validation.png](evidence/56-Live-TCP-SYN-Detection-Validation.png) | Initial SYN verification |
| 57-Live-TCP-SYN-ACK-Response-Validation.png *(Not published)* | SYN-ACK verification |
| [58-Live-TCP-Three-Way-Handshake-Validation.png](evidence/58-Live-TCP-Three-Way-Handshake-Validation.png) | Final ACK verification |
| [59-Live-WFP-Telemetry-Normalisation.png](evidence/59-Live-WFP-Telemetry-Normalisation.png) | Live telemetry normalisation |
| [60-Live-WFP-Event-Correlation-Deduplication.png](evidence/60-Live-WFP-Event-Correlation-Deduplication.png) | Live event deduplication |
| [61-Live-Port-Scan-Threat-Detection-Alert.png](evidence/61-Live-Port-Scan-Threat-Detection-Alert.png) | Live detection alert |
| 62-Live-Security-Alert-CSV-Validation.png *(Not published)* | Live alert report validation |
| [63-Final-Security-Configuration-Restoration.png](evidence/63-Final-Security-Configuration-Restoration.png) | Final laboratory cleanup |

The filenames represent the established evidence naming convention.

Actual file availability, screenshot contents and sanitisation must be verified before repository publication.

## 41. Demonstrated Technical Competencies

The project demonstrated practical experience in:

\- Security detection engineering.

\- PowerShell function development.

\- Windows Security event analysis.

\- Windows Filtering Platform telemetry investigation.

\- Structured XML event parsing.

\- Security telemetry normalisation.

\- Event correlation and deduplication.

\- Sliding-window behavioural analysis.

\- Distinct destination port counting.

\- Configurable detection threshold implementation.

\- Structured security alert generation.

\- Regression test development.

\- Positive and negative detection testing.

\- Static script syntax validation.

\- Independent script execution.

\- Controlled live detection validation.

\- Wireshark packet-level verification.

\- CSV security reporting.

\- MITRE ATT&CK contextual mapping.

\- False-positive and false-negative analysis.

\- SOC alert triage and disposition.

\- Security configuration restoration.

\- Technical documentation and evidence management.

These competencies were demonstrated within an independent cybersecurity laboratory.

They do not represent production SOC employment experience.

## 42. Final Detection Validation Summary

| Validation area | Result |
|---|---|
| Structured security event extraction | PASS |
| Telemetry normalisation | PASS |
| Single-connection event correlation | PASS |
| Multiple-connection event correlation | PASS |
| Distinct destination port counting | PASS |
| Sliding-window detection | PASS |
| Positive detection validation | PASS |
| Negative detection validation | PASS |
| Eight-scenario regression testing | PASS |
| Detection script syntax validation | PASS |
| Standalone test script syntax validation | PASS |
| Independent test execution | PASS |
| Synthetic alert reporting | PASS |
| Live packet-level verification | PASS |
| Live WFP telemetry correlation | PASS |
| Live detection alert generation | PASS |
| Live alert CSV reporting | PASS |
| Security configuration restoration | PASS |
| Production detection accuracy | Not evaluated |
| Continuous production monitoring | Not implemented |
| Production SIEM integration | Not implemented |

## 43. Conclusion

The TCP port-scan detection engineering project successfully demonstrated the design, implementation and validation of a reusable PowerShell behavioural detection prototype.

The detection function evaluated distinct TCP destination ports within configurable sliding time windows and generated structured medium-severity security alerts when the defined threshold was satisfied.

All eight defined regression scenarios passed successfully.

The controlled live experiment independently verified five TCP connections through fifteen Wireshark handshake packets.

Windows Filtering Platform telemetry processing isolated ten relevant security events from 259 retrieved records.

Event correlation consolidated the ten matching records into five logical TCP connections.

The detection engine generated one expected security alert, which was successfully exported and reimported for validation.

The generated alert was correctly dispositioned as benign laboratory activity.

The project established a functional foundation for future network detection engineering, security telemetry processing and SOC monitoring development.

Detection implementation: PASS.

Regression test validation: 8 of 8 scenarios passed.

Controlled live detection validation: PASS.

Structured security reporting: PASS.

Laboratory security configuration restoration: PASS.

Overall detection prototype status: Successfully implemented and laboratory validated.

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

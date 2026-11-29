# DNS Threat Hunting and Security Analysis

## 1. Executive Summary

This report documents a Domain Name System (DNS) threat hunting investigation conducted using Wireshark within an authorised Windows workstation environment.

The investigation examined DNS communication patterns, query-response relationships, domain structures, record types, response codes, resolution latency and potential indicators of DNS-based malicious activity.

Seven conventional DNS queries and seven corresponding responses were identified and successfully correlated.

The investigation also established an observable relationship between DNS resolution, subsequent TCP connection establishment and TLS handshake activity.

No confirmed DNS tunnelling, DNS-based command-and-control communication or malicious domain resolution was established within the limited observation period.

## 2. Investigation Objectives

\- Establish observable DNS communication patterns.

\- Differentiate conventional DNS from multicast DNS.

\- Correlate DNS queries with corresponding responses.

\- Analyse DNS record types and response codes.

\- Evaluate DNS resolution latency.

\- Investigate unusual domain name structures.

\- Identify potential DNS tunnelling indicators.

\- Investigate potential command-and-control communication.

\- Evaluate DNS answer records and Time to Live values.

\- Correlate DNS resolution with subsequent network connections.

\- Establish reproducible Wireshark threat hunting filters.

## 3. Technical Environment

| Attribute | Description |
|---|---|
| Operating system | Microsoft Windows |
| Analysis tool | Wireshark 4.6.10 |
| Capture driver | Npcap 1.89 |
| Capture interface | Wi-Fi |
| Investigation method | Passive network monitoring |
| Baseline capture duration | Approximately 42 seconds |
| Total baseline packets | 310 |
| Conventional DNS packets | 14 |
| Multicast DNS packets | 4 |

The investigation was conducted without intentionally generating malicious DNS traffic.

Private network addresses and other sensitive local identifiers have been excluded from this report.

## 4. DNS Security Fundamentals

DNS provides a mechanism for resolving domain names and retrieving associated resource records.

Although DNS is essential to legitimate network operations, adversaries may abuse DNS infrastructure for activities including:

\- Command-and-control communication.

\- Data exfiltration through DNS tunnelling.

\- Domain generation algorithm activity.

\- Malicious infrastructure discovery.

\- Fast-flux infrastructure.

\- Covert communication channels.

DNS threat hunting requires contextual evaluation of multiple indicators rather than reliance on individual query characteristics.

An unusual domain name, record type or response time does not independently establish malicious activity.

## 5. DNS Traffic Identification

Conventional DNS traffic was initially isolated using the following Wireshark display filter:

    dns

Multicast DNS was examined separately to avoid combining different resolution mechanisms.

### 5.1 Conventional DNS Queries

    dns.flags.response == 0 && !mdns

Observed matching packets: 7.

### 5.2 Conventional DNS Responses

    dns.flags.response == 1 && !mdns

Observed matching packets: 7.

### 5.3 Conventional DNS Traffic

    dns && !mdns

Observed matching packets: 14.

### 5.4 Multicast DNS Traffic

    mdns

Observed matching packets: 4.

## 6. DNS Baseline Statistics

| Metric | Observed result |
|---|---:|
| Conventional DNS packets | 14 |
| Conventional DNS queries | 7 |
| Conventional DNS responses | 7 |
| Multicast DNS packets | 4 |
| Combined DNS and mDNS packets | 18 |
| Correlated conventional query-response pairs | 7 |
| Unanswered conventional DNS queries | 0 |
| Unsolicited conventional DNS responses observed | 0 |
| DNS retransmissions observed | 0 |
| Non-zero DNS response codes | 0 |
| Observed conventional DNS resolvers | 1 |

All seven observed conventional DNS queries were associated with corresponding responses.

The resulting query-response correlation rate was 100% within the selected capture.

This result does not establish long-term DNS service reliability or production security performance.

## 7. DNS Query Investigation

### 7.1 Observed Queries

| Frame | Queried domain | Record type |
|---:|---|---|
| 95 | msedge.b.tlu.dl.delivery.mp.microsoft.com | A |
| 138 | web.whatsapp.com | HTTPS |
| 139 | web.whatsapp.com | A |
| 204 | extension.femetrics.grammarly.io | HTTPS |
| 205 | extension.femetrics.grammarly.io | A |
| 206 | config.extension.grammarly.com | HTTPS |
| 207 | config.extension.grammarly.com | A |

The observed domain names were consistent with Microsoft, WhatsApp and Grammarly-associated services.

Domain naming alone was not treated as definitive proof of application identity or infrastructure trustworthiness.

### 7.2 Query Type Distribution

| Record type | Queries | Percentage |
|---|---:|---:|
| A | 4 | 57.14% |
| HTTPS | 3 | 42.86% |
| TXT | 0 | 0% |
| AAAA | 0 | 0% |
| Other | 0 | 0% |
| Total | 7 | 100% |

A records provide IPv4 address information.

HTTPS records can provide service binding information and connection parameters relevant to HTTPS services.

The presence of HTTPS record queries does not independently indicate suspicious behaviour.

## 8. DNS Query-Response Correlation

DNS query-response relationships were investigated using transaction identifiers and Wireshark request-response references.

The following filter identified conventional DNS queries with associated responses:

    dns && !mdns && dns.response_in

Seven correlated query-response relationships were identified.

| Query frame | Response frame | Record type |
|---:|---:|---|
| 95 | 96 | A |
| 138 | 140 | HTTPS |
| 139 | 141 | A |
| 204 | 208 | HTTPS |
| 205 | 209 | A |
| 206 | 215 | HTTPS |
| 207 | 218 | A |

No unanswered conventional DNS queries were identified within the selected capture.

## 9. DNS Response Code Analysis

The following display filter was used to investigate unsuccessful DNS response codes:

    dns.flags.response == 1 && dns.flags.rcode != 0 && !mdns

Observed matching packets: 0.

All seven conventional DNS responses contained response code 0, indicating NOERROR.

### 9.1 Response Code Interpretation

| Response code | Meaning |
|---:|---|
| 0 | NOERROR |
| 1 | FORMERR |
| 2 | SERVFAIL |
| 3 | NXDOMAIN |
| 4 | NOTIMP |
| 5 | REFUSED |

Repeated NXDOMAIN responses may warrant investigation for domain generation algorithm activity.

However, unsuccessful resolution attempts may also result from legitimate application behaviour, configuration errors or unavailable domains.

No NXDOMAIN responses were observed during this investigation.

## 10. Successful Response Without Answer Records

A selected HTTPS record response was investigated because it contained no answer records despite returning a successful response code.

| Attribute | Observed value |
|---|---|
| Query frame | 204 |
| Response frame | 208 |
| Queried domain | extension.femetrics.grammarly.io |
| Record type | HTTPS |
| Record type identifier | 65 |
| Transaction identifier | 0xf2f3 |
| Response code | NOERROR |
| Answer records | 0 |
| Authority record | SOA |
| Authority domain | femetrics.grammarly.io |
| Primary name server | ns-1443.awsdns-52.org |
| Response latency | 58.15 ms |

The response was consistent with a NODATA outcome.

The requested record type was not returned, but the response did not indicate that the domain itself was nonexistent.

The corresponding A record query was issued independently within the same observation period.

The evidence did not establish that the A record query was triggered as a sequential fallback following the HTTPS response.

### Assessment

The observed response was not classified as an NXDOMAIN error or confirmed malicious DNS activity.

## 11. DNS Response Latency Analysis

DNS response timing was investigated using the following display filter:

    dns && dns.flags.response == 1 && dns.time

A custom Wireshark column was configured to display DNS response latency.

### 11.1 Measured Response Times

| Response frame | Response latency |
|---:|---:|
| 96 | 162.2069 ms |
| 140 | 114.2650 ms |
| 141 | 113.9429 ms |
| 208 | 58.1548 ms |
| 209 | 57.6043 ms |
| 215 | 42.0258 ms |
| 218 | 42.1902 ms |

### 11.2 Statistical Summary

| Metric | Result |
|---|---:|
| Responses measured | 7 |
| Mean response latency | 84.34 ms |
| Median response latency | 58.15 ms |
| Minimum response latency | 42.03 ms |
| Maximum response latency | 162.21 ms |
| Response latency range | 120.18 ms |

The measured values represent observed query-response intervals at the capture interface.

They do not independently measure authoritative DNS server processing time.

### 11.3 Security Assessment

No definitive timing-based malicious communication pattern was established.

The sample size was insufficient to establish reliable latency anomaly thresholds or long-term DNS performance characteristics.

## 12. DNS Message Size Analysis

DNS message size distributions were examined to identify unusually large queries or responses.

### 12.1 Query Size Distribution

| Observed query size category | Count |
|---|---:|
| Up to 64 bytes | 7 |

### 12.2 Response Size Distribution

| Reported response size bucket | Count |
|---|---:|
| Up to 128 bytes | 2 |
| Above 128 and up to 256 bytes | 4 |
| Above 256 and up to 512 bytes | 1 |
| Total | 7 |

These values reflect the size buckets reported by Wireshark DNS statistics.

No unusually large DNS query pattern was established within the selected sample.

Message size alone is not sufficient to establish or exclude DNS tunnelling.

## 13. DNS Tunnelling Investigation

DNS tunnelling involves the use of DNS communications to transport information beyond ordinary name resolution.

Potential investigative indicators include:

\- Excessively long query names.

\- High-entropy subdomain labels.

\- Unusual query types.

\- Repeated queries to uncommon domains.

\- Abnormal query frequency.

\- Unusual query or response sizes.

\- Encoded information within domain labels.

### 13.1 Long Domain Name Investigation

The following heuristic filter was applied:

    dns && dns.flags.response == 0 && len(dns.qry.name) > 50

Observed matching packets: 0.

The 50-character threshold was selected as an exploratory laboratory heuristic.

It is not a universal DNS tunnelling detection threshold.

### 13.2 TXT Record Investigation

    dns && dns.flags.response == 0 && dns.qry.type == 16

Observed matching packets: 0.

TXT records can be used for legitimate service verification, email security and other operational purposes.

Their presence would require contextual investigation rather than automatic malicious classification.

### 13.3 Unusual Query Type Investigation

    dns && dns.flags.response == 0 &&

    dns.qry.type != 1 &&

    dns.qry.type != 28 &&

    dns.qry.type != 65

Observed matching packets: 0.

The filter was used to identify query types outside the selected A, AAAA and HTTPS record categories.

The filter represents an exploratory investigation technique rather than a production detection rule.

### 13.4 DNS Tunnelling Assessment

| Investigative indicator | Result |
|---|---|
| Queries exceeding 50 characters | 0 |
| TXT record queries | 0 |
| Queries outside selected record categories | 0 |
| Unanswered conventional queries | 0 |
| Non-zero response codes | 0 |
| Unusually large query pattern | Not established |
| Confirmed DNS tunnelling | Not established |

Formal domain entropy analysis was not performed.

No automated DNS tunnelling detection engine was implemented or validated.

## 14. Domain Structure Investigation

Domain label counts were examined to identify unusually deep subdomain structures.

### 14.1 Observed Domain Label Distribution

| Domain label count | Observed queries |
|---:|---:|
| 3 | 2 |
| 4 | 4 |
| 8 | 1 |
| Total | 7 |

One query contained eight domain labels:

    msedge.b.tlu.dl.delivery.mp.microsoft.com

The domain name contained 41 characters.

Its naming structure was consistent with Microsoft Edge software delivery infrastructure.

The deeply nested structure was not independently considered malicious.

### Assessment

The investigation demonstrated the importance of evaluating domain structure alongside infrastructure context.

Legitimate content delivery networks and software distribution services may use deeply nested domain names.

No domain generation algorithm activity was established within the observed sample.

## 15. DNS Answer Record and TTL Investigation

Time to Live values were examined to understand the caching characteristics of observed DNS answer records.

### 15.1 Observed TTL Distribution

| Reported TTL bucket | Answer records |
|---|---:|
| Up to one minute | 18 |
| Above one minute and up to one hour | 6 |
| Above one hour and up to one day | 2 |
| Total | 26 |

These values represent answer record counts rather than the number of DNS queries or responses.

Short TTL values may occur in legitimate load balancing, content delivery and dynamic service infrastructure.

### 15.2 Fast-Flux Assessment

Fast-flux infrastructure can involve frequently changing address records and relatively short TTL values.

However, these characteristics also occur in legitimate distributed infrastructure.

The available capture did not provide sufficient longitudinal DNS observations to establish rapid address rotation.

No confirmed fast-flux activity was identified.

## 16. Multiple Address Record Investigation

The A record response associated with extension.femetrics.grammarly.io returned eight IPv4 addresses.

| Attribute | Observed value |
|---|---|
| Query frame | 205 |
| Response frame | 209 |
| Record type | A |
| Returned IPv4 addresses | 8 |
| Response latency | 57.60 ms |

### 16.1 Returned IPv4 Addresses

\- 52.200.120.96

\- 54.234.224.27

\- 54.163.110.32

\- 98.90.183.73

\- 32.194.79.248

\- 54.157.102.211

\- 3.213.10.201

\- 54.175.47.2

Multiple address records may support load balancing, availability and distributed application infrastructure.

The presence of multiple returned addresses was not independently classified as suspicious.

One of the returned addresses was subsequently contacted by the workstation.

## 17. DNS-to-TCP-to-TLS Correlation

A selected DNS A record response was correlated with subsequent TCP connection establishment and TLS handshake activity.

### 17.1 Observed Communication Sequence

| Frame | Event | Relative capture time |
|---:|---|---:|
| 205 | DNS A query | 36.6223174 seconds |
| 209 | DNS A response | 36.6799217 seconds |
| 214 | TCP SYN | 36.6821963 seconds |
| 226 | TCP SYN-ACK | 36.9584178 seconds |
| 229 | TCP ACK | 36.9589832 seconds |
| 233 | TLS Client Hello | 36.9614551 seconds |
| 260 | TLS Server Hello | 37.5429444 seconds |

The DNS query timestamp was derived from the recorded response timestamp and query-response interval.

### 17.2 Correlation Findings

| Attribute | Observed result |
|---|---|
| Queried domain | extension.femetrics.grammarly.io |
| Returned and subsequently contacted IP | 52.200.120.96 |
| Destination port | 443 |
| TCP stream | 19 |
| TLS stream | 17 |
| TLS SNI | extension.femetrics.grammarly.io |
| Negotiated TLS version | TLS 1.3 |

The TCP connection initiation occurred approximately 2.27 milliseconds after the observed DNS response.

The corresponding TLS Client Hello contained the same domain name in its SNI field.

### 17.3 Investigative Assessment

The packet sequence established a consistent observable relationship between:

1\. Domain resolution.

2\. Returned IPv4 address.

3\. TCP connection initiation.

4\. TCP connection establishment.

5\. TLS Client Hello metadata.

6\. TLS Server Hello negotiation.

This correlation demonstrates the value of combining evidence across multiple protocol layers.

Historical process identity was not independently established.

## 18. Multicast DNS Investigation

Multicast DNS traffic was separated from conventional DNS communications.

| Attribute | Observed result |
|---|---|
| mDNS packets | 4 |
| Observed frames | 74, 75, 185, 186 |
| Transport protocol | UDP |
| Destination port | 5353 |
| IPv4 multicast destination | 224.0.0.251 |
| Observed discovery type | Google Cast service discovery |
| Observed record type | PTR |

The traffic contained IPv4 and IPv6 multicast service discovery activity.

The observed behaviour was consistent with local service discovery.

No confirmed malicious multicast DNS activity was established.

## 19. DNS Command-and-Control Assessment

The investigation evaluated observable DNS characteristics that could support a command-and-control hypothesis.

| Potential indicator | Investigation result |
|---|---|
| Repeated failed domain resolution | Not observed |
| Excessively long query names | Not observed under selected threshold |
| Unusual query types | Not observed under selected filter |
| Repeated unsolicited responses | Not observed |
| Confirmed periodic DNS beaconing | Not established |
| High-entropy encoded subdomains | Not formally measured |
| Confirmed DNS tunnelling | Not established |
| Confirmed malicious domain resolution | Not established |

The available evidence did not justify classifying the observed DNS traffic as command-and-control communication.

The short observation period limits the ability to identify intermittent or low-frequency malicious activity.

## 20. Wireshark Threat Hunting Filter Catalogue

| Investigation purpose | Display filter |
|---|---|
| DNS traffic | dns |
| Conventional DNS traffic | dns && !mdns |
| Multicast DNS | mdns |
| Conventional queries | dns.flags.response == 0 && !mdns |
| Conventional responses | dns.flags.response == 1 && !mdns |
| Correlated queries | dns && !mdns && dns.response_in |
| Response latency | dns && dns.flags.response == 1 && dns.time |
| Non-zero response codes | dns.flags.response == 1 && dns.flags.rcode != 0 |
| NXDOMAIN responses | dns.flags.response == 1 && dns.flags.rcode == 3 |
| A record queries | dns.flags.response == 0 && dns.qry.type == 1 |
| AAAA record queries | dns.flags.response == 0 && dns.qry.type == 28 |
| TXT record queries | dns.flags.response == 0 && dns.qry.type == 16 |
| HTTPS record queries | dns.flags.response == 0 && dns.qry.type == 65 |
| Long query names | dns && dns.flags.response == 0 && len(dns.qry.name) > 50 |

The catalogue includes filters used during the investigation and related reference filters.

Not every reference filter was independently regression-tested.

These filters are intended to support manual investigation rather than independently establish malicious activity.

## 21. Proposed DNS Detection Engineering Enhancements

Future DNS detection capabilities could evaluate:

\- Query frequency per endpoint.

\- Unique subdomain counts.

\- Domain name length distributions.

\- Shannon entropy of individual domain labels.

\- NXDOMAIN response ratios.

\- Unusual record type frequency.

\- DNS query and response size distributions.

\- Repeated communication intervals.

\- Destination domain reputation.

\- Historical domain-to-IP address changes.

\- Process-level DNS attribution.

Detection thresholds should be established using representative network baselines.

Legitimate software updates, content delivery networks and service discovery mechanisms should be considered during false-positive analysis.

These capabilities represent proposed future enhancements.

They were not implemented as an automated DNS detection engine during this project.

## 22. Investigation Findings and Dispositions

| Investigation area | Finding | Disposition |
|---|---|---|
| Query-response correlation | Seven of seven correlated | PASS |
| DNS response codes | All NOERROR | No observed response errors |
| Successful response without answers | One NODATA response | Expected protocol outcome |
| DNS latency | Mean 84.34 ms | Baseline observation |
| Long query names | Zero above selected threshold | No matching indicator |
| TXT queries | Zero observed | No matching indicator |
| Deep subdomain structure | One eight-label domain | Contextually consistent with software delivery |
| Short TTL values | Observed | Insufficient evidence of fast flux |
| Multiple A records | Eight returned addresses | No independent malicious indicator |
| DNS-to-TLS correlation | Consistent packet sequence | PASS |
| Multicast DNS | Local service discovery | No confirmed threat |
| DNS tunnelling | Not established | No confirmed threat |
| DNS-based command and control | Not established | No confirmed threat |

## 23. Evidence Register

| Evidence category | Description |
|---|---|
| DNS traffic identification | Conventional DNS and multicast DNS separation |
| Query-response correlation | Seven matched DNS transactions |
| DNS response code analysis | NOERROR response verification |
| NODATA investigation | HTTPS response without answer records |
| DNS response timing | Seven measured response intervals |
| DNS statistics | Query types, sizes and answer record TTL distributions |
| Long domain name investigation | Exploratory query length filtering |
| Domain structure investigation | Deeply nested domain analysis |
| Multiple A record investigation | Eight returned IPv4 addresses |
| DNS-to-TCP correlation | Subsequent connection to returned address |
| DNS-to-TLS correlation | Matching domain and SNI metadata |
| Multicast DNS investigation | Local service discovery traffic |

Specific screenshot filenames will be reconciled with the evidence inventory before publication.

Original packet captures and unsanitised screenshots are excluded from public distribution.

## 24. Investigation Limitations

\- The original capture covered approximately 42 seconds.

\- Only seven conventional DNS transactions were observed.

\- The sample was insufficient for reliable long-term behavioural modelling.

\- Formal domain entropy analysis was not performed.

\- Domain generation algorithm detection was not automated.

\- DNS tunnelling detection was not validated against malicious samples.

\- Historical process-level DNS attribution was incomplete.

\- Encrypted DNS communications may not have been visible as conventional DNS.

\- DNS over HTTPS and DNS over TLS were not decrypted.

\- Fast-flux investigation lacked longitudinal DNS observations.

\- No automated DNS detection engine was implemented.

\- Production detection accuracy was not evaluated.

The absence of observed DNS threat indicators does not establish the absence of malicious activity outside the investigation scope.

## 25. Recommendations

1\. Extend DNS monitoring across multiple observation periods.

2\. Establish application-specific DNS communication baselines.

3\. Introduce domain entropy analysis for suspicious query investigation.

4\. Monitor abnormal NXDOMAIN response ratios.

5\. Correlate DNS activity with process-level endpoint telemetry.

6\. Evaluate repeated subdomain queries and communication frequency.

7\. Combine domain reputation with independent behavioural indicators.

8\. Monitor historical domain-to-IP address changes.

9\. Develop and validate contextual DNS detection rules.

10\. Evaluate appropriate visibility into encrypted DNS communications.

11\. Integrate DNS telemetry into future SIEM investigations.

12\. Maintain privacy-aware DNS evidence retention procedures.

## 26. Conclusion

The DNS threat hunting investigation successfully demonstrated practical DNS traffic analysis, query-response correlation, response code interpretation, latency measurement and contextual security assessment.

All seven observed conventional DNS queries were successfully correlated with corresponding responses.

The investigation distinguished a successful response without answer records from an NXDOMAIN error and evaluated domain structure, record types, message sizes and TTL characteristics.

Cross-protocol correlation established an observable relationship between DNS resolution, TCP connection establishment and TLS handshake activity.

No confirmed DNS tunnelling, DNS-based command-and-control communication or malicious domain resolution was established within the defined observation scope.

DNS traffic identification: PASS.

DNS query-response correlation: PASS.

DNS response code analysis: PASS.

DNS latency analysis: PASS.

DNS-to-TCP-to-TLS correlation: PASS.

Confirmed malicious DNS activity: None established within investigation scope.

\---

Independent Cybersecurity Portfolio Project | November 2026


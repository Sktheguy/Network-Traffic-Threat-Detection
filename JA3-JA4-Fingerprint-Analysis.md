# JA3 and JA4 Fingerprint Analysis

## 1. Executive Summary

This report documents a TLS client fingerprinting investigation conducted using Wireshark within an authorised Windows workstation environment.

The investigation evaluated JA3 and JA4 fingerprinting techniques to identify similarities and differences between observed TLS Client Hello messages.

Three distinct JA3 fingerprints were identified across three selected Client Hello messages. All three messages shared an identical JA4 fingerprint.

Comparative analysis established that differences in TLS extension ordering contributed to the observed JA3 fingerprint variation.

The investigation demonstrated the value of combining multiple fingerprinting techniques when analysing encrypted network communications.

No confirmed malicious activity was established through the fingerprinting investigation.

## 2. Investigation Objectives

\- Understand TLS client fingerprinting methodologies.

\- Extract JA3 and JA4 fingerprints using Wireshark.

\- Compare TLS Client Hello characteristics.

\- Investigate fingerprint variation across network connections.

\- Evaluate the influence of TLS extension ordering.

\- Examine the usefulness of fingerprint-based correlation.

\- Identify limitations associated with fingerprint-based attribution.

\- Establish potential applications for SOC monitoring and threat hunting.

## 3. Technical Environment

| Attribute | Description |
|---|---|
| Operating system | Microsoft Windows |
| Analysis tool | Wireshark 4.6.10 |
| Capture driver | Npcap 1.89 |
| Investigation method | Passive network traffic analysis |
| Fingerprinting methods | JA3 and JA4 |
| Analysed handshake type | TLS Client Hello |
| Original baseline packets | 310 |
| Selected Client Hello messages | 3 |
| Application payload decryption | Not performed |

## 4. TLS Fingerprinting Fundamentals

TLS fingerprinting identifies observable characteristics of TLS implementations through handshake metadata.

Fingerprinting can provide investigative context even when application payloads are encrypted.

Potential security operations applications include:

\- Identifying unusual TLS client configurations.

\- Correlating related encrypted communications.

\- Supporting malware communication investigations.

\- Enriching network security alerts.

\- Establishing application communication baselines.

\- Identifying changes in observed client behaviour.

TLS fingerprints describe protocol characteristics rather than definitive application identities.

Different applications may share fingerprints, while the same application may generate different fingerprints.

## 5. JA3 Fingerprinting Methodology

JA3 generates a client fingerprint from selected TLS Client Hello attributes.

The standard JA3 fingerprint incorporates:

1\. TLS Client Hello version.

2\. Advertised cipher suites.

3\. TLS extension identifiers.

4\. Supported cryptographic groups.

5\. Elliptic curve point formats.

These values are combined into a structured fingerprint string.

The resulting string is processed using the MD5 hashing algorithm to produce a 32-character hexadecimal fingerprint.

GREASE values are excluded from the standard JA3 calculation.

MD5 is used in this context as a fingerprint identifier rather than a cryptographic integrity or authentication mechanism.

### 5.1 JA3 Characteristics

JA3 preserves the ordering of relevant Client Hello components.

Consequently, changes in TLS extension ordering can produce different JA3 fingerprints even when the underlying extension set remains unchanged.

This characteristic can complicate correlation when TLS implementations vary extension ordering between connections.

## 6. JA4 Fingerprinting Methodology

JA4 provides an alternative approach to TLS client fingerprinting.

Its structured representation incorporates observable TLS characteristics and normalises selected components to improve consistency.

Relevant attributes include:

\- Transport protocol.

\- Highest advertised TLS version.

\- Server Name Indication classification.

\- Cipher suite count.

\- TLS extension count.

\- Application-Layer Protocol Negotiation information.

\- Normalised cipher suite identifiers.

\- Normalised extension identifiers.

\- Signature algorithm information.

JA4 reduces sensitivity to selected ordering differences by sorting relevant cipher suite and extension identifiers before generating fingerprint components.

Signature algorithm ordering remains relevant to the corresponding fingerprint calculation.

JA4 is not immune to fingerprint collisions, deliberate manipulation or changes in TLS client configuration.

## 7. Wireshark Fingerprint Extraction

Wireshark was used to inspect TLS Client Hello messages and extract the available JA3 and JA4 fingerprint fields.

The following display filter isolated Client Hello messages:

    tls.handshake.type == 1

Custom Wireshark columns were configured to display JA3 and JA4 fingerprints.

This enabled direct comparison of fingerprint values across selected network packets.

The investigation also examined the underlying JA3 fingerprint strings rather than relying exclusively on their resulting hashes.

## 8. Observed Fingerprint Results

### 8.1 Selected Client Hello Messages

| Frame | Destination IP | Frame length |
|---:|---|---:|
| 231 | 143.204.4.121 | 897 bytes |
| 233 | 52.200.120.96 | 963 bytes |
| 255 | 52.200.120.96 | 831 bytes |

### 8.2 Observed JA3 Fingerprints

| Frame | JA3 fingerprint |
|---:|---|
| 231 | 8e8981a2d96c314c95f662a32dcbd7b6 |
| 233 | a03b4937b7cf223aed00b40c3c8b6f56 |
| 255 | 7fa8f2a25ce8652fff53a5feecfefd81 |

Each selected Client Hello message produced a distinct JA3 fingerprint.

### 8.3 Observed JA4 Fingerprint

All three selected Client Hello messages shared the following JA4 fingerprint:

    t13d1518h2_8daaf6152771_e2d80978ab2e

### 8.4 Fingerprint Correlation Summary

| Metric | Observed result |
|---|---:|
| Selected Client Hello messages | 3 |
| Unique JA3 fingerprints | 3 |
| Unique JA4 fingerprints | 1 |
| Distinct destination IP addresses | 2 |
| Selected messages sharing common JA4 | 3 |
| Observed JA4 agreement | 100% |

The observed agreement applies exclusively to the three selected messages.

It does not establish general JA4 identification accuracy.

## 9. Server Name Indication Correlation

The selected Client Hello messages contained the following observable Server Name Indication values.

| Frame | Server Name Indication |
|---:|---|
| 231 | config.extension.grammarly.com |
| 233 | extension.femetrics.grammarly.io |
| 255 | extension.femetrics.grammarly.io |

The domain names were consistent with Grammarly-associated service endpoints.

The shared JA4 fingerprint and related destination domain names provided contextual evidence of similar TLS client configurations.

However, the available packet evidence did not independently establish that all three connections originated from the same application or process.

Historical process attribution remained unresolved.

## 10. JA4 Fingerprint Decomposition

The observed JA4 fingerprint was separated into its three principal components.

### 10.1 Component A

    t13d1518h2

| Element | Interpretation |
|---|---|
| t | TCP transport |
| 13 | Highest advertised TLS version is TLS 1.3 |
| d | Domain-based Server Name Indication present |
| 15 | Fifteen advertised cipher suites excluding GREASE |
| 18 | Eighteen TLS extensions excluding GREASE |
| h2 | ALPN indicator associated with HTTP/2 |

The TLS version component describes the highest advertised version rather than independently confirming the negotiated version.

Similarly, the ALPN component describes observable client negotiation information rather than independently confirming the final application protocol.

### 10.2 Component B

    8daaf6152771

This component represents a truncated SHA-256 hash derived from normalised cipher suite identifiers.

The normalisation process reduces sensitivity to cipher suite ordering differences.

### 10.3 Component C

    e2d80978ab2e

This component represents a truncated SHA-256 hash derived from normalised TLS extension identifiers and signature algorithm information.

The extension normalisation process excludes designated fields, including SNI and ALPN, from the hashed extension list.

The resulting component supports correlation across selected Client Hello ordering variations.

## 11. JA3 Fingerprint Variation Investigation

The underlying JA3 fingerprint strings were compared to determine which Client Hello characteristics contributed to the different hash values.

### 11.1 Comparative Findings

| Fingerprint component | Observed comparison |
|---|---|
| TLS Client Hello version | Consistent |
| Cipher suite ordering | Consistent |
| TLS extension set | Consistent |
| TLS extension ordering | Different |
| Supported cryptographic groups | Consistent |
| Elliptic curve point formats | Consistent |
| Resulting JA3 fingerprint | Different |
| Resulting JA4 fingerprint | Consistent |

The comparison established that TLS extension ordering differed between the selected Client Hello messages.

The pre-shared key extension, identified by extension number 41, remained positioned last in the examined extension sequences.

### 11.2 Investigative Interpretation

The observed fingerprint variation was consistent with TLS extension ordering variation.

Extension randomisation is a plausible explanation for the observed behaviour.

However, the specific client implementation and its randomisation mechanism were not independently verified.

The investigation therefore distinguishes the confirmed ordering differences from the hypothesis concerning their underlying cause.

## 12. GREASE Investigation

GREASE stands for Generate Random Extensions And Sustain Extensibility.

GREASE values are used to support TLS protocol extensibility and reduce compatibility problems associated with future protocol parameters.

The selected Client Hello examined in detail contained 16 cipher suite entries, including one GREASE entry.

| Metric | Observed result |
|---|---:|
| Total cipher suite entries | 16 |
| GREASE cipher suite entries | 1 |
| Non-GREASE cipher suites | 15 |
| JA4 cipher suite count | 15 |

The observed JA4 cipher suite count was consistent with the exclusion of GREASE values.

GREASE values were not treated as suspicious indicators.

## 13. Correlation with Negotiated TLS Parameters

The Client Hello in frame 233 was correlated with the Server Hello in frame 260.

| Attribute | Observed result |
|---|---|
| Client Hello frame | 233 |
| Server Hello frame | 260 |
| Highest advertised TLS version | TLS 1.3 |
| Negotiated TLS version | TLS 1.3 |
| Negotiated cipher suite | TLS_AES_128_GCM_SHA256 |
| Selected key exchange group | X25519 |

The selected Server Hello independently confirmed TLS 1.3 negotiation for this particular connection.

The investigation did not assume that every connection sharing the same JA4 fingerprint negotiated identical cryptographic parameters.

## 14. Wireshark Detection and Correlation Filters

### 14.1 Isolate TLS Client Hello Messages

    tls.handshake.type == 1

### 14.2 Identify Selected JA3 Fingerprint

    tls.handshake.ja3 == "a03b4937b7cf223aed00b40c3c8b6f56"

Observed matching packets: 1.

### 14.3 Identify Common JA4 Fingerprint

    tls.handshake.ja4 == "t13d1518h2_8daaf6152771_e2d80978ab2e"

Observed matching packets: 3.

### 14.4 Isolate Selected External Destination

    ip.dst == 52.200.120.96 && tls.handshake.type == 1

### 14.5 Isolate TLS Server Hello Messages

    tls.handshake.type == 2

The Server Hello filter supports investigation of negotiated TLS parameters.

JA3S fingerprint extraction and validation were not performed as part of this project.

## 15. JA3 and JA4 Comparative Assessment

| Characteristic | JA3 | JA4 |
|---|---|---|
| Primary representation | MD5 hash | Structured fingerprint |
| Selected ordering sensitivity | Higher | Reduced |
| Cipher suite normalisation | Preserves ordering | Normalises ordering |
| TLS extension normalisation | Preserves ordering | Normalises selected ordering |
| Readable protocol attributes | Not directly visible in hash | Partially visible |
| Unique fingerprints in selected sample | 3 | 1 |
| Definitive application identification | Not established | Not established |
| Independent malware confirmation | Not supported | Not supported |

Within the selected laboratory sample, JA4 provided more consistent correlation across the observed TLS extension ordering differences.

This finding does not establish that JA4 is universally superior to JA3 across all security monitoring scenarios.

Both fingerprinting methods provide useful contextual indicators.

## 16. SOC Threat Hunting Applications

TLS fingerprinting can support the investigation of encrypted network communications through behavioural and contextual analysis.

Potential investigative use cases include:

### 16.1 Unknown TLS Client Investigation

Identify fingerprints that differ from established application baselines.

Correlate the fingerprint with process identity, destination information and communication behaviour.

### 16.2 Malware Communication Investigation

Compare observed TLS fingerprints with relevant threat intelligence indicators.

Investigate associated network and endpoint evidence before assigning a malicious classification.

### 16.3 Related Connection Correlation

Identify multiple connections sharing similar TLS configuration characteristics.

Use destination domains, timing and process telemetry to evaluate whether the connections are related.

### 16.4 Behavioural Baseline Monitoring

Establish expected fingerprint distributions across authorised applications.

Investigate significant changes while accounting for software updates and configuration changes.

These use cases represent potential operational applications rather than implemented production detection capabilities.

## 17. Proposed Fingerprint-Based Detection Logic

A contextual TLS fingerprint investigation could evaluate the following attributes:

\- Previously unseen TLS fingerprint.

\- Destination IP reputation.

\- Destination domain reputation.

\- Process identity and executable signature.

\- Connection frequency.

\- Outbound traffic volume.

\- Repeated communication intervals.

\- Existing endpoint security alerts.

A fingerprint match or mismatch should not independently trigger a confirmed malware classification.

Multiple independent indicators should be evaluated before escalation.

The proposed logic was not implemented or regression-tested as an automated TLS fingerprint detector during this project.

The implemented automated detection engine focuses on potential TCP port-scanning behaviour using Windows Filtering Platform telemetry.

## 18. Investigation Findings and Dispositions

| Finding | Assessment |
|---|---|
| Three distinct JA3 fingerprints | Confirmed |
| One shared JA4 fingerprint | Confirmed |
| TLS extension ordering differences | Confirmed |
| Consistent extension set | Confirmed |
| GREASE exclusion from cipher count | Consistent with observed evidence |
| Extension randomisation | Plausible explanation, not independently verified |
| Shared application identity | Not established |
| Historical process attribution | Unresolved |
| Confirmed malware fingerprint | None established |
| Confirmed malicious communication | None established |

## 19. Evidence Register

| Evidence category | Description |
|---|---|
| TLS Client Hello inspection | Observed client cryptographic capabilities |
| TLS Server Hello inspection | Negotiated cryptographic parameters |
| JA3 fingerprint extraction | Three distinct fingerprint hashes |
| JA4 fingerprint extraction | Common structured fingerprint |
| Custom Wireshark columns | Side-by-side fingerprint comparison |
| JA3 fingerprint string comparison | Extension ordering investigation |
| JA3 display filter validation | One matching selected fingerprint |
| JA4 display filter validation | Three matching selected fingerprints |
| DNS-to-TLS correlation | Supporting destination context |

Specific screenshot filenames will be reconciled with the available evidence inventory before publication.

Original packet captures and unsanitised screenshots are excluded from public distribution.

## 20. Investigation Limitations

\- The fingerprint comparison involved only three selected Client Hello messages.

\- The original baseline covered approximately 42 seconds.

\- TLS fingerprints do not uniquely identify applications.

\- Different applications may use the same TLS libraries.

\- Software updates may change fingerprint characteristics.

\- Fingerprints may be deliberately manipulated or imitated.

\- Historical process attribution was incomplete.

\- Encrypted application payloads were not decrypted.

\- JA3S analysis was not performed.

\- No confirmed malware traffic sample was used for fingerprint validation.

\- No automated JA3 or JA4 detection engine was implemented.

\- Production fingerprint detection performance was not evaluated.

## 21. Recommendations

1\. Establish longer-duration TLS fingerprint baselines.

2\. Correlate fingerprints with process-level network telemetry.

3\. Combine JA3 and JA4 with destination reputation and behavioural indicators.

4\. Investigate previously unseen fingerprints within their operational context.

5\. Evaluate fingerprint changes following legitimate application updates.

6\. Introduce contextual fingerprint enrichment into future detection workflows.

7\. Evaluate server-side fingerprinting techniques in a separate authorised investigation.

8\. Avoid relying exclusively on fingerprint matches for incident classification.

9\. Maintain privacy-aware handling of TLS handshake metadata.

## 22. Conclusion

The TLS fingerprinting investigation successfully demonstrated the extraction, comparison and interpretation of JA3 and JA4 fingerprints using Wireshark.

Three selected Client Hello messages produced three distinct JA3 fingerprints while sharing a common JA4 fingerprint.

Comparative analysis identified TLS extension ordering differences as the relevant source of observed JA3 variation.

The investigation demonstrated the usefulness of JA4 normalisation for correlating similar TLS client configurations within the selected sample.

Fingerprint evidence was interpreted alongside TLS handshake metadata and destination information without assigning unsupported application identities or malicious classifications.

JA3 fingerprint extraction: PASS.

JA4 fingerprint extraction: PASS.

Fingerprint display filter validation: PASS.

TLS extension ordering comparison: PASS.

Confirmed malicious activity: None established within investigation scope.

\---

Independent Cybersecurity Portfolio Project | November 2026


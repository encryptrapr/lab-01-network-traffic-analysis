# Network Traffic Analysis & Data Protection Assessment

*Jetzabel Guerra Cruhigger*  
Network traffic analysis, Lab 01 · December 2026

I sent the same harmless value to `example.org` over HTTP and HTTPS. This line appeared in frame 14 of my Wi-Fi capture.

```http
GET /?case=LAB01 HTTP/1.1
```

Wireshark found one literal match in 170 packets. When I narrowed the search to the connection that negotiated TLS 1.3, the count dropped to zero.

[Technical report](Lab01_Public_Technical_Report.pdf) · [Executive summary](Lab01_Executive_Summary.pdf) · [Findings and recommendations](Lab01_Findings_and_Recommendations.pdf)

[HTTP evidence](evidence/E14B_HTTP_Match.png) · [HTTPS evidence](evidence/E15B_HTTPS_Search.png) · [Lessons learned](Lessons_Learned.md)

## Following the two connections

I practiced on separate samples before running this comparison. I captured the traffic on my own computer and used AI assistance for filters, interpretation and documentation. The most useful check was tracing the Client Hello back to the TCP handshake. That let me separate two requests to the same host.

| Stage | Frames | What I observed |
| --- | --- | --- |
| DNS | 7 and 9 | The resolver returned two IPv4 addresses over IPv6 in 2.6674 ms. The first TTL was 151 seconds. |
| HTTP | 14 | TCP stream 2 exposed the request path on port 80. |
| TCP | 131–133 | The setup took 34.0802 ms. Stream 8 connected client port 63424 to port 443. |
| TLS | 134 and 136 | The client offered TLS 1.3 and 1.2. The server selected TLS 1.3, `TLS_AES_256_GCM_SHA384` and X25519. |
| Protected traffic | 140 | I could still read the ports, time and length. Seven frames in the stream matched outer type 23. |

### Checking the search

| Wireshark display filter | Matches | Evidence |
| --- | ---: | --- |
| `frame contains "case=LAB01"` | 1 | E14B |
| `tcp.stream == 8 && frame contains "case=LAB01"` | 0 | E15B |

The HTTP match confirmed that the search could find the marker in plain text. A per-frame search can miss a string split across packets. TLS outer type 23 can carry encrypted handshake messages, so the seven matching frames cannot identify a specific request. I would check authorized server logs to confirm what arrived.

## What I would change in an application

Require HTTPS before accepting sensitive input. Keep secrets out of URLs and test logging behavior with a synthetic marker. For an incident investigation, correlate endpoint and server events before drawing conclusions about content or attribution.

## Reproducing the test

*Windows · Wireshark · PowerShell · curl*

Use an authorized device, an approved test destination and synthetic data. Start Wireshark on the active interface with this capture filter.

```text
udp port 53 or tcp port 80 or tcp port 443
```

Run the following example in PowerShell, then stop capture.

```powershell
nslookup example.org
curl.exe --http1.1 "http://example.org/?case=LAB01"
curl.exe --http1.1 "https://example.org/?case=LAB01"
```

Find the relevant Client Hello with `tls.handshake.type == 1`. Check the server name and read the stream index under TCP. Frame numbers, ports and stream indexes can change. Replace 8 with the TCP index from the new capture. Apply each display filter separately.

```text
dns.qry.name == "example.org"
http.request
tcp.stream == 8 && tls.handshake
tcp.stream == 8 && tls.record.opaque_type == 23
frame contains "case=LAB01"
tcp.stream == 8 && frame contains "case=LAB01"
```

## Evidence handling

The two PNGs show the filtered views with network identifiers masked. Connection details are transcribed from my Wireshark views. The original packet capture is excluded.

# Lessons from the capture

*Jetzabel Guerra Cruhigger · Lab 01*

## Start with the capture filter

I initially joined the HTTP and HTTPS port conditions with AND. That excluded the ordinary web connections I wanted to compare. Using OR let me capture both conversations and DNS traffic. A display filter can narrow the packets already recorded, but it cannot recover traffic excluded at capture time.

## Follow the connection before interpreting a packet

The strongest check was to find the Client Hello for `example.org`, confirm port 443 and follow the TCP stream back to the SYN. This separated the HTTPS exchange in stream 8 from the HTTP request in stream 2. I would repeat that check on every new trace because Wireshark assigns stream numbers within a capture.

## Choose the interval that answers the question

The final ACK arrived 121.9 microseconds after the SYN-ACK. Measuring from the initial SYN instead gave 34.0802 milliseconds. Both values describe the same handshake, but only the second covers all three steps at the capture point.

## Explain a zero count carefully

The HTTP match gave me a positive control for the literal search. In the HTTPS stream, the visible handshake established TLS 1.3. The empty search result tells me what the filter could find. To verify what arrived at the application, I would repeat the experiment with a unique marker for each request and compare the trace with logs on a server I control.

[Return to the project](README.md)

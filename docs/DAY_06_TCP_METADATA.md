# Day 6: TCP Flags and Packet Metadata

## Objective

Extend packet parsing so the firewall can observe TCP control flags and packet length metadata before stateful connection tracking is introduced.

## TCP flags supported

- SYN
- ACK
- FIN
- RST
- PSH
- URG
- ECE
- CWR

## Why TCP flags matter

TCP connection tracking depends on understanding packet state transitions.

A normal connection begins with:

SYN -> SYN-ACK -> ACK

After this handshake, the connection can be considered established.

FIN is used for graceful connection termination.

RST immediately resets a connection.

## Packet metadata added

Each supported packet can now record:

- TCP control flags
- Packet length
- Source and destination addresses
- Source and destination ports
- Protocol
- Payload
- Timestamp
- Five-tuple flow identifier

## Logging improvements

Structured firewall events now include:

- tcp_flags
- packet_length

This prepares event logs for future stateful flow analysis.

## Current limitation

The firewall can observe TCP flags but does not yet maintain a connection table or validate TCP state transitions.

Those capabilities will be introduced during the stateful connection-tracking phase.

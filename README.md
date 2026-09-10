# Stateful-Firewall-Project
This is a project using python to make a security engineering project which will start as a packet filtering simulation and upgrade into a connection tracking, deep packet inspection, and WAF style HTTP security rules. 
## Week 1 Build Status

The first development phase establishes the packet-processing and stateless firewall foundation.

### Implemented

- Validated IPv4 packet model
- TCP, UDP, and ICMP support
- Source and destination IP/port analysis
- TCP flag extraction including SYN, ACK, FIN, and RST
- CIDR-based configurable firewall rules
- First-match-wins policy evaluation
- Default-deny enforcement
- Repeatable simulated network traffic
- Scapy-based offline PCAP replay
- Structured JSON Lines security logging
- Automated pytest coverage
- GitHub Actions CI across multiple Python versions

### Current Architecture

Traffic Simulator / PCAP
          |
          v
     Scapy Parser
          |
          v
      Packet Model
          |
          v
    Firewall Rules
          |
          v
     ALLOW / BLOCK
          |
          v
 Structured JSON Logs

### Next Phase: Stateful Inspection

The next development phase adds five-tuple flow tracking and TCP connection-state validation.

Packet
  |
  v
Five-Tuple Flow Key
  |
  v
Connection Table
  |
  v
TCP State Machine
  |
  v
Stateful Firewall Decision

The goal is to distinguish legitimate established traffic from packets that do not belong to a valid connection.

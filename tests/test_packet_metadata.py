import pytest
from scapy.all import IP, TCP, Raw

from firewall_engine.models import Packet
from firewall_engine.pcap import convert_scapy_packet, parse_tcp_flags


def test_parse_syn_flag() -> None:
    assert parse_tcp_flags("S") == ("SYN",)


def test_parse_syn_ack_flags() -> None:
    assert parse_tcp_flags("SA") == ("SYN", "ACK")


def test_parse_fin_ack_flags() -> None:
    assert parse_tcp_flags("FA") == ("FIN", "ACK")


def test_parse_rst_flag() -> None:
    assert parse_tcp_flags("R") == ("RST",)


def test_packet_accepts_tcp_flags() -> None:
    packet = Packet(
        src_ip="192.168.1.25",
        dst_ip="10.0.0.10",
        src_port=51500,
        dst_port=443,
        protocol="TCP",
        tcp_flags=("syn", "ack"),
        packet_length=60,
    )

    assert packet.tcp_flags == ("SYN", "ACK")
    assert packet.packet_length == 60


def test_non_tcp_packet_rejects_tcp_flags() -> None:
    with pytest.raises(ValueError):
        Packet(
            src_ip="192.168.1.25",
            dst_ip="10.0.0.53",
            src_port=53000,
            dst_port=53,
            protocol="UDP",
            tcp_flags=("ACK",),
        )


def test_negative_packet_length_rejected() -> None:
    with pytest.raises(ValueError):
        Packet(
            src_ip="192.168.1.25",
            dst_ip="10.0.0.10",
            src_port=51500,
            dst_port=443,
            protocol="TCP",
            packet_length=-1,
        )


def test_scapy_tcp_packet_preserves_flags_and_length() -> None:
    captured_packet = (
        IP(src="192.168.1.25", dst="10.0.0.10")
        / TCP(sport=51500, dport=443, flags="S")
        / Raw(load=b"test")
    )

    packet = convert_scapy_packet(captured_packet)

    assert packet is not None
    assert packet.tcp_flags == ("SYN",)
    assert packet.packet_length == len(bytes(captured_packet))

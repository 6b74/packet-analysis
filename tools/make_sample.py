"""Generate tools/sample/sample.pcap: synthetic traffic that exercises the index filters.

Run: python3 tools/make_sample.py
Requires: scapy (pip install scapy)
"""
import os
from scapy.all import (Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, ARP, Raw,
                       wrpcap, fragment)

OUT = os.path.join(os.path.dirname(__file__), "sample", "sample.pcap")
CLIENT, SERVER, SCANNER = "10.1.1.5", "203.0.113.10", "198.51.100.7"
MAC_C, MAC_S = "00:11:22:33:44:55", "66:77:88:99:aa:bb"
pkts = []

# Full handshake, GET request, response, graceful close
pkts += [
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER, ttl=64) / TCP(sport=51000, dport=80, flags="S", seq=1000, options=[("MSS", 1460), ("WScale", 7)]),
    Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT, ttl=128) / TCP(sport=80, dport=51000, flags="SA", seq=5000, ack=1001),
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER, ttl=64) / TCP(sport=51000, dport=80, flags="A", seq=1001, ack=5001),
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER, ttl=64) / TCP(sport=51000, dport=80, flags="PA", seq=1001, ack=5001) / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n"),
    Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT, ttl=128) / TCP(sport=80, dport=51000, flags="PA", seq=5001, ack=1001) / Raw(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER, ttl=64) / TCP(sport=51000, dport=80, flags="FA", seq=1100, ack=5100),
    Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT, ttl=128) / TCP(sport=80, dport=51000, flags="FA", seq=5100, ack=1101),
]

# POST with cleartext FTP-style credential handling (FTP PASS)
pkts += [
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51100, dport=21, flags="S", seq=2000),
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51100, dport=21, flags="PA", seq=2001, ack=1) / Raw(b"PASS hunter2\r\n"),
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51101, dport=80, flags="PA", seq=3001, ack=1) / Raw(b"POST /login HTTP/1.1\r\nHost: example.test\r\n\r\nuser=a"),
]

# SYN scan from a single source across many ports; mix of RST responses
for port in range(20, 40):
    pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=SCANNER, dst=CLIENT) / TCP(sport=40000, dport=port, flags="S", seq=7000))
    pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=CLIENT, dst=SCANNER) / TCP(sport=port, dport=40000, flags="RA", seq=0, ack=7001))

# Stealth scan probes: NULL, Xmas
pkts += [
    Ether() / IP(src=SCANNER, dst=CLIENT) / TCP(sport=41000, dport=23, flags=0, seq=1),
    Ether() / IP(src=SCANNER, dst=CLIENT) / TCP(sport=41001, dport=23, flags="FPU", seq=1),
]

# DNS: normal A query, NXDOMAIN, long TXT tunnel-style query
pkts += [
    Ether() / IP(src=CLIENT, dst=SERVER) / UDP(sport=53000, dport=53) / DNS(id=1, rd=1, qd=DNSQR(qname="example.test.", qtype="A")),
    Ether() / IP(src=SERVER, dst=CLIENT) / UDP(sport=53, dport=53000) / DNS(id=2, qr=1, rcode=3, qd=DNSQR(qname="nope.example.test.", qtype="A")),
    Ether() / IP(src=CLIENT, dst=SERVER) / UDP(sport=53001, dport=53) / DNS(id=3, rd=1, qd=DNSQR(qname="aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3Qgb2YgdHVubmVsaW5n.c2.example.test.", qtype="TXT")),
]

# ICMP echo request/reply
pkts += [
    Ether() / IP(src=CLIENT, dst=SERVER) / ICMP(type=8),
    Ether() / IP(src=SERVER, dst=CLIENT) / ICMP(type=0),
]

# Fragmented datagram
frag_src = IP(src=CLIENT, dst=SERVER, flags=0) / UDP(sport=60000, dport=9999) / Raw(b"F" * 1600)
pkts += [Ether() / f for f in fragment(frag_src, fragsize=800)]

# ARP request, reply, gratuitous ARP
pkts += [
    Ether(src=MAC_C, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=CLIENT, pdst="10.1.1.1", hwsrc=MAC_C),
    Ether(src="de:ad:be:ef:00:01", dst=MAC_C) / ARP(op=2, psrc="10.1.1.1", pdst=CLIENT, hwsrc="de:ad:be:ef:00:01", hwdst=MAC_C),
    Ether(src="de:ad:be:ef:00:02", dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="10.1.1.1", pdst="10.1.1.1", hwsrc="de:ad:be:ef:00:02", hwdst="ff:ff:ff:ff:ff:ff"),
]

# Fixed-interval beacon: same destination every 60 seconds
for i in range(6):
    p = Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=52000 + i, dport=443, flags="S", seq=9000)
    p.time = 1700000000 + i * 60
    pkts.append(p)


# --- Extended coverage: each block targets one index entry ---
from scapy.layers.dhcp import DHCP, BOOTP
from scapy.layers.inet import IPerror, IPOption_RR
from scapy.layers.dns import DNSRR

# Large frame (frame.len > 1000)
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51200, dport=8080, flags="PA", seq=4001, ack=1) / Raw(b"A" * 1400))

# Retransmission: identical segment sent twice; then three duplicate ACKs from the server
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51200, dport=8080, flags="PA", seq=5401, ack=1) / Raw(b"R" * 100))
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51200, dport=8080, flags="PA", seq=5401, ack=1) / Raw(b"R" * 100))
for _ in range(3):
    pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=8080, dport=51200, flags="A", seq=1, ack=5401))

# Zero window advertised by the server
pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=8080, dport=51200, flags="A", seq=1, ack=5501, window=0))

# Overlapping TCP segments carrying different bytes
pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=8081, dport=51201, flags="PA", seq=8000, ack=1) / Raw(b"AAAA"))
pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=8081, dport=51201, flags="PA", seq=8002, ack=1) / Raw(b"BBBB"))

# Low TTL probe and packet with an IP record-route option
pkts.append(Ether() / IP(src=SCANNER, dst=SERVER, ttl=3) / ICMP(type=8))
pkts.append(Ether() / IP(src=CLIENT, dst=SERVER, options=[IPOption_RR(pointer=4, routers=["10.1.1.1"])]) / ICMP(type=8))

# ICMP destination unreachable quoting the original UDP probe
pkts.append(Ether() / IP(src=SERVER, dst=CLIENT) / ICMP(type=3, code=3) / IPerror(src=CLIENT, dst=SERVER) / UDP(sport=53002, dport=53))

# DNS response carrying an answer
pkts.append(Ether() / IP(src=SERVER, dst=CLIENT) / UDP(sport=53, dport=53001) / DNS(id=3, qr=1, rd=1, ra=1, qd=DNSQR(qname="example.test.", qtype="A"), an=DNSRR(rrname="example.test.", type="A", rdata="192.0.2.1")))

# DHCP discover, offer (rogue second server), and ACK
pkts.append(Ether(src=MAC_C, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) / BOOTP(chaddr=bytes.fromhex("001122334455"), xid=0x1234) / DHCP(options=[("message-type", "discover"), "end"]))
pkts.append(Ether(src="de:ad:be:ef:00:03", dst="ff:ff:ff:ff:ff:ff") / IP(src="10.1.1.250", dst="255.255.255.255") / UDP(sport=67, dport=68) / BOOTP(op=2, yiaddr="10.1.1.50", chaddr=bytes.fromhex("001122334455"), xid=0x1234) / DHCP(options=[("message-type", "offer"), ("server_id", "10.1.1.250"), "end"]))
pkts.append(Ether(src="de:ad:be:ef:00:04", dst="ff:ff:ff:ff:ff:ff") / IP(src="10.1.1.1", dst="255.255.255.255") / UDP(sport=67, dport=68) / BOOTP(op=2, yiaddr="10.1.1.50", chaddr=bytes.fromhex("001122334455"), xid=0x1234) / DHCP(options=[("message-type", "ack"), ("server_id", "10.1.1.1"), "end"]))

# HTTP Basic authentication and a command-line string in the body
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51300, dport=80, flags="PA", seq=6001, ack=1) / Raw(b"GET /admin HTTP/1.1\r\nHost: example.test\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"))
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51301, dport=80, flags="PA", seq=6101, ack=1) / Raw(b"POST /run HTTP/1.1\r\nHost: example.test\r\n\r\ncmd.exe /c powershell -nop"))

# TLS 1.2-style ClientHello with SNI, a Certificate handshake, and a fatal alert
def tls_record(content_type, payload):
    return bytes([content_type, 3, 1]) + len(payload).to_bytes(2, "big") + payload
sni = b"example.test"
sni_entry = b"\x00" + len(sni).to_bytes(2, "big") + sni
sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
extensions = len(ext).to_bytes(2, "big") + ext
body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + extensions
hello = b"\x01" + len(body).to_bytes(3, "big") + body
cert = b"\x0b" + (3).to_bytes(3, "big") + b"\x00\x00\x00"
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51400, dport=443, flags="PA", seq=7001, ack=1) / Raw(tls_record(0x16, hello)))
pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=443, dport=51400, flags="PA", seq=1, ack=7001 + len(tls_record(0x16, hello))) / Raw(tls_record(0x16, cert)))
pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=443, dport=51400, flags="PA", seq=100, ack=7001) / Raw(tls_record(0x15, b"\x02\x30")))

# ClientHello offering Encrypted Client Hello (extension 0xfe0d, outer type) and no SNI
ech_body = b"\x00" + b"\x00\x01\x00\x01" + b"\x07" + b"\x00\x00" + b"\x00\x04" + b"ECH!"
ech_ext = b"\xfe\x0d" + len(ech_body).to_bytes(2, "big") + ech_body
ech_exts = len(ech_ext).to_bytes(2, "big") + ech_ext
ech_hello_body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + ech_exts
ech_hello = b"\x01" + len(ech_hello_body).to_bytes(3, "big") + ech_hello_body
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51401, dport=443, flags="PA", seq=1, ack=1) / Raw(tls_record(0x16, ech_hello)))

# ICMP administratively prohibited (firewall block) and fragmentation needed
pkts.append(Ether() / IP(src="10.1.1.254", dst=CLIENT) / ICMP(type=3, code=13) / IPerror(src=CLIENT, dst=SERVER) / TCP(sport=51950, dport=3389, flags="S"))
pkts.append(Ether() / IP(src="10.1.1.254", dst=CLIENT) / ICMP(type=3, code=4, nexthopmtu=1400) / IPerror(src=CLIENT, dst=SERVER, flags="DF") / TCP(sport=51951, dport=443, flags="PA"))

# --- BPF coverage and negative controls ---
from scapy.layers.l2 import Dot1Q

def tcp_pkt(sport, dport, tflags, payload=b"", **ipkw):
    return Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER, **ipkw) / TCP(sport=sport, dport=dport, flags=tflags, seq=100, ack=1 if "A" in str(tflags) else 0) / Raw(payload)

pkts += [
    tcp_pkt(51500, 4445, "S"),                                  # portrange
    Ether() / IP(src=CLIENT, dst=SERVER, proto=47) / Raw(b"\x00\x00\x08\x00"),  # GRE
    Ether() / IP(src="192.168.1.20", dst="192.168.1.1") / UDP(sport=5000, dport=5001),  # 192.168/16
    tcp_pkt(51501, 443, "SEC"),                                 # ECN-setup SYN (0xc2)
    tcp_pkt(51502, 22, "F"),                                    # FIN only (negative control for Xmas)
    tcp_pkt(51503, 22, "SF"),                                   # SYN+FIN
    tcp_pkt(51504, 443, "PA", b"x", flags="DF", tos=0x10, id=0),  # DF, ToS, IP ID 0
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51505, dport=80, flags="PAU", urgptr=1) / Raw(b"!"),
    Ether() / IP(src=CLIENT, dst=SERVER) / UDP(sport=5002, dport=5003, len=6) / Raw(b""),  # malformed UDP length
    Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=2222, dport=51506, flags="PA", seq=1, ack=1) / Raw(b"SSH-2.0-OpenSSH_9.6\r\n"),
    # SMB on 445 with the 4-byte NetBIOS session header in front of the magic
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst="10.1.1.20") / TCP(sport=51507, dport=445, flags="PA", seq=1, ack=1) / Raw(b"\x00\x00\x00\x40\xffSMB\x72" + bytes(59)),
    Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst="10.1.1.20") / TCP(sport=51508, dport=445, flags="PA", seq=1, ack=1) / Raw(b"\x00\x00\x00\x40\xfeSMB" + bytes(60)),
    # LLMNR query and a response from an unexpected host, NBNS query
    Ether() / IP(src=CLIENT, dst="224.0.0.252") / UDP(sport=50000, dport=5355) / DNS(id=7, qd=DNSQR(qname="fileshar.")),
    Ether() / IP(src="10.1.1.66", dst=CLIENT) / UDP(sport=5355, dport=50000) / DNS(id=7, qr=1, qd=DNSQR(qname="fileshar."), an=DNSRR(rrname="fileshar.", rdata="10.1.1.66")),
    Ether() / IP(src=CLIENT, dst="10.1.1.255") / UDP(sport=137, dport=137) / Raw(bytes(50)),
    Ether() / IP(src=CLIENT, dst=SERVER) / ICMP(type=8) / Raw(b"T" * 300),  # oversized echo
    Ether() / IP(src="10.1.1.1", dst=CLIENT) / ICMP(type=11) / IPerror(src=CLIENT, dst=SERVER, ttl=1) / UDP(sport=33434, dport=33435),
    tcp_pkt(51509, 88, "PA", bytes(900)),                        # Kerberos-sized
    tcp_pkt(51510, 389, "PA", b"0"),                             # LDAP
    tcp_pkt(51511, 3389, "S"),
    tcp_pkt(51512, 5985, "S"),
    # 802.1Q tagged SYN on VLAN 100
    Ether(src=MAC_C, dst=MAC_S) / Dot1Q(vlan=100) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51513, dport=80, flags="S"),
]

# --- Data segments, DNS over TCP, IPv6 ---
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop, ICMPv6EchoRequest, ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA

# Bulk transfer segment: ACK only, full payload, no PSH
pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=8090, dport=51600, flags="A", seq=1, ack=1) / Raw(b"D" * 1400))
# Pure ACK padded to the Ethernet minimum, which must not count as payload
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51600, dport=8090, flags="A", seq=1, ack=1401) / Raw(b"\x00" * 6))
pkts[-1][IP].len = 40

# DNS over TCP: 2-byte length prefix, then the DNS message (AXFR query, then response)
q = bytes(DNS(id=0x4242, rd=0, qd=DNSQR(qname="example.test.", qtype=252)))
r = bytes(DNS(id=0x4242, qr=1, aa=1, qd=DNSQR(qname="example.test.", qtype=252), an=DNSRR(rrname="example.test.", type="A", rdata="192.0.2.1")))
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=51700, dport=53, flags="PA", seq=1, ack=1) / Raw(len(q).to_bytes(2, "big") + q))
pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=53, dport=51700, flags="PA", seq=1, ack=1 + 2 + len(q)) / Raw(len(r).to_bytes(2, "big") + r))

# IPv6: direct SYN, SYN behind a hop-by-hop header, echo, RA, NS, NA, low hop limit
V6C, V6S = "2001:db8::5", "2001:db8::10"
pkts += [
    Ether(src=MAC_C, dst=MAC_S) / IPv6(src=V6C, dst=V6S, hlim=64) / TCP(sport=51800, dport=443, flags="S"),
    Ether(src=MAC_C, dst=MAC_S) / IPv6(src=V6C, dst=V6S) / IPv6ExtHdrHopByHop() / TCP(sport=51801, dport=443, flags="S"),
    Ether(src=MAC_C, dst=MAC_S) / IPv6(src=V6C, dst=V6S, hlim=3) / ICMPv6EchoRequest(),
    Ether(src="de:ad:be:ef:00:06", dst="33:33:00:00:00:01") / IPv6(src="fe80::bad", dst="ff02::1", hlim=255) / ICMPv6ND_RA(),
    Ether(src=MAC_C, dst="33:33:ff:00:00:01") / IPv6(src="fe80::5", dst="ff02::1:ff00:1", hlim=255) / ICMPv6ND_NS(tgt="fe80::1"),
    Ether(src="de:ad:be:ef:00:07", dst=MAC_C) / IPv6(src="fe80::1", dst="fe80::5", hlim=255) / ICMPv6ND_NA(tgt="fe80::1", R=1, S=1, O=1),
]

# Overlap: a split HTTP request on port 80 so Wireshark reassembles it. One overlapping
# retransmit repeats the same bytes (benign); one overlaps with different bytes (evasion).
def ov(sport, seq, data):
    return Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=80, flags="PA", seq=seq, ack=1) / Raw(data)
def ov_open(sport):
    return [Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=80, flags="S", seq=999),
            Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=80, dport=sport, flags="SA", seq=0, ack=1000)]
# Stream A: benign. The second segment repeats bytes 1004-1007 exactly, then extends.
pkts += ov_open(51900) + [ov(51900, 1000, b"GET /ind"), ov(51900, 1004, b"/index.html HTTP/1.1\r\n"), ov(51900, 1027, b"Host: x\r\n\r\n")]
# Stream B: evasion. The second segment rewrites bytes 1004-1007 with different data.
pkts += ov_open(51901) + [ov(51901, 1000, b"GET /ind"), ov(51901, 1004, b"/evil HTTP/1.1\r\n"), ov(51901, 1020, b"Host: x\r\n\r\n")]
# UDP on 443 that is not QUIC
pkts.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / UDP(sport=52000, dport=443) / Raw(b"\x00" * 24))

# --- Wire-level anomalies ---
# Full Christmas tree (all six classic flags, 0x03f) and the same with ECE+CWR (0x0ff)
pkts.append(Ether() / IP(src=SCANNER, dst=CLIENT) / TCP(sport=41100, dport=80, flags="FSRPAU", seq=1, ack=1))
pkts.append(Ether() / IP(src=SCANNER, dst=CLIENT) / TCP(sport=41101, dport=80, flags="FSRPAUEC", seq=1, ack=1))
# Land: source equals destination, same port
pkts.append(Ether() / IP(src=CLIENT, dst=CLIENT) / TCP(sport=139, dport=139, flags="S"))
# Benign loopback, which a bare ip.src == ip.dst also matches
pkts.append(Ether() / IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=40500, dport=8080, flags="S"))
# Fragmented ICMP echo (oversized payload split across fragments)
pkts += [Ether() / f for f in fragment(IP(src=SCANNER, dst=CLIENT) / ICMP(type=8) / Raw(b"P" * 2000), fragsize=1000)]
# Unsolicited, oversized ANY answer to a victim that never asked (reflection)
big = DNS(id=0x7777, qr=1, aa=1, rd=1, ra=1, qd=DNSQR(qname="amp.example.test.", qtype=255),
          an=[DNSRR(rrname="amp.example.test.", type="TXT", rdata="A" * 200) for _ in range(4)])
pkts.append(Ether() / IP(src="198.51.100.53", dst=CLIENT) / UDP(sport=53, dport=33333) / big)
# Large but solicited EDNS0-style answer: query then matching response (benign)
pkts.append(Ether() / IP(src=CLIENT, dst=SERVER) / UDP(sport=53500, dport=53) / DNS(id=0x5151, rd=1, qd=DNSQR(qname="signed.example.test.", qtype="DNSKEY")))
pkts.append(Ether() / IP(src=SERVER, dst=CLIENT) / UDP(sport=53, dport=53500) / DNS(id=0x5151, qr=1, rd=1, ra=1, qd=DNSQR(qname="signed.example.test.", qtype="DNSKEY"),
          an=[DNSRR(rrname="signed.example.test.", type="TXT", rdata="K" * 200) for _ in range(4)]))
# SMB2 SESSION_SETUP response with STATUS_LOGON_FAILURE (0xc000006d)
smb2_hdr = (b"\xfeSMB" + (64).to_bytes(2, "little") + (1).to_bytes(2, "little") + (0xc000006d).to_bytes(4, "little")
            + (1).to_bytes(2, "little") + (1).to_bytes(2, "little") + (1).to_bytes(4, "little") + bytes(4)
            + (2).to_bytes(8, "little") + bytes(4) + bytes(4) + (0x1000).to_bytes(8, "little") + bytes(16))
smb2_body = (9).to_bytes(2, "little") + bytes(2) + (0).to_bytes(2, "little") + (0).to_bytes(2, "little") + b"\x00"
smb2 = smb2_hdr + smb2_body
pkts.append(Ether(src=MAC_S, dst=MAC_C) / IP(src="10.1.1.20", dst=CLIENT) / TCP(sport=445, dport=51952, flags="PA", seq=1, ack=1) / Raw(len(smb2).to_bytes(4, "big") + smb2))

# Fixed clock, so every run writes the same capture: one packet a millisecond, just before the beacons.
for i, p in enumerate(pkts):
    if not 1700000000 <= p.time <= 1700000300:
        p.time = 1699999900 + i / 1000

os.makedirs(os.path.dirname(OUT), exist_ok=True)
wrpcap(OUT, pkts)
print(f"wrote {len(pkts)} packets to {OUT}")

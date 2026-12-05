#!/usr/bin/env python3
"""
vpn_protocol_scanner.py

Scans a host for common VPN protocol endpoints and attempts to identify
the protocol via TCP banner matching.

Usage:
    python3 vpn_protocol_scanner.py <host> [--timeout SECONDS] [--ports PORTS]

Examples:
    python3 vpn_protocol_scanner.py example.com
    python3 vpn_protocol_scanner.py 192.168.1.1 --timeout 3
"""

import argparse
import re
import socket
import sys
import time

# ── Protocol definitions ──────────────────────────────────────────────────
PROTOCOLS = [
    {
        "name": "OpenVPN",
        "ports": [1194],
        "transport": "tcp",          # also UDP; we test TCP banner
        "banner_patterns": [
            rb"BEGIN OPENVPN",
            rb"OpenVPN (\d+\.\d+\.\d+)",
        ],
    },
    {
        "name": "PPTP",
        "ports": [1723],
        "transport": "tcp",
        "banner_patterns": [rb"Microsoft VPN"],
    },
    {
        "name": "SSTP",
        "ports": [443],
        "transport": "tcp",
        "banner_patterns": [rb"SSTP"],
    },
    {
        "name": "FortiClient VPN",
        "ports": [443],
        "transport": "tcp",
        "banner_patterns": [rb"FortiClient"],
    },
    {
        "name": "Cisco AnyConnect",
        "ports": [443],
        "transport": "tcp",
        "banner_patterns": [rb"AnyConnect"],
    },
    {
        "name": "OpenVPN UDP",
        "ports": [1194],
        "transport": "udp",
        "banner_patterns": [],          # detection only via open-port
    },
    {
        "name": "WireGuard",
        "ports": [51820],
        "transport": "udp",
        "banner_patterns": [],          # detection only via open-port
    },
    {
        "name": "L2TP/IPsec",
        "ports": [1701],
        "transport": "udp",
        "banner_patterns": [],
    },
    {
        "name": "IPsec/IKEv2",
        "ports": [500, 4500],
        "transport": "udp",
        "banner_patterns": [],
    },
    {
        "name": "WebSocket",
        "ports": [80, 443, 8080, 8443, 8000],
        "transport": "tcp",
        "banner_patterns": [],
        "handshake_template": b"GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        "response_patterns": [rb"101 Switching Protocols", rb"Upgrade: websocket"],
    },
    {
        "name": "HTTP/2",
        "ports": [443, 80, 8080, 8443],
        "transport": "tcp",
        "banner_patterns": [],
        "handshake_template": b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        "response_patterns": [rb"SM\r\n", rb"SETTINGS"],
    },
    {
        "name": "gRPC",
        "ports": [443, 80, 8080, 8443],
        "transport": "tcp",
        "banner_patterns": [],
        "handshake_template": b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        "response_patterns": [rb"grpc-status", rb"grpc-message"],
    },
    {
        "name": "mKCP",
        "ports": [443, 80, 8080, 8443],
        "transport": "udp",
        "banner_patterns": [],
        # mKCP handshake: type 0x01 (handshake), followed by relay key & session number;
        # without config we just probe the port as UDP‑friendly
    },
    {
        "name": "QUIC",
        "ports": [443, 80, 8080, 8443],
        "transport": "udp",
        "banner_patterns": [],
        # QUIC Client Hello: long packet with version negotiation; we note port as QUIC‑capable
    },
]

# ── Helpers ───────────────────────────────────────────────────────────────

def recv_banner(sock, timeout=2.0):
    """Try to read a banner from a connected socket."""
    try:
        sock.settimeout(timeout)
        data = sock.recv(4096)
        return data
    except (socket.timeout, ConnectionError, OSError):
        return None


def identify_protocol_from_banner(banner):
    """Try to match a banner against all known protocol patterns."""
    if not banner:
        return None
    for proto in PROTOCOLS:
        for pattern in proto["banner_patterns"]:
            if re.search(pattern, banner):
                return proto["name"]
    return None


def is_port_open_tcp(host, port, timeout=2.0, send_data=None):
    """Attempt a TCP connect, optionally send data, then read response."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if send_data:
            sock.sendall(send_data)
        # Try reading a banner/response
        banner = recv_banner(sock, timeout=min(timeout, 1.0))
        sock.close()
        return True, banner
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False, None


def is_port_open_udp(host, port, timeout=2.0):
    """Attempt a UDP probe; return (send_ok, any_data_received)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        # Send a tiny probe packet
        sock.sendto(b"\x00\x00\x00\x00", (host, port))
        try:
            data, _ = sock.recvfrom(4096)
            sock.close()
            return True, data
        except socket.timeout:
            sock.close()
            return True, None   # port does not actively reject (may be open/filtered)
    except (socket.timeout, OSError) as e:
        return False, None


# ── Main scanner ──────────────────────────────────────────────────────────

def scan_host(host, timeout=2.0, ports_specified=None):
    results = []

    # Build a list of (protocol_def, port) to test
    tests = []
    if ports_specified:
        # User specified custom ports: test each with generic "Custom" protocol
        for port in ports_specified:
            tests.append(({
                "name": f"Custom (port {port})",
                "ports": [port],
                "transport": "tcp",
                "banner_patterns": [],
            }, port))
    else:
        # Default protocol list
        for proto in PROTOCOLS:
            for port in proto["ports"]:
                tests.append((proto, port))

    # Remove duplicates while preserving order
    seen = set()
    unique_tests = []
    for proto, port in tests:
        key = (proto["name"], port)
        if key not in seen:
            seen.add(key)
            unique_tests.append((proto, port))

    for proto, port in unique_tests:
        transport = proto["transport"]
        banner_patterns = proto["banner_patterns"]
        result = {"protocol": proto["name"], "port": port, "transport": transport, "status": "closed"}

        if transport == "tcp":
            # Some protocols (WebSocket, HTTP/2, gRPC) require sending a handshake
            # before we can read a meaningful response.
            if proto.get("handshake_template"):
                handshake = proto["handshake_template"].replace(
                    b"{host}", host.encode(errors="replace")
                )
                open_flag, response = is_port_open_tcp(
                    host, port, timeout=timeout, send_data=handshake
                )
                if open_flag:
                    result["status"] = "open"
                    # Check response for protocol-specific patterns
                    identified = False
                    for pattern in proto.get("response_patterns", []):
                        if pattern and re.search(pattern, response or b""):
                            result["identified"] = proto["name"]
                            identified = True
                            break
                    if not identified:
                        result["status"] = "open (handshake sent)"
                        result["banner"] = response.decode(errors="replace") if response else None
                else:
                    result["status"] = "closed"
            else:
                open_flag, banner = is_port_open_tcp(host, port, timeout=timeout)
                if open_flag:
                    result["status"] = "open"
                    # Try to identify protocol via banner patterns
                    identified = False
                    # First try protocol-specific patterns
                    for pattern in banner_patterns:
                        if pattern and re.search(pattern, banner or b""):
                            # Extract version if pattern includes capture group
                            m = re.search(rb"OpenVPN (\d+\.\d+\.\d+)", banner or b"")
                            if m:
                                result["identified"] = m.group(1).decode()
                            else:
                                result["identified"] = proto["name"]
                            identified = True
                            break
                    # If no specific pattern matched, try all known patterns
                    if not identified:
                        matched = identify_protocol_from_banner(banner)
                        if matched:
                            result["identified"] = matched
                            identified = True
                    if not identified:
                        # No pattern matched; still report open
                        result["status"] = "open (banner captured)"
                        result["banner"] = banner.decode(errors="replace") if banner else None
                else:
                    result["status"] = "closed"
        elif transport == "udp":
            send_ok, data = is_port_open_udp(host, port, timeout=timeout)
            if send_ok and data is not None:
                result["status"] = "open (UDP)"
                result["banner"] = data.decode(errors="replace")[:100]
            elif send_ok:
                result["status"] = "no response (UDP)"
            else:
                result["status"] = "closed"

        results.append(result)

    return results


# ── CLI ───────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Scan a host for common VPN protocol endpoints."
    )
    parser.add_argument("host", help="Target hostname or IP address")
    parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="Connection timeout in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--ports",
        type=int,
        nargs="*",
        help="Optional list of specific ports to scan (overrides default list)",
    )
    args = parser.parse_args()

    host = args.host
    print(f"Scanning host: {host}\n")
    try:
        results = scan_host(host, timeout=args.timeout, ports_specified=args.ports)
    except KeyboardInterrupt:
        print("\nScan interrupted.")
        sys.exit(1)
    except Exception as e:
        print(f"Error during scan: {e}")
        sys.exit(1)

    # Format output
    print("-" * 60)
    for r in results:
        status = r["status"]
        identified = ""
        if r.get("identified"):
            identified = f" ({r['identified']})"
        elif r.get("banner"):
            # Show first line of banner (handle both str and bytes)
            banner_val = r["banner"]
            if isinstance(banner_val, bytes):
                banner_str = banner_val.decode(errors="replace")
            else:
                banner_str = banner_val
            banner_line = banner_str.split("\n")[0][:40]
            identified = f" (banner: {banner_line})"
        print(f"  {r['protocol']:20s} Port {r['port']:5d}/{r['transport']:3s}: {status}{identified}")
    print("-" * 60)


if __name__ == "__main__":
    main()

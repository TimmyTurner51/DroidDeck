"""Check a Java direct bubble and its first IPv6 datagram against Scapy on loopback."""
import ipaddress
import os
from pathlib import Path
import secrets
import socket
import subprocess
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6


def mapped(port):
    return str(ipaddress.IPv6Address(bytes.fromhex('20010000c00002010000') +
                                    (65535-port).to_bytes(2, 'big') + bytes.fromhex('39cc9bfe')))


def main():
    root = Path(__file__).resolve().parent
    cp = str(root / 'classes') + os.pathsep + str(root / '*')
    loop = '127.0.0.1'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((loop, 0))
        sock.settimeout(5)
        peer = subprocess.Popen(['java', '-cp', cp, 'org.droiddeck.peer.PeerCheck',
                                 'connect', loop, loop, 'direct'],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            status, port = peer.stdout.readline().split()
            if status != b'BOUND':
                raise RuntimeError('Bind failed')
            sock.connect((loop, int(port)))
            peer.stdin.write(f'{sock.getsockname()[1]}\n{secrets.token_hex(32)}\n'.encode())
            peer.stdin.flush()
            src, dst = mapped(42002), mapped(42001)
            if sock.recv(2048) != bytes(IPv6(src=src, dst=dst, nh=59, hlim=64)):
                raise RuntimeError('Unexpected direct bubble')
            sock.send(bytes(IPv6(src=dst, dst=src, nh=59, hlim=64)))
            data = sock.recv(2048)
            frame = IPv6(data)
            expected = IPv6(src=src, dst=dst, hlim=64) / UDP(sport=52002, dport=52001) / bytes(frame[UDP].payload)
            if not 48 < len(data) <= 1280 or data != bytes(expected):
                raise RuntimeError('IPv6 or UDP frame mismatch')
            print('Direct bubble and IPv6/UDP lengths, addresses, ports and checksum verified')
        finally:
            peer.terminate()
            peer.wait(timeout=5)


if __name__ == '__main__':
    main()

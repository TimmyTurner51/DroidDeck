"""One hardware interoperability check. Uses an existing, reservation-aware droiddeckctl."""
from pathlib import Path
import argparse
import base64
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time

from scapy.layers.ipsec import ESP, SecurityAssociation
from scapy.layers.inet import IP, UDP

LAB = "org.droiddeck.lab.ipsec28"
ROOT = Path(__file__).resolve().parent


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def exchange(ctl, address):
    # No raw sockets. Scapy encodes/decodes ESP records for this one UDP flow.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        app, local, outer = secrets.SystemRandom().sample(range(49152, 65000), 3)
        sock.connect((address, outer))
        pc, pcport = sock.getsockname()
        require(ipaddress.ip_address(pc) in ipaddress.ip_network(address + "/24", strict=False),
                "Use devices on the same private IPv4 /24")
        spis = secrets.SystemRandom().sample(range(1000000, 2000000000), 6)
        fields = [address, pc, app, local, outer, pcport]
        generations = []
        for pair in (spis[:2], spis[2:4], spis[4:]):
            keys = [secrets.token_bytes(20) for _ in pair]
            generations.append([SecurityAssociation(ESP, spi=spi, crypt_algo="AES-GCM", crypt_key=key)
                                for spi, key in zip(pair, keys)])
            fields.extend([*pair, *(base64.b64encode(key).decode() for key in keys)])
        config = ("\n".join(map(str, fields)) + "\n").encode("ascii")
        # Send only test parameters over trusted USB. No keys in argv or log output.
        command = (f'run-as {LAB} sh -c "umask 077; mkdir -p files && '
                   'echo INPUT && cat > files/once && wc -c < files/once"')
        with subprocess.Popen(ctl + ["adb", "shell", "-T", command],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as stream:
            require(stream.stdout.readline().strip() == b"INPUT", "Input stream unavailable")
            stream.stdin.write(config)
            stream.stdin.flush()
            time.sleep(0.5)
            count = stream.communicate(timeout=20)[0].strip()
            require(stream.returncode == 0 and count == str(len(config)).encode(), "Incomplete configuration")
        args = ctl + ["adb", "shell", "am", "instrument", "-w", LAB + "/org.droiddeck.peer.IpsecCheck"]
        with subprocess.Popen(args, stdout=subprocess.PIPE) as child:
            try:
                time.sleep(4)
                sock.settimeout(3)
                for generation, (tx, rx) in enumerate(generations[:2]):
                    if generation:
                        time.sleep(2)  # first association expires after 700 ms of silence
                    last = 0
                    for i in range(16 * generation, 16 * (generation + 1)):
                        data = bytes([i]) + secrets.token_bytes(99)
                        packet = IP(src=pc, dst=address) / UDP(sport=local, dport=app) / data
                        sock.send(bytes(tx.encrypt(packet)[ESP]))
                        frame = ESP(sock.recv(2048))
                        clear = rx.decrypt(IP(src=address, dst=pc) / frame, verify=True)
                        require(frame.spi == spis[2 * generation + 1] and frame.seq > last, "Unexpected ESP sequence or SPI")
                        last = frame.seq
                        require(clear[UDP].sport == app and clear[UDP].dport == local, "Unexpected ports")
                        expected = bytearray(data)
                        expected[1] = (data[1] + 1) % 256
                        require(bytes(clear[UDP].payload) == expected, "Bad reply")
            finally:
                output = child.communicate(timeout=30)[0].decode(errors="replace")
                print(output)
            require(child.returncode == 0 and "32 protected exchanges, idle expiry, fresh association, close and hard expiry verified" in output and
                    "INSTRUMENTATION_CODE: -1" in output, "Android did not confirm success")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ctl", type=Path, default=ROOT.parents[1] / "droiddeckctl")
    parser.add_argument("--serial", required=True)
    args = parser.parse_args()
    ctl = [sys.executable, str(args.ctl), "--serial", args.serial]

    def run(*args):
        return subprocess.check_output(ctl + list(args), text=True, timeout=90).strip()

    claim = json.loads(run("reserve", "--purpose", "IPsec lab", "--agent", "peer-lab",
                           "--session", "ipsec-test", "--wait", "15"))
    os.environ["DD_LEASE"] = claim["lease"]
    try:
        require(claim["deviceSerial"] == args.serial, "Wrong device")
        require(json.loads(run("state"))["session"]["phase"] == "IDLE", "Device is busy")
        require(not run("adb", "shell", "pm", "list", "packages", LAB), "Lab package already present")
        routes = run("adb", "shell", "ip -4 addr show wlan0")
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", routes)
        require(match and ipaddress.ip_address(match[1]).is_private, "No private Wi-Fi address")
        apk = ROOT / "android/lab.apk"
        require("Success" in run("adb", "install", "--no-incremental", str(apk)), "Install failed")
        try:
            exchange(ctl, match[1])
        finally:
            require("Success" in run("adb", "uninstall", LAB), "Test package removal failed")
            require(not run("adb", "shell", "pm", "list", "packages", LAB), "Test package remains")
            print("Test package removed")
    finally:
        run("release")


if __name__ == "__main__":
    main()

"""Bounded Teredo mapping check for a PC and its USB-connected Android device."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import secrets
import socket
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parent
CLASS = "org.droiddeck.peer.QualifiedCheck"


def pump(stream, output):
    for line in stream:
        output.put(line.strip())
    output.put(None)


def exchange(commands, hosts, lan, independent, silent):
    processes, streams = [], []
    try:
        for cmd in commands:
            p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            processes.append(p)
            streams.append(queue.Queue())
            threading.Thread(target=pump, args=(p.stdout, streams[-1]), daemon=True).start()

        def expect(i, prefix, timeout):
            end = time.monotonic() + timeout
            for _ in range(12):
                line = streams[i].get(timeout=max(0, end-time.monotonic()))
                if line is None:
                    raise RuntimeError("Peer exited early")
                if line.startswith(b"STOP "):
                    raise RuntimeError(("PC" if i == 0 else "Android") + " stopped: " + line[5:].decode("ascii", "replace"))
                if line.startswith(prefix):
                    return line
            raise RuntimeError("Missing status")

        # Never print or persist network addresses, ephemeral ports or PSKs.
        bindings = [expect(i, b"BOUND ", 32).split() for i in range(2)]
        for _, port, address in bindings:
            if not port.isdigit() or not re.fullmatch(b"20010000[0-9a-f]{24}", address):
                raise RuntimeError("Invalid binding")
        for _, _, address in bindings:
            ip = ipaddress.IPv4Address(int(address[-8:], 16) ^ 0xffffffff)
            if not ip.is_global or ip.is_multicast:
                raise RuntimeError("Non-public mapping")
        distinct = bindings[0][2][-8:] != bindings[1][2][-8:]
        if distinct != independent:
            raise RuntimeError("Public gateway comparison disagrees with selected mode")
        if bindings[0][2][-12:] == bindings[1][2][-12:]:
            raise RuntimeError("Duplicate mappings")
        print("Distinct public addresses" if distinct else "Shared public address", flush=True)
        key = secrets.token_hex(32).encode()
        for i in (1, 0):
            _, port, address = bindings[1-i]
            lines = [address]
            if lan:
                lines.extend([hosts[1-i].encode(), port])
            processes[i].stdin.write(b"\n".join(lines + [key, b"SILENT" if silent else b"KEEP", b""]))
            processes[i].stdin.flush()
        for i in range(2):
            expect(i, b"AUTHENTICATED", 20)
        print("Both peers authenticated", flush=True)
        for phase, count in (("active", 48), ("idle then resumed", 96)):
            if count == 96:
                idle = [int(expect(i, b"IDLE ", 80).split()[1]) for i in range(2)]
                print("65 seconds idle", "silent" if silent else "with keepalives", "renewals", idle, flush=True)
            renewals = [int(expect(i, f"VERIFIED {count} ".encode(), 65).split()[2]) for i in range(2)]
            print(phase, count, "round trips, cumulative renewals", renewals, flush=True)
        for p in processes:
            if p.wait(timeout=10):
                raise RuntimeError("Peer did not exit cleanly")
    finally:
        for p in processes:
            p.stdin.close()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ctl", type=Path, required=True)
    parser.add_argument("--serial", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--independent", action="store_true", help="Require distinct public addresses")
    mode.add_argument("--lan", action="store_true", help="Pin outer traffic to LAN ports after qualification")
    parser.add_argument("--silent", action="store_true", help="Disable protected lab peer keepalives")
    args = parser.parse_args()
    ctl = [sys.executable, str(args.ctl), "--serial", args.serial]

    def run(*cmd):
        return subprocess.check_output(ctl + list(cmd), timeout=70, text=True).strip()

    jar = ROOT / "peer.dex.jar"
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    stage = "/data/local/tmp/dd-peer-" + secrets.token_hex(12) + ".jar"
    claim = json.loads(run("reserve", "--purpose", "Teredo lab", "--agent", "peer-lab",
                           "--session", "mapping", "--wait", "15"))
    os.environ["ADB_SERIAL"] = claim["deviceSerial"]
    os.environ["DD_LEASE"] = claim["lease"]
    try:
        if claim["deviceSerial"] != args.serial or json.loads(run("state"))["session"]["phase"] != "IDLE":
            raise RuntimeError("Device unavailable")
        phone = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", run("adb", "shell", "ip -4 addr show wlan0"))[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("win1910.ipv6.microsoft.com", 3544) if args.independent else (phone, 50001))
            pc = s.getsockname()[0]
        if not ipaddress.ip_address(phone).is_private or (not args.independent and ipaddress.ip_address(pc) not in ipaddress.ip_network(phone+"/24", False)):
            raise RuntimeError("Use a shared private Wi-Fi /24")
        try:
            run("adb", "push", str(jar), stage)
            run("adb", "shell", "chmod", "444", stage)
            if run("adb", "shell", "sha256sum", stage).split()[0] != digest:
                raise RuntimeError("Device copy mismatch")
            opt = ["independent"] if args.independent else ["lan"] if args.lan else []
            windows = ["java", "-cp", str(ROOT / "classes")+os.pathsep+str(ROOT / "*"), CLASS, "connect", pc]
            android = ctl + ["adb", "shell", "-T", "CLASSPATH="+stage, "app_process", "/system/bin",
                             CLASS, "accept", phone]
            exchange([windows + opt, android + opt], [pc, phone], args.lan, args.independent, args.silent)
        finally:
            run("adb", "shell", "rm", "-f", stage)
            print("Temporary device JAR removed")
    finally:
        run("release")


if __name__ == "__main__":
    main()

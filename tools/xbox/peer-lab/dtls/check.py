"""Run fresh-key and wrong-key DTLS checks on IPv6 loopback, with BC jars in this directory."""
import os
from pathlib import Path
import secrets
import subprocess


def main():
    root = Path(__file__).resolve().parent
    cp = str(root / "classes") + os.pathsep + str(root / "*")
    cmd = ["java", "-cp", cp, "org.droiddeck.peer.PeerCheck"]
    for reject in (False, True):
        peers = []
        try:
            for role in ("reject" if reject else "accept", "connect"):
                peers.append(subprocess.Popen(cmd + [role, "::1", "::1"], stdin=subprocess.PIPE,
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE))
            ports = [p.stdout.readline().strip().split() for p in peers]
            if not all(len(line) == 2 and line[0] == b"BOUND" for line in ports):
                raise RuntimeError("Could not bind both peers")
            key = secrets.token_hex(32)
            for idx, peer in enumerate(peers):
                secret = secrets.token_hex(32) if reject and idx else key
                peer.stdin.write(ports[1-idx][1] + b"\n" + secret.encode() + b"\n")
                peer.stdin.flush()
            outputs = [p.communicate(timeout=20)[0] for p in peers]
            if not all(b"CLOSED" in value for value in outputs):
                raise RuntimeError("Incomplete shutdown")
            if reject:
                if b"REJECTED" not in outputs[0] or any(b"AUTHENTICATED" in value for value in outputs):
                    raise RuntimeError("Wrong-key test failed")
            elif not all(b"VERIFIED 40" in value for value in outputs):
                raise RuntimeError("Exchange failed")
            print("Wrong key failed closed" if reject else "40 DTLS round trips verified")
        finally:
            for peer in peers:
                if peer.poll() is None:
                    peer.kill()
                    peer.wait()


if __name__ == "__main__":
    main()

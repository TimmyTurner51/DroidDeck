from scapy.layers.inet6 import IPv6,ICMPv6ND_RS,ICMPv6ND_RA,ICMPv6NDOptPrefixInfo
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

link='fe80::1234:abcd'
auth=bytes.fromhex('00010000010203040506070800')
adv=IPv6(src='fe80::1',dst=link,hlim=255)/ICMPv6ND_RA()/ICMPv6NDOptPrefixInfo(prefixlen=64,prefix='2001:0:c000:201::')
classes = Path(__file__).resolve().parent / 'classes'
with TemporaryDirectory() as folder:
    root = Path(folder)
    (root / 'ra.bin').write_bytes(auth+bytes.fromhex('0000123439cc9bfe')+bytes(adv))
    subprocess.run(['java','-cp',str(classes),'org.droiddeck.peer.QualificationCheck'],cwd=root,check=True)
    assert (root / 'rs.bin').read_bytes()==auth+bytes(IPv6(src=link,dst='ff02::2',hlim=255)/ICMPv6ND_RS())
    print('Solicitation matches independent ICMPv6 encoder')

"""Run the host's peer address decoder against synthetic address records."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "xbox/uwp-host/uwp-services.c"

DRIVER = r"""
int main(void) {
    unsigned char peer[40] = {1}, addr[128];
    unsigned char mapped[16] = {0x20,1,0,0,192,0,2,1,0,0,0x12,0x34,63,255,253,253};
    xbl_decoded_ip ip;
    peer[18] = 2;
    memcpy(peer + 19, mapped, sizeof(mapped));
    assert(!xbl_sda_extract_ip(peer, 34, &ip));
    assert(xbl_sda_extract_ip(peer, 35, &ip));
    assert(ip.family == 23 && !memcmp(ip.ip6, mapped, 16));
    assert(xbl_ep_needs_tunnel(peer, 35));
    xbl_write_sockaddr_bytes(&ip, 5101, sizeof(addr), addr);
    assert(addr[0] == 23 && addr[2] == 0x13 && addr[3] == 0xed);
    assert(!memcmp(addr + 8, mapped, 16));
    peer[17] = 1;
    peer[35] = 1;
    peer[36] = 10;
    peer[39] = 1;
    assert(xbl_ep_needs_tunnel(peer, 40));
    peer[36] = 192;
    peer[38] = 2;
    assert(!xbl_ep_needs_tunnel(peer, 40));
    assert(xbl_sda_extract_ip(peer, 40, &ip) && ip.family == 2);
    peer[21] = 0x0d;
    peer[22] = 0xb8;
    assert(!xbl_ep_needs_tunnel(peer, 35));
    assert(xbl_sda_extract_ip(peer, 35, &ip) && ip.family == 23);
    assert(xbl_ep_fixed_port(5000, 5000) == 5000);
    assert(xbl_ep_fixed_port(5100, 5115) == 0);
    assert(xbl_ep_fixed_port(0, 0) == 0);
    return 0;
}
"""


class PeerPathTest(unittest.TestCase):
    def test_peer_address_and_ports(self):
        cc = shutil.which("cc") or shutil.which("gcc")
        if not cc:
            self.skipTest("host C compiler unavailable")
        text = SOURCE.read_text(encoding="utf8")
        start = text.index("static int xbl_ipv4_is_public(")
        end = text.index("\n}", start) + 2
        first = text.rindex("typedef struct {", 0, text.index("} xbl_decoded_ip;"))
        last = text.index("static UINT16 xbl_parse_port_w", first)
        preamble = """#include <assert.h>
#include <stdint.h>
#include <string.h>
typedef uint32_t UINT32;
typedef uint16_t UINT16;
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "peer"
            subprocess.run([cc, "-std=c11", "-Wall", "-Werror", "-x", "c", "-", "-o", exe],
                           input=(preamble + text[start:end] + "\n" + text[first:last] + DRIVER).encode(),
                           check=True)
            subprocess.run([exe], check=True)

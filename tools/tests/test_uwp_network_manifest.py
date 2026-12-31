"""Check the endpoint metadata decoder against isolated synthetic manifest entries."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "xbox/uwp-host/uwp-services.c"
PRE = r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <strings.h>
#define _stricmp strcasecmp
#endif
typedef int INT32;
"""
MAIN = r"""
int main(void) {
    assert(xbl_socket_kind("Udp")==1 && xbl_socket_kind("Tcp")==2);
    assert(xbl_socket_kind("unknown")==0);
    const char *socket="<SocketDescription><AllowedUsages>"
        "<SecureDeviceSocketUsage Type=\"Initiate\"/>"
        "<!-- <SecureDeviceSocketUsage Type=\"Accept\"/> -->"
        "</AllowedUsages></SocketDescription>"
        "<SocketDescription><SecureDeviceSocketUsage Type=\"Accept\"/></SocketDescription>";
    assert(xbl_declared_roles(socket,0)==XBL_INIT);
    assert(xbl_declared_roles(strstr(socket,"</SocketDescription>")+strlen("</SocketDescription>"),0)==XBL_ACCEPT);
    assert(!xbl_declared_roles("<SocketDescription/><SocketDescription>"
        "<SecureDeviceSocketUsage Type=\"Accept\"/></SocketDescription>",0));
    const char *assoc="<SecureDeviceAssociationTemplate><AllowedUsages>"
        "<SecureDeviceAssociationUsage Type=\"InitiateFromWindowsDesktop\"/>"
        "<SecureDeviceAssociationUsage Type=\"AcceptOnWindowsDesktop\"/>"
        "<SecureDeviceAssociationUsage Type=\"AcceptOnMicrosoftConsole\"/>"
        "</AllowedUsages></SecureDeviceAssociationTemplate>";
    assert(xbl_declared_roles(assoc,1)==(XBL_DESKTOP_INIT|XBL_DESKTOP_ACCEPT));
    assert(!xbl_declared_roles("<SecureDeviceAssociationTemplate>",1));
    return 0;
}
"""


def program():
    s = SOURCE.read_text(encoding="utf8")
    return PRE + s[s.index("static int xbl_xml_attr("):s.index("static void xbl_parse_port_range(")] + MAIN


class NetworkManifestTest(unittest.TestCase):
    def test_declarations(self):
        cc = shutil.which("cc") or shutil.which("gcc")
        if not cc:
            self.skipTest("host C compiler unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "declarations"
            subprocess.run([cc, "-std=c11", "-Wall", "-Werror", "-x", "c", "-", "-o", exe],
                           input=program().encode(), check=True)
            subprocess.run([exe], check=True)

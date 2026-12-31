"""Compile the session observation code against synthetic MPSD documents."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "xbox/uwp-host/uwp-json.c"
PRE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#ifdef _WIN32
#include <windows.h>
#else
typedef wchar_t WCHAR;
typedef uint32_t UINT32;
typedef uint64_t ULONGLONG;
typedef int SRWLOCK;
#define SRWLOCK_INIT 0
#define AcquireSRWLockExclusive(x) (void)(x)
#define ReleaseSRWLockExclusive(x) (void)(x)
#define AcquireSRWLockShared(x) (void)(x)
#define ReleaseSRWLockShared(x) (void)(x)
#define GetTickCount64() 300000ULL
static int widen(const char *s, int len, WCHAR *out) {
    for (int i=0; i<len; i++) out[i]=(unsigned char)s[i];
    return len;
}
#define MultiByteToWideChar(a,b,s,n,t,l) widen(s,n,t)
#endif
"""
DRIVER = r"""
int main(void) {
    const char doc[] = "{\"custom\":{\"secureDeviceAddress\":\"AAAA\"},"
        "\"members\":{\"0\":{\"properties\":{\"system\":{\"secureDeviceAddress\":\"AQI=\"}}},"
        "\"8\":{\"properties\":{\"system\":{\"secureDeviceAddress\":\"\\/w==\"}}}}}";
    const unsigned char *peer=(const unsigned char *)"AQI=";
    assert(uwp_observe_session(doc,sizeof(doc)-1)==2);
    assert(!strcmp(uwp_session_peer(peer,4),"member"));
    assert(!strcmp(uwp_session_peer((const unsigned char *)"/w==",4),"member"));
    assert(!strcmp(uwp_session_peer((const unsigned char *)"AAAA",4),"unmatched"));
    assert(!strcmp(uwp_session_peer(peer,3),"unmatched"));
    observation.received=GetTickCount64()-120001;
    assert(!strcmp(uwp_session_peer(peer,4),"missing"));
    assert(uwp_observe_session(doc,sizeof(doc)-1)==2);
    assert(uwp_observe_session(doc,sizeof(doc)-2)==-1);
    assert(!strcmp(uwp_session_peer(peer,4),"missing"));
    assert(uwp_observe_session("{}",2)==0);
    assert(!strcmp(uwp_session_peer(peer,4),"unmatched"));
    assert(uwp_observe_session(NULL,0)==-1);
    return 0;
}
"""


def program():
    s = SOURCE.read_text(encoding="utf8")
    ws = s[s.index("static void wjo_skip_ws"):s.index("static int wjo_hex_digit")]
    parser = s[s.index("static int wjo_skip_json_value"):s.index("static HRESULT wrap_scalar(HRESULT hr, void **out);")]
    return PRE + ws + parser + DRIVER


class SessionTest(unittest.TestCase):
    def test_session(self):
        cc = shutil.which("cc") or shutil.which("gcc")
        if not cc:
            self.skipTest("host compiler unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "session"
            subprocess.run([cc, "-std=c11", "-Wall", "-Werror", "-x", "c", "-", "-o", exe],
                           input=program().encode(), check=True)
            subprocess.run([exe], check=True)

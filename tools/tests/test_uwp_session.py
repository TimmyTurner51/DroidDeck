"""Compile the session observation code against synthetic MPSD documents."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "xbox/uwp-host/uwp-json.c"
PRE = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#ifndef _WIN32
#define _wcsnicmp wcsncasecmp
#endif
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
    WCHAR resource[2048];
    xhr2_trace_url(L"https://sessiondirectory.xboxlive.com/serviceconfigs/a/sessionTemplates/b/sessions/private?x",resource,2048);
    assert(!wcsstr(resource,L"private") && wcsstr(resource,L"[redacted]"));
    xhr2_trace_url(L"https://sessiondirectory.xboxlive.com:443/serviceconfigs/a/sessionTemplates/b/sessions/private",resource,2048);
    assert(!wcsstr(resource,L"private"));
    xhr2_trace_url(L"https://example.com/ok?secret",resource,2048);
    assert(!wcscmp(resource,L"https://example.com/ok"));
    assert(session_resource(L"/serviceconfigs/a/sessionTemplates/b/sessions/c?x"));
    assert(!session_resource(L"/serviceconfigs/a/sessionTemplates/b/sessions/c/extra"));
    assert(!session_resource(L"/other?x=/serviceconfigs/a/sessionTemplates/b/sessions/c"));
    const char doc[] = "{\"custom\":{\"secureDeviceAddress\":\"AAAA\"},"
        "\"members\":{\"0\":{\"properties\":{\"system\":{\"secureDeviceAddress\":\"AQI=\"}}},"
        "\"8\":{\"properties\":{\"system\":{\"secureDeviceAddress\":\"\\/w==\"}}}}}";
    const unsigned char *peer=(const unsigned char *)"AQI=";
    assert(uwp_observe_session(L"/one?query", doc,sizeof(doc)-1)==2);
    assert(!strcmp(uwp_session_peer(peer,4,resource),"member"));
    assert(!strcmp(uwp_session_peer((const unsigned char *)"/w==",4,resource),"member"));
    assert(!strcmp(uwp_session_peer((const unsigned char *)"AAAA",4,resource),"unmatched"));
    assert(!strcmp(uwp_session_peer(peer,3,resource),"unmatched"));
    assert(!resource[0]);
    assert(!strcmp(uwp_session_peer(peer,4,resource),"member"));
    assert(!wcscmp(resource,L"/one"));
    assert(uwp_observe_session(L"/two",doc,sizeof(doc)-1)==2);
    assert(!strcmp(uwp_session_peer(peer,4,resource),"ambiguous"));
    assert(!resource[0]);
    assert(uwp_observe_session(L"/two",NULL,0)==-1);
    observations[0].received=GetTickCount64()-120001;
    assert(!strcmp(uwp_session_peer(peer,4,resource),"missing"));
    assert(uwp_observe_session(L"/one?query", doc,sizeof(doc)-1)==2);
    assert(uwp_observe_session(L"/one?query", doc,sizeof(doc)-2)==-1);
    assert(!strcmp(uwp_session_peer(peer,4,resource),"missing"));
    assert(uwp_observe_session(L"/one?query", "{}",2)==0);
    assert(!strcmp(uwp_session_peer(peer,4,resource),"unmatched"));
    assert(uwp_observe_session(L"/one?query", NULL,0)==-1);
    const char server[] = "{\"servers\":{\"game\":{\"properties\":{\"system\":{"
        "\"secureDeviceAddress\":\"AQI=\"}}}},\"constants\":{\"system\":{"
        "\"measurementServerAddresses\":[{\"secureDeviceAddress\":\"AAAA\"}]}}}";
    assert(uwp_observe_session(L"/server",server,sizeof(server)-1)==2);
    assert(!strcmp(uwp_session_peer(peer,4,resource),"server"));
    assert(!wcscmp(resource,L"/server"));
    assert(!strcmp(uwp_session_peer((const unsigned char *)"AAAA",4,resource),"measurement"));
    assert(!resource[0]);
    return 0;
}
"""


def program():
    s = SOURCE.read_text(encoding="utf8")
    ws = s[s.index("static void wjo_skip_ws"):s.index("static int wjo_hex_digit")]
    parser = s[s.index("static int wjo_skip_json_value"):s.index("static HRESULT wrap_scalar(HRESULT hr, void **out);")]
    xhr = SOURCE.with_name("uwp-xhr2.c").read_text(encoding="utf8")
    path = xhr[xhr.index("static int session_resource("):xhr.index("typedef HRESULT (WINAPI *xhr2_pfn_CoGetApartmentType)")]
    return PRE + ws + parser + path + DRIVER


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

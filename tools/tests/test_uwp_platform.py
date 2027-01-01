"""Exercise the WinRT handoff with local test doubles and no network calls."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "xbox/uwp-host/uwp-services.c"
PRE = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#define WINAPI
#define SUCCEEDED(hr) ((hr)>=0)
#define FAILED(hr) ((hr)<0)
#define E_INVALIDARG (-1)
#define E_UNEXPECTED (-2)
#define E_OUTOFMEMORY (-3)
#define REGDB_E_CLASSNOTREG (-4)
#define E_NOTIMPL (-5)
typedef wchar_t WCHAR;
typedef const WCHAR *hstring_t;
typedef uint32_t UINT32;
typedef int32_t HRESULT;
typedef struct { unsigned a,b,c,d[8]; } GUID;
static GUID svc_iid_xbl_ept_statics, svc_iid_xbl_devaddr_statics;
static int xbl_ept_static, xbl_devaddr_static, remote, operation;
static int mode, calls, releases, overload, deleted;
static void svc_tracef(const char *fmt,const char *stage,unsigned long hr) {
    (void)fmt; (void)stage; (void)hr;
}
static hstring_t svc_string(hstring_t s) { return s; }
static void drop(hstring_t s) { assert(s); deleted++; }
static void (*svc_delete_hstring)(hstring_t) = drop;
static void xbl_platform_release(void *p) { if (p) releases++; }
"""
FAKES = r"""
static xbl_platform_templates tf, *tp=&tf;
static xbl_platform_addresses af, *ap=&af;
static xbl_platform_template tv, *t=&tv;
static HRESULT xbl_platform_factory(const WCHAR *name, const GUID *id, void **out) {
    assert(!wcscmp(name, id==&svc_iid_xbl_ept_statics ?
        L"Windows.Networking.XboxLive.XboxLiveEndpointPairTemplate" :
        L"Windows.Networking.XboxLive.XboxLiveDeviceAddress"));
    if (mode==1) return REGDB_E_CLASSNOTREG;
    if (id==&svc_iid_xbl_ept_statics)
        *out=mode==2 || mode==8 ? (void *)&xbl_ept_static : (void *)&tp;
    else if (id==&svc_iid_xbl_devaddr_statics) {
        if (mode==9) return -90;
        *out=mode==3 || mode==8 ? (void *)&xbl_devaddr_static : (void *)&ap;
    } else assert(0);
    return 0;
}
static HRESULT by_name(void *obj,hstring_t name,void **out) {
    assert(obj==&tp && !wcscmp(name,L"test"));
    if (mode==4) return -40;
    *out=&t;
    return 0;
}
static HRESULT from_bytes(void *obj,UINT32 n,const unsigned char *b,void **out) {
    assert(obj==&ap && n==3 && !memcmp(b,"abc",3));
    if (mode==5) return -50;
    *out=&remote;
    return 0;
}
static HRESULT finish(void *obj,void *peer,void **out,int expected) {
    assert(obj==&t && peer==&remote && overload==expected);
    calls++;
    if (mode==6) return -60;
    if (mode!=7) *out=&operation;
    return 0;
}
static HRESULT plain(void *o,void *a,void **r) {return finish(o,a,r,0);}
static HRESULT flags(void *o,void *a,UINT32 f,void **r) {assert(f==1);return finish(o,a,r,1);}
static HRESULT ports(void *o,void *a,hstring_t l,hstring_t p,void **r) {
    assert(!wcscmp(l,L"5000") && !wcscmp(p,L"5100"));
    return finish(o,a,r,2);
}
static HRESULT both(void *o,void *a,hstring_t l,hstring_t p,UINT32 f,void **r) {
    assert(!wcscmp(l,L"5000") && !wcscmp(p,L"5100") && f==1);
    return finish(o,a,r,3);
}
"""
MAIN = r"""
int main(void) {
    tf.by_name=by_name; af.from_bytes=from_bytes;
    tv.create=plain; tv.create_flags=flags; tv.ports=ports; tv.ports_flags=both;
    int expected[]={0,-4,-5,-5,-40,-50,-60,-2,-5,-90};
    int counts[]={4,0,2,2,2,3,4,4,2,1};
    for(mode=0;mode<10;mode++) for(overload=0;overload<4;overload++) {
        calls=releases=deleted=0;
        int available=-1;
        void *result=&remote;
        HRESULT hr=xbl_platform_create(L"test",(const unsigned char *)"abc",3,overload,
                                       L"5000",L"5100",1,&available,&result);
        assert(hr==expected[mode] && releases==counts[mode]);
        assert(result==(mode==0 ? &operation : NULL));
        assert(available==(mode==0 || (mode>=4 && mode<=7)) && deleted==available);
        assert(calls==(mode==0 || mode==6 || mode==7));
    }
    return 0;
}
"""


def program():
    s = SOURCE.read_text(encoding="utf8")
    start = s.index("typedef struct {", s.index("/* WinRT owns the title identity"))
    types = s[start:s.index("static HRESULT xbl_platform_factory(", start)]
    fn = s[s.index("static HRESULT xbl_platform_create("):s.index("static HRESULT xbl_ept_create_pair_impl(")]
    return PRE + types + FAKES + fn + MAIN


class PlatformTest(unittest.TestCase):
    def test_forwarding(self):
        cc = shutil.which("cc") or shutil.which("gcc")
        if not cc:
            self.skipTest("host C compiler unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "platform"
            subprocess.run([cc, "-std=c11", "-Wall", "-Werror", "-x", "c", "-", "-o", exe],
                           input=program().encode(), check=True)
            subprocess.run([exe], check=True)

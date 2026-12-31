#include "../xbox/uwp-host/uwp-json.c"
#include <assert.h>
void host_trace(const char *s) { (void)s; }
static int kind;
static HRESULT status;
static HRESULT WINAPI stringify(void *s, hstring_t *out) { (void)s; *out=L"42"; return status; }
static HRESULT WINAPI type(void *s, int *out) { (void)s; *out=kind; return S_OK; }
static HRESULT WINAPI get_string(void *s, hstring_t *out) { (void)s; *out=L"a\n\"b\\"; return S_OK; }
static HRESULT WINAPI get_number(void *s, double *out) { (void)s; *out=12.5; return S_OK; }
static HRESULT WINAPI get_boolean(void *s, boolean_t *out) { (void)s; *out=1; return S_OK; }
static const WCHAR *WINAPI raw(hstring_t s,UINT32 *n) { *n=(UINT32)wcslen(s); return s; }
static HRESULT WINAPI release_string(hstring_t s) { (void)s; return S_OK; }
static WCHAR copy[64];
static int releases;
static ULONG WINAPI drop(void *s) { (void)s; ++releases; return 0; }
static HRESULT WINAPI make(const WCHAR *p, UINT32 n, hstring_t *out) {
    assert(n < 64);
    memcpy(copy, p, n*sizeof(WCHAR));
    copy[n]=0;
    *out=copy;
    return S_OK;
}
static HRESULT try_hr, parse_hr;
static int parse_calls;
static HRESULT WINAPI stub_try(void *s, hstring_t input, void **out, boolean_t *ok) {
    (void)s; (void)input; *out=NULL; *ok=0; return try_hr;
}
static HRESULT WINAPI stub_parse(void *s, hstring_t input, void **out) {
    (void)s; ++parse_calls; *out=SUCCEEDED(parse_hr) ? input : NULL; return parse_hr;
}
static void test_try_parse(void) {
    raw_jvs_vtbl table={.TryParse=stub_try,.Parse=stub_parse};
    raw_jvs_vtbl *factory=&table;
    g_jv_statics=&factory;
    void *out=NULL;
    boolean_t ok=0;
    try_hr=E_NOTIMPL;
    parse_hr=S_OK;
    assert(json_try_parse(&factory,&out,&ok)==S_OK && ok && out==&factory);
    parse_hr=E_INVALIDARG;
    assert(json_try_parse(&factory,&out,&ok)==S_OK && !ok && !out);
    parse_hr=E_OUTOFMEMORY;
    assert(json_try_parse(&factory,&out,&ok)==E_OUTOFMEMORY && !ok && !out);
    try_hr=S_OK;
    parse_hr=S_OK;
    assert(json_try_parse(&factory,&out,&ok)==S_OK && !ok && !out);
    try_hr=E_FAIL;
    assert(json_try_parse(&factory,&out,&ok)==E_FAIL && !ok && !out);
    assert(parse_calls==3);
    g_jv_statics=NULL;
}
int main(void) {
    test_try_parse();
    raw_jv_vtbl vt={.get_ValueType=type,.Stringify=stringify,.GetString=get_string,.GetNumber=get_number,.GetBoolean=get_boolean};
    raw_jv_vtbl *obj=&vt;
    g_get_raw=raw; g_del_str=release_string;
    const WCHAR *expected[]={L"null",L"true",L"12.5",L"\"a\\n\\\"b\\\\\"",L"42"};
    for (kind=0;kind<5;kind++) {
        wbuf b={0};
        status=kind==4 ? S_OK : E_NOTIMPL;
        assert(append_json_value(&b,&obj)==S_OK);
        wb_push(&b,0);
        assert(!wcscmp(b.p,expected[kind]));
        HeapFree(GetProcessHeap(),0,b.p);
    }
    wbuf b={0};
    status=E_FAIL;
    assert(append_json_value(&b,&obj)==E_FAIL && b.len==0);
    status=E_NOTIMPL;
    assert(append_json_value(&b,&obj)==E_NOTIMPL && b.len==0);
    vt.Release=drop;
    g_create_str=make;
    for (kind=0;kind<4;++kind) {
        void *value=&obj, *str=NULL, *identity=NULL;
        hstring_t text=NULL;
        assert(wrap_scalar(S_OK,&value)==S_OK && value!=&obj);
        assert((*(raw_jv_vtbl **)value)->Stringify(value,&text)==S_OK);
        assert(text && !wcscmp(text,expected[kind]));
        assert(scalar_qi(value,&IID_IStringable_,&str)==S_OK);
        assert(scalar_qi(str,&IID_IUnknown_,&identity)==S_OK && identity==value);
        scalar_release(identity);
        assert(scalar_release(value)==1);
        assert(scalar_text(str,&text)==S_OK && !wcscmp(text,expected[kind]));
        status=E_FAIL;
        assert(scalar_text(str,&text)==E_FAIL && !text);
        status=S_OK;
        assert(scalar_text(str,&text)==S_OK && !wcscmp(text,L"42"));
        status=E_NOTIMPL;
        assert(scalar_release(str)==0 && releases==kind+1);
    }
    void *array=&obj;
    assert(wrap_scalar(S_OK,&array)==S_OK && array==&obj);
    assert(wrap_scalar(E_FAIL,NULL)==E_FAIL);
    puts("JSON fallback and failure propagation passed");
    return 0;
}

#pragma once
#include <xmllite.h>

#ifndef APPMODEL_ERROR_NO_APPLICATION
#define APPMODEL_ERROR_NO_APPLICATION 15703L
#endif

typedef struct {
    const WCHAR *name, *publisher, *version, *family;
} dd_app_package;

typedef struct {
    WCHAR app_id[65];
    WCHAR aumid[256];
    WCHAR relative[MAX_PATH];
} dd_application;

static int dd_relative_executable(WCHAR *path)
{
    if (!*path || wcschr(path, L':')) return 0;
    WCHAR *part = path;
    for (WCHAR *p = path; ; ++p) {
        if (*p == L'/') *p = L'\\';
        if (!*p || *p == L'\\') {
            if (p == part || p[-1] == L'.' || p[-1] == L' ') return 0;
            if (!*p) return 1;
            part = p + 1;
        }
    }
}

static int dd_attr(IXmlReader *r, const WCHAR *attr, WCHAR *value, UINT cap)
{
    const WCHAR *text = NULL;
    UINT n = 0;
    if (r->lpVtbl->MoveToAttributeByName(r, attr, NULL) != S_OK) return 0;
    int ok = r->lpVtbl->GetValue(r, &text, &n) == S_OK && n && n < cap;
    if (ok) {
        memcpy(value, text, n * sizeof(WCHAR));
        value[n] = 0;
    }
    r->lpVtbl->MoveToElement(r);
    return ok;
}

/* Match only a direct Package/Applications/Application declaration in the package namespace. */
static HRESULT dd_select_application(IXmlReader *r, const WCHAR *relative,
                                     const dd_app_package *pkg, dd_application *out)
{
    XmlNodeType type;
    HRESULT hr;
    unsigned matches = 0;
    const WCHAR *ns = L"http://schemas.microsoft.com/appx/manifest/foundation/windows10";
    int apps = 0, declared = 0;
    dd_application found = {0};
    while ((hr = r->lpVtbl->Read(r, &type)) == S_OK) {
        UINT depth = 0, length = 0;
        const WCHAR *tag = NULL, *uri = NULL;
        if (type != XmlNodeType_Element && type != XmlNodeType_EndElement) continue;
        if (FAILED(r->lpVtbl->GetDepth(r, &depth))) return E_FAIL;
        if (depth == 1) apps = 0;
        if (type != XmlNodeType_Element || depth > 2) continue;
        if (FAILED(r->lpVtbl->GetLocalName(r, &tag, NULL)) ||
            FAILED(r->lpVtbl->GetNamespaceUri(r, &uri, &length))) return E_FAIL;
        if (!depth) {
            if (wcscmp(tag, L"Package") || !length ||
                wcscmp(uri, ns)) return E_INVALIDARG;
            continue;
        }
        if (!length || wcscmp(ns, uri)) continue;
        if (depth == 1) {
            if (!wcscmp(tag, L"Identity")) {
                WCHAR value[256];
                if (declared || !dd_attr(r, L"Name", value, ARRAYSIZE(value)) || wcscmp(value, pkg->name) ||
                    !dd_attr(r, L"Publisher", value, ARRAYSIZE(value)) || wcscmp(value, pkg->publisher) ||
                    !dd_attr(r, L"Version", value, ARRAYSIZE(value)) || wcscmp(value, pkg->version))
                    return E_INVALIDARG;
                declared = 1;
            }
            apps = !wcscmp(tag, L"Applications");
            continue;
        }
        if (!apps || wcscmp(tag, L"Application")) continue;
        WCHAR exe[MAX_PATH];
        if (!dd_attr(r, L"Executable", exe, ARRAYSIZE(exe)) || !dd_relative_executable(exe) ||
            _wcsicmp(relative, exe)) continue;
        if (++matches != 1 || !dd_attr(r, L"Id", found.app_id, ARRAYSIZE(found.app_id)) ||
            wcspbrk(found.app_id, L"! \t\r\n/\\")) return E_INVALIDARG;
        wcscpy(found.relative, exe);
    }
    if (FAILED(hr)) return hr;
    if (!declared || !matches) return HRESULT_FROM_WIN32(APPMODEL_ERROR_NO_APPLICATION);
    int n = _snwprintf(found.aumid, ARRAYSIZE(found.aumid), L"%ls!%ls", pkg->family, found.app_id);
    if (n < 0 || (size_t)n >= ARRAYSIZE(found.aumid)) return E_INVALIDARG;
    *out = found;
    return S_OK;
}

static HRESULT dd_resolve_application(const char *xml, DWORD size, const WCHAR *root,
                                      const WCHAR *image, const dd_app_package *pkg, dd_application *out)
{
    static const GUID iid = {0x7279fc81,0x709d,0x4095,{0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30}};
    typedef HRESULT (WINAPI *create_fn)(const GUID *, void **, IMalloc *);
    size_t n = wcslen(root);
    *out = (dd_application){0};
    if (!size || !n || !*pkg->family || _wcsnicmp(root, image, n) || image[n] != L'\\')
        return HRESULT_FROM_WIN32(APPMODEL_ERROR_NO_APPLICATION);
    HMODULE mod = LoadLibraryExW(L"xmllite.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!mod) return HRESULT_FROM_WIN32(GetLastError());
    create_fn create = (create_fn)(void *)GetProcAddress(mod, "CreateXmlReader");
    IXmlReader *r = NULL;
    IStream *input = NULL;
    LARGE_INTEGER zero = {0};
    ULONG written = 0;
    HRESULT hr = create ? create(&iid, (void **)&r, NULL) : E_NOTIMPL;
    if (SUCCEEDED(hr)) hr = r->lpVtbl->SetProperty(r, XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit);
    if (SUCCEEDED(hr)) hr = CreateStreamOnHGlobal(NULL, TRUE, &input);
    if (SUCCEEDED(hr)) hr = input->lpVtbl->Write(input, xml, size, &written);
    if (SUCCEEDED(hr) && written != size) hr = STG_E_WRITEFAULT;
    if (SUCCEEDED(hr)) hr = input->lpVtbl->Seek(input, zero, STREAM_SEEK_SET, NULL);
    if (SUCCEEDED(hr)) hr = r->lpVtbl->SetInput(r, (IUnknown *)input);
    if (SUCCEEDED(hr)) hr = dd_select_application(r, image+n+1, pkg, out);
    if (r) r->lpVtbl->Release(r);
    if (input) input->lpVtbl->Release(input);
    FreeLibrary(mod);
    return hr;
}

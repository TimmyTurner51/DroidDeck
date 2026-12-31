/* Build for Windows with -municode -lole32. No registry changes or network access. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <wchar.h>
#include <string.h>
#include "../xbox/uwp-host/uwp-application.h"

#define BEGIN "<Package xmlns='http://schemas.microsoft.com/appx/manifest/foundation/windows10' xmlns:x='urn:test'>"
#define IDENTITY "<Identity Publisher='A &amp; B' Name='Sample' Version='1.2.3.4'/>"
#define APPS "<Applications>"
#define GAME "<Application Executable='bin/Game.exe' Id='Main'/>"
#define END "</Applications></Package>"
#define ONE BEGIN IDENTITY APPS GAME END
#define IMAGE L"C:\\App\\bin\\GAME.exe"

static int check(const char *xml, const WCHAR *image, int success, int line)
{
    dd_application app;
    dd_app_package pkg = {L"Sample", L"A & B", L"1.2.3.4", L"Sample_123"};
    memset(&app, 1, sizeof(app));
    HRESULT hr = dd_resolve_application(xml, (DWORD)strlen(xml), L"c:\\app", image, &pkg, &app);
    if (success ? (hr == S_OK && !wcscmp(app.app_id, L"Main") &&
                   !wcscmp(app.aumid, L"Sample_123!Main"))
                : (FAILED(hr) && !app.app_id[0] && !app.aumid[0])) return 0;
    fprintf(stderr, "line %d failed (0x%08lx)\n", line, (unsigned long)hr);
    return 1;
}

int wmain(int argc, WCHAR **argv)
{
    if (argc == 9) {
        dd_app_package pkg = {argv[3], argv[4], argv[5], argv[6]};
        dd_application app;
        static char xml[1 << 20];
        WCHAR path[MAX_PATH];
        int n = _snwprintf(path, MAX_PATH, L"%ls\\AppxManifest.xml", argv[1]);
        if (n < 0 || n >= MAX_PATH) return 2;
        FILE *file = _wfopen(path, L"rb");
        if (!file) return 3;
        size_t size = fread(xml, 1, sizeof(xml), file);
        fclose(file);
        if (size == sizeof(xml)) return 4;
        HRESULT hr = dd_resolve_application(xml, (DWORD)size, argv[1], argv[2], &pkg, &app);
        int id = !wcscmp(app.app_id, argv[7]), aumid = !wcscmp(app.aumid, argv[8]);
        printf("manifest hr=%08lx appid=%d aumid=%d\n", (unsigned long)hr, id, aumid);
        return !(hr == S_OK && id && aumid);
    }
    if (argc != 1) return 5;
    int failures = 0;
#define TEST(xml, image, ok) failures += check(xml, image, ok, __LINE__)
    TEST(ONE, IMAGE, 1);
    TEST(BEGIN IDENTITY APPS "<Application Executable='Game.exe' Id='Other'/>"
         "<!--" GAME "--><x:Application Executable='bin/Game.exe' Id='Fake'/>" GAME END, IMAGE, 1);
    TEST(ONE, L"C:\\App2\\bin\\Game.exe", 0);
    TEST(ONE, L"C:\\App\\Game.exe", 0);
    TEST(BEGIN IDENTITY APPS GAME GAME END, IMAGE, 0);
    TEST(BEGIN IDENTITY APPS "<Application Executable='bin/Game.exe'/>" END, IMAGE, 0);
    TEST(BEGIN IDENTITY APPS "<Application Id='Bad!Id' Executable='bin/Game.exe'/>" END, IMAGE, 0);
    TEST(BEGIN IDENTITY APPS "<Application Id='Main' Executable='../Game.exe'/>" END,
         L"C:\\App\\..\\Game.exe", 0);
    TEST(BEGIN IDENTITY APPS "<x:Other>" GAME "</x:Other>" END, IMAGE, 0);
    TEST(BEGIN IDENTITY APPS GAME, IMAGE, 0);
    TEST(BEGIN APPS GAME END, IMAGE, 0);
    TEST(BEGIN IDENTITY IDENTITY APPS GAME END, IMAGE, 0);
    TEST(BEGIN "<Identity Name='Foreign' Publisher='A &amp; B' Version='1.2.3.4'/>" APPS GAME END, IMAGE, 0);
    TEST("<!DOCTYPE Package>" ONE, IMAGE, 0);
    TEST("<Package xmlns='urn:foreign'>" IDENTITY APPS GAME END, IMAGE, 0);
    printf("application resolver failures=%d\n", failures);
    return !!failures;
}

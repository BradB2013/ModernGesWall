/* Explorer icon overlay: marks files that GSW treats as untrusted. It only reads. */
#define UNICODE
#define _UNICODE
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <shlobj.h>
#include <winternl.h>

#pragma comment(linker, "/export:DllGetClassObject,PRIVATE")
#pragma comment(linker, "/export:DllCanUnloadNow,PRIVATE")

/* must match app/setup/main.go */
static const CLSID CLSID_GswOverlay = { 0x6b0d5c3e, 0x2f4a, 0x4e8b, { 0x9a, 0x17, 0x5d, 0x2c, 0x8e, 0x71, 0x4a, 0x90 } };

#define EA_NAME "$Kernel.GSW.Untrusted"

static HINSTANCE gModule;
static LONG gReferences;

typedef NTSTATUS (NTAPI *QUERY_EA)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, BOOLEAN, PVOID, ULONG, PULONG, BOOLEAN);

/* TRUE for files written by an isolated program or marked by hand. */
static BOOL Untrusted(const wchar_t *path)
{
    static QUERY_EA query;
    struct { ULONG next; UCHAR length; char name[sizeof(EA_NAME)]; } want = { 0, sizeof(EA_NAME) - 1, EA_NAME };
    BYTE out[128] = { 0 };
    IO_STATUS_BLOCK io;
    HANDLE file;
    UCHAR value = 0;
    DWORD offset;

    if (!query) query = (QUERY_EA)(void *)GetProcAddress(GetModuleHandle(L"ntdll.dll"), "NtQueryEaFile");
    if (!query) return FALSE;
    file = CreateFile(path, FILE_READ_EA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                      OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    if (query(file, &io, out, sizeof(out), TRUE, &want, sizeof(want), NULL, TRUE) >= 0) {
        /* FILE_FULL_EA_INFORMATION: next(4) flags(1) nameLength(1) valueLength(2) name NUL value */
        offset = 8 + out[5] + 1;
        if ((out[6] || out[7]) && offset < sizeof(out)) value = out[offset];
    }
    CloseHandle(file);
    return value == 1 || value == 3;
}

static HRESULT STDMETHODCALLTYPE QueryInterface(IShellIconOverlayIdentifier *self, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IShellIconOverlayIdentifier)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

/* both objects are static, so they are not counted */
static ULONG STDMETHODCALLTYPE AddRef(IShellIconOverlayIdentifier *self) { (void)self; return 2; }
static ULONG STDMETHODCALLTYPE Release(IShellIconOverlayIdentifier *self) { (void)self; return 1; }

static HRESULT STDMETHODCALLTYPE IsMemberOf(IShellIconOverlayIdentifier *self, PCWSTR path, DWORD attributes)
{
    (void)self;
    /* never touch folders, network paths or files that would have to be downloaded */
    if (!path || !path[0] || path[1] != L':' ||
        (attributes & SFGAO_FOLDER && !(attributes & SFGAO_STREAM)))
        return S_FALSE;
    {
        DWORD real = GetFileAttributes(path);
        if (real == INVALID_FILE_ATTRIBUTES ||
            (real & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_OFFLINE | 0x00400000 /* recall on access */)))
            return S_FALSE;
    }
    return Untrusted(path) ? S_OK : S_FALSE;
}

static HRESULT STDMETHODCALLTYPE GetOverlayInfo(IShellIconOverlayIdentifier *self, PWSTR file, int chars,
                                                int *index, DWORD *flags)
{
    DWORD n;
    (void)self;
    n = GetModuleFileName(gModule, file, chars);
    if (!n || n >= (DWORD)chars) return E_FAIL;
    *index = 0;
    *flags = ISIOI_ICONFILE | ISIOI_ICONINDEX;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE GetPriority(IShellIconOverlayIdentifier *self, int *priority)
{
    (void)self;
    *priority = 0;
    return S_OK;
}

static IShellIconOverlayIdentifierVtbl gOverlayTable = {
    QueryInterface, AddRef, Release, IsMemberOf, GetOverlayInfo, GetPriority
};
static IShellIconOverlayIdentifier gOverlay = { &gOverlayTable };

static HRESULT STDMETHODCALLTYPE FactoryQuery(IClassFactory *self, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE FactoryAddRef(IClassFactory *self) { (void)self; return 2; }
static ULONG STDMETHODCALLTYPE FactoryRelease(IClassFactory *self) { (void)self; return 1; }

static HRESULT STDMETHODCALLTYPE CreateInstance(IClassFactory *self, IUnknown *outer, REFIID iid, void **out)
{
    (void)self;
    if (outer) return CLASS_E_NOAGGREGATION;
    return QueryInterface(&gOverlay, iid, out);
}

static HRESULT STDMETHODCALLTYPE LockServer(IClassFactory *self, BOOL lock)
{
    (void)self;
    if (lock) InterlockedIncrement(&gReferences);
    else InterlockedDecrement(&gReferences);
    return S_OK;
}

static IClassFactoryVtbl gFactoryTable = { FactoryQuery, FactoryAddRef, FactoryRelease, CreateInstance, LockServer };
static IClassFactory gFactory = { &gFactoryTable };

STDAPI DllGetClassObject(REFCLSID clsid, REFIID iid, LPVOID *out)
{
    if (!IsEqualCLSID(clsid, &CLSID_GswOverlay)) {
        *out = NULL;
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    return FactoryQuery(&gFactory, iid, out);
}

STDAPI DllCanUnloadNow(void) { return gReferences ? S_FALSE : S_OK; }

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        gModule = module;
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}

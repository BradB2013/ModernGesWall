/* gswctl: load policy, launch or mark isolated processes, show denials. Run elevated. */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <fltuser.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "../shared/protocol.h"

static HANDLE gPort;

static void Die(const wchar_t *what, unsigned long code)
{ fwprintf(stderr, L"%ls failed (0x%08lx)\n", what, code); exit(1); }

static void Send(void *in, DWORD inLen, void *out, DWORD outLen)
{
    DWORD got = 0;
    HRESULT hr = FilterSendMessage(gPort, in, inLen, out, outLen, &got);
    if (FAILED(hr)) Die(L"driver request", (unsigned long)hr);
}

/* "C:\dir" -> "\Device\HarddiskVolumeN\dir" */
static int FilePath(const wchar_t *dos, wchar_t *out, size_t cap)
{
    wchar_t drive[3] = { dos[0], L':', 0 }, device[MAX_PATH];
    /* resolve junctions, subst drives and short names the way the driver sees them */
    HANDLE h = CreateFile(dos, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD n = GetFinalPathNameByHandle(h, out, (DWORD)cap, VOLUME_NAME_NT);
        CloseHandle(h);
        return n != 0 && n < cap;
    }
    fwprintf(stderr, L"warning: %ls not found; using the path as written\n", dos);
    if (!dos[0] || dos[1] != L':' || !QueryDosDevice(drive, device, MAX_PATH)) return 0;
    return _snwprintf_s(out, cap, _TRUNCATE, L"%ls%ls", device, dos + 2) > 0;
}

/* HKLM\x, HKCU\x -> kernel registry names */
static int RegPath(const wchar_t *p, wchar_t *out, size_t cap)
{
    if (!_wcsnicmp(p, L"HKLM\\", 5))
        return _snwprintf_s(out, cap, _TRUNCATE, L"\\REGISTRY\\MACHINE\\%ls", p + 5) > 0;
    if (!_wcsnicmp(p, L"HKCU\\", 5)) {
        HANDLE token; DWORD n; BYTE buf[256]; LPWSTR sid; int ok;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return 0;
        ok = GetTokenInformation(token, TokenUser, buf, sizeof(buf), &n) &&
             ConvertSidToStringSid(((TOKEN_USER *)buf)->User.Sid, &sid);
        CloseHandle(token);
        if (!ok) return 0;
        ok = _snwprintf_s(out, cap, _TRUNCATE, L"\\REGISTRY\\USER\\%ls\\%ls", sid, p + 5) > 0;
        LocalFree(sid);
        return ok;
    }
    return 0;
}

/* Lines: "<verb> <path>" or "net all|internet|none"; # comments. */
static void Apply(const wchar_t *file)
{
    static const struct { const wchar_t *verb; GSW_KIND kind; GSW_CLASS cls; } verbs[] = {
        { L"writable", GSW_KIND_FILE, GSW_CLASS_WRITABLE }, { L"readonly", GSW_KIND_FILE, GSW_CLASS_READONLY },
        { L"secret", GSW_KIND_FILE, GSW_CLASS_SECRET }, { L"isolate", GSW_KIND_PROGRAM, GSW_CLASS_ISOLATE },
        { L"reg-writable", GSW_KIND_REG, GSW_CLASS_WRITABLE }, { L"reg-secret", GSW_KIND_REG, GSW_CLASS_SECRET },
    };
    size_t size = FIELD_OFFSET(GSW_POLICY_MSG, Rules) + GSW_MAX_RULES * sizeof(GSW_RULE);
    GSW_POLICY_MSG *msg = calloc(1, size);
    wchar_t line[1024], full[1024], nt[1024];
    FILE *f;
    int number = 0;

    if (!msg || _wfopen_s(&f, file, L"rt, ccs=UTF-8")) Die(L"opening policy", GetLastError());
    msg->Header.Command = GSW_CMD_SET_POLICY;
    msg->NetMode = GSW_NET_INTERNET;

    while (fgetws(line, 1024, f)) {
        wchar_t *verb = line, *arg;
        size_t i, len;
        GSW_RULE *r;
        number++;
        line[wcscspn(line, L"\r\n")] = 0;
        while (*verb == L' ' || *verb == L'\t') verb++;
        if (!*verb || *verb == L'#') continue;
        arg = verb + wcscspn(verb, L" \t");
        if (*arg) *arg++ = 0;
        while (*arg == L' ' || *arg == L'\t') arg++;
        for (len = wcslen(arg); len && (arg[len - 1] == L' ' || arg[len - 1] == L'\t'); ) arg[--len] = 0;

        if (!wcscmp(verb, L"net")) {
            if (!wcscmp(arg, L"all")) msg->NetMode = GSW_NET_ALL;
            else if (!wcscmp(arg, L"internet")) msg->NetMode = GSW_NET_INTERNET;
            else if (!wcscmp(arg, L"none")) msg->NetMode = GSW_NET_NONE;
            else goto bad;
            continue;
        }
        for (i = 0; i < ARRAYSIZE(verbs) && wcscmp(verb, verbs[i].verb); i++) ;
        if (i == ARRAYSIZE(verbs) || msg->Count == GSW_MAX_RULES) goto bad;
        if (!ExpandEnvironmentStrings(arg, full, 1024)) goto bad;
        if (!(verbs[i].kind == GSW_KIND_REG ? RegPath(full, nt, 1024) : FilePath(full, nt, 1024))) goto bad;
        len = wcslen(nt);
        if (len && nt[len - 1] == L'\\') nt[--len] = 0;
        if (!len || len > GSW_MAX_PATH) goto bad;
        r = &msg->Rules[msg->Count++];
        r->Kind = verbs[i].kind;
        r->Class = verbs[i].cls;
        r->Length = (unsigned int)len;
        wmemcpy(r->Path, nt, len);
    }
    fclose(f);
    Send(msg, (DWORD)(FIELD_OFFSET(GSW_POLICY_MSG, Rules) + msg->Count * sizeof(GSW_RULE)), NULL, 0);
    wprintf(L"loaded %u rules\n", msg->Count);
    free(msg);
    return;
bad:
    fwprintf(stderr, L"policy line %d not understood; nothing loaded\n", number);
    exit(1);
}

static void Isolate(DWORD pid)
{
    GSW_ISOLATE_MSG m = { { GSW_CMD_ISOLATE }, pid };
    Send(&m, sizeof(m), NULL, 0);
}

/* Start a program with the desktop user's (unelevated) token, isolated before its first instruction. */
static void Run(int argc, wchar_t **argv)
{
    static wchar_t cmd[32767];
    HANDLE shell, token, primary;
    STARTUPINFO si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    DWORD shellPid = 0;
    size_t used = 0;
    int i;

    /* Quoting is simple: arguments containing quotes are not supported. */
    for (i = 0; i < argc; i++) {
        int n = _snwprintf_s(cmd + used, ARRAYSIZE(cmd) - used, _TRUNCATE, L"%ls\"%ls\"", i ? L" " : L"", argv[i]);
        if (n < 0) Die(L"command line", ERROR_INSUFFICIENT_BUFFER);
        used += n;
    }
    GetWindowThreadProcessId(GetShellWindow(), &shellPid);
    shell = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid);
    if (!shell || !OpenProcessToken(shell, TOKEN_DUPLICATE, &token) ||
        !DuplicateTokenEx(token, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &primary))
        Die(L"getting desktop user token", GetLastError());
    if (!CreateProcessWithTokenW(primary, LOGON_WITH_PROFILE, NULL, cmd, CREATE_SUSPENDED, NULL, NULL, &si, &pi))
        Die(L"starting program", GetLastError());
    {
        GSW_ISOLATE_MSG m = { { GSW_CMD_ISOLATE }, pi.dwProcessId };
        DWORD got;
        HRESULT hr = FilterSendMessage(gPort, &m, sizeof(m), NULL, 0, &got);
        if (FAILED(hr)) { TerminateProcess(pi.hProcess, 1); Die(L"isolating", (unsigned long)hr); }
    }
    ResumeThread(pi.hThread);
    wprintf(L"isolated pid %lu\n", pi.dwProcessId);
}

static void Log(void)
{
    static const wchar_t *kinds[] = { L"?", L"file", L"registry", L"network", L"process" };
    GSW_HEADER h = { GSW_CMD_GET_LOG };
    static GSW_LOG_REPLY r;
    unsigned int i, n, start;
    Send(&h, sizeof(h), &r, sizeof(r));
    n = r.Total < GSW_LOG_ENTRIES ? r.Total : GSW_LOG_ENTRIES;
    start = r.Total - n;
    for (i = 0; i < n; i++) {
        GSW_LOG_ENTRY *e = &r.Entries[(start + i) % GSW_LOG_ENTRIES];
        wprintf(L"pid %u  %ls  %.*ls\n", e->Pid, kinds[e->Kind < 5 ? e->Kind : 0], GSW_MAX_PATH, e->Path);
    }
    wprintf(L"%u denials since load\n", r.Total);
}

int wmain(int argc, wchar_t **argv)
{
    HRESULT hr;
    if (argc < 2) goto usage;
    hr = FilterConnectCommunicationPort(GSW_PORT_NAME, 0, NULL, 0, NULL, &gPort);
    if (FAILED(hr)) Die(L"connecting to driver (loaded? elevated?)", (unsigned long)hr);
    if (!wcscmp(argv[1], L"apply") && argc == 3) Apply(argv[2]);
    else if (!wcscmp(argv[1], L"run") && argc >= 3) Run(argc - 2, argv + 2);
    else if (!wcscmp(argv[1], L"isolate") && argc == 3) Isolate(wcstoul(argv[2], NULL, 10));
    else if (!wcscmp(argv[1], L"log") && argc == 2) Log();
    else goto usage;
    CloseHandle(gPort);
    return 0;
usage:
    fwprintf(stderr, L"usage: gswctl apply <policy.txt> | run <program.exe> [args] | isolate <pid> | log\n");
    return 1;
}

/* gswctl: load policy, launch or mark isolated processes, show denials. Run elevated. */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <fltuser.h>
#include <sddl.h>
#include <winsafer.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <wctype.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <aclapi.h>
#include "../shared/protocol.h"

static HANDLE gPort;

static void Die(const wchar_t *what, unsigned long code)
{ fwprintf(stderr, L"%ls failed (0x%08lx)\n", what, code); exit(1); }

static BOOL Managed(const wchar_t *name, DWORD *value);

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

/* rule path in kernel form, or 0 */
/* FNV-1a of the lower-cased path: stays the same when the policy is edited */
static unsigned int AppId(const wchar_t *path, size_t len)
{
    unsigned int h = 2166136261u;
    size_t i;
    for (i = 0; i < len; i++) h = (h ^ towlower(path[i])) * 16777619u;
    return h ? h : 1;
}

static size_t KernelPath(unsigned int kind, const wchar_t *arg, wchar_t *nt, size_t cap)
{
    wchar_t full[1024];
    size_t len;
    if (kind == GSW_KIND_PIPE) {
        /* a pipe is named, not located */
        if (!*arg || _snwprintf_s(nt, cap, _TRUNCATE, L"\\Device\\NamedPipe\\%ls", arg) < 0) return 0;
        len = wcslen(nt);
        return len <= GSW_MAX_PATH ? len : 0;
    }
    if (!ExpandEnvironmentStrings(arg, full, 1024)) return 0;
    if (!(kind == GSW_KIND_REG ? RegPath(full, nt, cap) : FilePath(full, nt, cap))) return 0;
    len = wcslen(nt);
    if (len && nt[len - 1] == L'\\') nt[--len] = 0;
    return len <= GSW_MAX_PATH ? len : 0;
}

static int NetMode(const wchar_t *arg)
{
    if (!wcscmp(arg, L"all")) return GSW_NET_ALL;
    if (!wcscmp(arg, L"internet")) return GSW_NET_INTERNET;
    if (!wcscmp(arg, L"none")) return GSW_NET_NONE;
    return -1;
}

static GSW_RULE *AddRule(GSW_POLICY_MSG *msg, unsigned int kind, unsigned int cls, unsigned int app,
                         const wchar_t *path, size_t len)
{
    GSW_RULE *r;
    if (msg->Count == GSW_MAX_RULES || !len) return NULL;
    r = &msg->Rules[msg->Count++];
    r->Kind = kind;
    r->Class = cls;
    r->App = app;
    r->Length = (unsigned int)len;
    wmemcpy(r->Path, path, len);
    return r;
}

#define POLICY_KEY L"SOFTWARE\\Policies\\GSW"

/* A value set by Group Policy (or an administrator) under HKLM\SOFTWARE\Policies\GSW. */
static BOOL Managed(const wchar_t *name, DWORD *value)
{
    DWORD size = sizeof(*value);
    return RegGetValue(HKEY_LOCAL_MACHINE, POLICY_KEY, name, RRF_RT_REG_DWORD, NULL, value, &size) == ERROR_SUCCESS;
}

typedef struct {
    GSW_POLICY_MSG *msg;
    unsigned int app, apps;
    GSW_RULE *program; /* rule of the app block being read */
    wchar_t writable[64][MAX_PATH]; /* folders isolated programs may write */
    int writables;
} PARSE;

/* One policy line. FALSE if it is not understood. */
static BOOL PolicyLine(PARSE *s, wchar_t *line)
{
    static const struct { const wchar_t *verb; GSW_KIND kind; GSW_CLASS cls; } verbs[] = {
        { L"writable", GSW_KIND_FILE, GSW_CLASS_WRITABLE }, { L"readonly", GSW_KIND_FILE, GSW_CLASS_READONLY },
        { L"secret", GSW_KIND_FILE, GSW_CLASS_SECRET }, { L"redirect-path", GSW_KIND_FILE, GSW_CLASS_REDIRECT },
        { L"isolate", GSW_KIND_PROGRAM, GSW_CLASS_ISOLATE }, { L"pipe-secret", GSW_KIND_PIPE, GSW_CLASS_SECRET },
        { L"reg-writable", GSW_KIND_REG, GSW_CLASS_WRITABLE }, { L"reg-readonly", GSW_KIND_REG, GSW_CLASS_READONLY },
        { L"reg-secret", GSW_KIND_REG, GSW_CLASS_SECRET },
    };
    GSW_POLICY_MSG *msg = s->msg;
    wchar_t nt[1024];
    wchar_t *verb = line, *arg;
    size_t i, len;

    line[wcscspn(line, L"\r\n")] = 0;
    while (*verb == L' ' || *verb == L'\t') verb++;
    if (!*verb || *verb == L'#') return TRUE;
    arg = verb + wcscspn(verb, L" \t");
    if (*arg) *arg++ = 0;
    while (*arg == L' ' || *arg == L'\t') arg++;
    for (len = wcslen(arg); len && (arg[len - 1] == L' ' || arg[len - 1] == L'\t'); ) arg[--len] = 0;

    /* enforced by user-mode job limits, not by the driver */
    if (!wcscmp(verb, L"clipboard") || !wcscmp(verb, L"windows"))
        return !wcscmp(arg, L"block") || !wcscmp(arg, L"allow");
    if (!wcscmp(verb, L"ui")) {
        if (!s->program || (wcscmp(arg, L"block") && wcscmp(arg, L"allow"))) return FALSE;
        if (!wcscmp(arg, L"allow")) s->program->Net |= GSW_PROGRAM_BROWSER;
    } else if (!wcscmp(verb, L"level")) {
        if (!wcscmp(arg, L"manual")) msg->Level = GSW_LEVEL_MANUAL;
        else if (!wcscmp(arg, L"listed")) msg->Level = GSW_LEVEL_LISTED;
        else if (!wcscmp(arg, L"all")) msg->Level = GSW_LEVEL_ALL;
        else return FALSE;
    } else if (!wcscmp(verb, L"keyboard")) {
        if (!wcscmp(arg, L"block")) msg->Keys = 1;
        else if (!wcscmp(arg, L"allow")) msg->Keys = 0;
        else return FALSE;
    } else if (!wcscmp(verb, L"low-integrity") || !wcscmp(verb, L"isolate-on-open") || !wcscmp(verb, L"copy-marks") ||
               !wcscmp(verb, L"block-untrusted-libraries")) {
        unsigned int *field = verb[0] == L'l' ? &msg->LowIntegrity
                            : verb[0] == L'i' ? &msg->IsolateOnOpen : verb[0] == L'b' ? &msg->LibraryGuard : &msg->CopyMarks;
        if (!wcscmp(arg, L"on")) *field = 1;
        else if (!wcscmp(arg, L"off")) *field = 0;
        else return FALSE;
    } else if (!wcscmp(verb, L"untrusted-origins")) {
        if (!wcscmp(arg, L"on")) msg->Origins = 1;
        else if (!wcscmp(arg, L"off")) msg->Origins = 0;
        else return FALSE;
    } else if (!wcscmp(verb, L"popups") || !wcscmp(verb, L"ask")) {
        return !wcscmp(arg, L"on") || !wcscmp(arg, L"off"); /* used by the tray only */
    } else if (!wcscmp(verb, L"trust-microsoft")) {
        if (!wcscmp(arg, L"on")) msg->TrustMicrosoft = 1;
        else if (!wcscmp(arg, L"off")) msg->TrustMicrosoft = 0;
        else return FALSE;
    } else if (!wcscmp(verb, L"trust-publisher")) {
        if (s->program || !*arg) return FALSE;
        msg->Publishers = 1;
    } else if (!wcscmp(verb, L"hash")) {
        /* hash <always|never> <sha256> <size> <name for people> */
        wchar_t mode[8], hex[80], *end;
        unsigned long long size;
        int used = 0;
        GSW_RULE *r;
        if (s->program || swscanf_s(arg, L"%7ls %79ls %n", mode, 8, hex, 80, &used) != 2 || wcslen(hex) != 64 ||
            wcsspn(hex, L"0123456789abcdefABCDEF") != 64 || (wcscmp(mode, L"always") && wcscmp(mode, L"never")))
            return FALSE;
        size = _wcstoui64(arg + used, &end, 10);
        if (end == arg + used || !size || size > 0xFFFFFFFFull) return FALSE;
        r = AddRule(msg, GSW_KIND_HASH, wcscmp(mode, L"never") ? GSW_CLASS_ISOLATE : GSW_CLASS_NEVER,
                    (unsigned int)size, hex, 64);
        return r != NULL;
    } else if (!wcscmp(verb, L"redirect")) {
        if (!wcscmp(arg, L"on")) msg->Redirect = 1;
        else if (!wcscmp(arg, L"off")) msg->Redirect = 0;
        else return FALSE;
    } else if (!wcscmp(verb, L"net")) {
        int mode = NetMode(arg);
        if (mode < 0) return FALSE;
        if (s->program) s->program->Net = (s->program->Net & GSW_PROGRAM_BROWSER) | ((unsigned int)mode + 1);
        else msg->NetMode = (unsigned int)mode;
    } else if (!wcscmp(verb, L"app")) {
        wchar_t *path = arg + wcscspn(arg, L" \t");
        GSW_CLASS cls;
        if (s->program || !*path || s->apps == GSW_MAX_APPS) return FALSE;
        *path++ = 0;
        while (*path == L' ' || *path == L'\t') path++;
        if (!wcscmp(arg, L"always")) cls = GSW_CLASS_ISOLATE;
        else if (!wcscmp(arg, L"never")) cls = GSW_CLASS_NEVER;
        else if (!wcscmp(arg, L"normal")) cls = GSW_CLASS_DEFAULT;
        else return FALSE;
        s->apps++;
        len = KernelPath(GSW_KIND_PROGRAM, path, nt, 1024);
        s->app = AppId(nt, len);
        s->program = AddRule(msg, GSW_KIND_PROGRAM, cls, s->app, nt, len);
        return s->program != NULL;
    } else if (!wcscmp(verb, L"end")) {
        if (!s->program) return FALSE;
        s->program = NULL;
        s->app = 0;
    } else {
        for (i = 0; i < ARRAYSIZE(verbs) && wcscmp(verb, verbs[i].verb); i++) ;
        if (i == ARRAYSIZE(verbs) || (s->program && verbs[i].kind == GSW_KIND_PROGRAM)) return FALSE;
        if (!wcscmp(verb, L"writable") && s->writables < (int)ARRAYSIZE(s->writable)) {
            DWORD n = ExpandEnvironmentStrings(arg, s->writable[s->writables], MAX_PATH);
            if (n && n <= MAX_PATH) s->writables++;
        }
        len = KernelPath(verbs[i].kind, arg, nt, 1024);
        return AddRule(msg, verbs[i].kind, verbs[i].cls, s->app, nt, len) != NULL;
    }
    return TRUE;
}

/* Calls use for each line listed under Policies\GSW\Rules. */
static void ManagedRules(void (*use)(wchar_t *line, void *context), void *context)
{
    HKEY key;
    DWORD i;
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, POLICY_KEY L"\\Rules", 0, KEY_READ, &key) != ERROR_SUCCESS) return;
    for (i = 0; i < 1000; i++) {
        wchar_t name[256], data[1024] = { 0 };
        DWORD nameLen = 256, size = sizeof(data) - sizeof(wchar_t), type = 0;
        LSTATUS r = RegEnumValue(key, i, name, &nameLen, NULL, &type, (BYTE *)data, &size);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r == ERROR_SUCCESS && type == REG_SZ) use(data, context);
    }
    RegCloseKey(key);
}

static void ManagedRule(wchar_t *line, void *context)
{
    PARSE *s = context;
    wchar_t copy[1024];
    wcscpy_s(copy, 1024, line);
    /* single rules only; a bad one is reported and skipped, so it cannot stop protection */
    if (!_wcsnicmp(line, L"app ", 4) || !PolicyLine(s, line))
        fwprintf(stderr, L"warning: Group Policy rule not understood: %ls\n", copy);
}

/* Group Policy wins over policy.txt. */
static void ApplyManaged(PARSE *s)
{
    DWORD v;
    ManagedRules(ManagedRule, s);
    if (Managed(L"Level", &v) && v <= GSW_LEVEL_ALL) s->msg->Level = v;
    if (Managed(L"Network", &v) && v <= GSW_NET_NONE) s->msg->NetMode = v;
    if (Managed(L"Redirect", &v)) s->msg->Redirect = v != 0;
    if (Managed(L"BlockKeyboard", &v)) s->msg->Keys = v != 0;
    if (Managed(L"TrustMicrosoft", &v)) s->msg->TrustMicrosoft = v != 0;
    if (Managed(L"UntrustedOrigins", &v)) s->msg->Origins = v != 0;
}

/* Windows stops a low integrity program from writing to ordinary folders, whatever our rules
   say, so the folders isolated programs may write have to be marked low too. We remember
   which ones we marked, in a key isolated programs cannot change, and undo it afterwards. */
#define LOW_KEY L"Software\\ModernGesWall\\LowFolders"

static BOOL SetFolderLevel(wchar_t *folder, const wchar_t *sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL sacl = NULL;
    BOOL present = FALSE, defaulted, ok = FALSE;
    if (ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, SDDL_REVISION_1, &sd, NULL) &&
        GetSecurityDescriptorSacl(sd, &present, &sacl, &defaulted) && present)
        ok = SetNamedSecurityInfo(folder, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
                                  NULL, NULL, NULL, sacl) == ERROR_SUCCESS;
    if (sd) LocalFree(sd);
    return ok;
}

/* s is only read when low is TRUE */
static void MarkFolders(PARSE *s, BOOL low)
{
    wchar_t profile[MAX_PATH], name[MAX_PATH], localLow[MAX_PATH];
    HKEY key;
    DWORD size, one = 1;
    int i;
    size_t n;
    if (RegCreateKeyEx(HKEY_CURRENT_USER, LOW_KEY, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &key, NULL) != ERROR_SUCCESS)
        return;
    /* first undo what an earlier policy marked */
    for (;;) {
        size = MAX_PATH;
        if (RegEnumValue(key, 0, name, &size, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        /* the uninstaller runs this with administrator rights: stay inside the profile */
        if (GetEnvironmentVariable(L"USERPROFILE", profile, MAX_PATH) &&
            !_wcsnicmp(name, profile, wcslen(profile)) && name[wcslen(profile)] == L'\\' && !wcsstr(name, L"\\.."))
            SetFolderLevel(name, L"S:(ML;;NW;;;ME)");
        if (RegDeleteValue(key, name) != ERROR_SUCCESS) break;
    }
    if (low && GetEnvironmentVariable(L"USERPROFILE", profile, MAX_PATH) &&
        ExpandEnvironmentStrings(L"%USERPROFILE%\\AppData\\LocalLow", localLow, MAX_PATH)) {
        n = wcslen(profile);
        for (i = 0; i < s->writables; i++) {
            wchar_t *folder = s->writable[i];
            DWORD attributes = GetFileAttributes(folder);
            /* only folders inside the user's own profile; LocalLow is low already */
            if (_wcsnicmp(folder, profile, n) || folder[n] != L'\\' || !_wcsicmp(folder, localLow) ||
                attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY))
                continue;
            /* recorded first, so an interruption still gets undone */
            RegSetValueEx(key, folder, 0, REG_DWORD, (const BYTE *)&one, sizeof(one));
            if (!SetFolderLevel(folder, L"S:(ML;CI;NW;;;LW)"))
                fwprintf(stderr, L"warning: could not mark %ls for low integrity\n", folder);
        }
    }
    RegCloseKey(key);
}

/* Lines: "<verb> <value>", "app <always|never|normal> <program>" ... "end", # comments. */
static void Apply(const wchar_t *file)
{
    size_t size = FIELD_OFFSET(GSW_POLICY_MSG, Rules) + GSW_MAX_RULES * sizeof(GSW_RULE);
    GSW_POLICY_MSG *msg = calloc(1, size);
    wchar_t line[1024], nt[1024], store[MAX_PATH];
    PARSE s = { 0 };
    FILE *f;
    int number = 0;

    if (!msg || _wfopen_s(&f, file, L"rt, ccs=UTF-8")) Die(L"opening policy", GetLastError());
    msg->Header.Command = GSW_CMD_SET_POLICY;
    msg->NetMode = GSW_NET_INTERNET;
    msg->Level = GSW_LEVEL_ALL;
    msg->Keys = 1;
    msg->CopyMarks = 1;
    s.msg = msg;
    /* system management pipes, closed whatever the file says */
    {
        static const wchar_t *pipes[] = { L"pipe-secret svcctl", L"pipe-secret atsvc", L"pipe-secret winreg" };
        int i;
        for (i = 0; i < (int)ARRAYSIZE(pipes); i++) {
            wcscpy_s(line, ARRAYSIZE(line), pipes[i]);
            if (!PolicyLine(&s, line)) Die(L"built-in rules", ERROR_INVALID_DATA);
        }
    }

    while (fgetws(line, 1024, f)) {
        number++;
        if (!PolicyLine(&s, line)) goto bad;
    }
    if (s.program) goto bad;
    fclose(f);
    ApplyManaged(&s);

    /* the store for redirected files lives in the user's own profile */
    if (ExpandEnvironmentStrings(L"%LOCALAPPDATA%\\GswRedirect", store, MAX_PATH)) {
        CreateDirectory(store, NULL);
        if (FilePath(store, nt, 1024) && wcslen(nt) < GSW_MAX_PATH) {
            msg->RootLength = (unsigned int)wcslen(nt);
            wmemcpy(msg->Root, nt, msg->RootLength);
        }
    }
    Send(msg, (DWORD)(FIELD_OFFSET(GSW_POLICY_MSG, Rules) + msg->Count * sizeof(GSW_RULE)), NULL, 0);
    MarkFolders(&s, msg->LowIntegrity != 0);
    /* private copies must be writable by the programs they belong to */
    if (msg->RootLength)
        SetFolderLevel(store, msg->LowIntegrity ? L"S:(ML;OICI;NW;;;LW)" : L"S:(ML;OICI;NW;;;ME)");
    wprintf(L"loaded %u rules\n", msg->Count);
    free(msg);
    return;
bad:
    fwprintf(stderr, L"policy line %d not understood; nothing loaded\n", number);
    exit(1);
}


/* UI limits from policy.txt beside this program; both are blocked unless a line says
   allow. *exempt is set if the entry for this program says "ui allow". */
static DWORD UiLimits(const wchar_t *program, BOOL *exempt)
{
    DWORD clip = JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
    DWORD wins = JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
                 JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
                 JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS;
    wchar_t path[MAX_PATH], line[1024], entry[1024], *slash;
    BOOL inApp = FALSE, ours = FALSE;
    FILE *f;
    DWORD n = GetModuleFileName(NULL, path, MAX_PATH);
    *exempt = FALSE;
    if (!n || n >= MAX_PATH || !(slash = wcsrchr(path, L'\\'))) return clip | wins;
    if (wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - path), L"policy.txt") ||
        _wfopen_s(&f, path, L"rt, ccs=UTF-8"))
        return clip | wins;
    while (fgetws(line, 1024, f)) {
        wchar_t *verb = line, *arg;
        size_t len;
        line[wcscspn(line, L"\r\n")] = 0;
        while (*verb == L' ' || *verb == L'\t') verb++;
        arg = verb + wcscspn(verb, L" \t");
        if (*arg) *arg++ = 0;
        while (*arg == L' ' || *arg == L'\t') arg++;
        for (len = wcslen(arg); len && (arg[len - 1] == L' ' || arg[len - 1] == L'\t'); ) arg[--len] = 0;
        if (!wcscmp(verb, L"app")) {
            wchar_t *file = arg + wcscspn(arg, L" \t");
            while (*file == L' ' || *file == L'\t') file++;
            inApp = TRUE;
            ours = ExpandEnvironmentStrings(file, entry, 1024) && !_wcsicmp(entry, program);
        } else if (!wcscmp(verb, L"end")) {
            inApp = ours = FALSE;
        } else if (!wcscmp(verb, L"ui")) {
            if (ours && !wcscmp(arg, L"allow")) *exempt = TRUE;
        } else if (!inApp && !wcscmp(arg, L"allow")) {
            if (!wcscmp(verb, L"clipboard")) clip = 0;
            if (!wcscmp(verb, L"windows")) wins = 0;
        }
    }
    fclose(f);
    {
        DWORD v;
        if (Managed(L"BlockClipboard", &v))
            clip = v ? JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD : 0;
        if (Managed(L"BlockWindows", &v))
            wins = v ? JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
                       JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
                       JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS : 0;
    }
    return clip | wins;
}

static BOOL Limit(const wchar_t *jobName, HANDLE process, JOBOBJECT_BASIC_UI_RESTRICTIONS *ui)
{
    HANDLE job = CreateJobObject(NULL, jobName);
    BOOL ok;
    DWORD error;
    if (!job) return FALSE;
    ok = SetInformationJobObject(job, JobObjectBasicUIRestrictions, ui, sizeof(*ui)) &&
         AssignProcessToJobObject(job, process);
    error = GetLastError();
    CloseHandle(job); /* the job lives as long as its processes */
    SetLastError(error);
    return ok;
}

/* One job shared by all isolated programs; the tray keeps its name alive. A program
   that was already in a job (Store apps are) leaves the shared one nested, and Windows
   then refuses its limits, so fall back to a job of this program's own. */
static BOOL Restrict(HANDLE process, const wchar_t *program)
{
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = { 0 };
    BOOL exempt;
    ui.UIRestrictionsClass = UiLimits(program, &exempt);
    if (exempt) return TRUE; /* what it launches is in no job, so the tray restricts it */
    if (!ui.UIRestrictionsClass) return TRUE;
    return Limit(L"Local\\GswUiJob", process, &ui) || Limit(NULL, process, &ui);
}

static void *TokenData(HANDLE token, TOKEN_INFORMATION_CLASS what)
{
    DWORD size = 0;
    void *data;
    GetTokenInformation(token, what, NULL, 0, &size);
    data = size ? malloc(size) : NULL;
    if (!data || !GetTokenInformation(token, what, data, size, &size))
        Die(L"reading the sign-in token", GetLastError());
    return data;
}

/* TRUE if the desktop itself has administrator rights (UAC off, built-in Administrator) */
static BOOL IsPowerful(HANDLE process)
{
    HANDLE token;
    TOKEN_ELEVATION elevation = { 0 };
    TOKEN_MANDATORY_LABEL *label;
    DWORD got, level;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token) ||
        !GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &got))
        Die(L"checking the desktop's rights", GetLastError());
    label = TokenData(token, TokenIntegrityLevel);
    level = *GetSidSubAuthority(label->Label.Sid, *GetSidSubAuthorityCount(label->Label.Sid) - 1);
    free(label);
    CloseHandle(token);
    return elevation.TokenIsElevated || level > SECURITY_MANDATORY_MEDIUM_RID;
}

static BOOL SameUser(HANDLE process)
{
    HANDLE theirs, own;
    TOKEN_USER *a, *b;
    BOOL same;
    if (!OpenProcessToken(process, TOKEN_QUERY, &theirs) ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &own))
        Die(L"checking who is signed in", GetLastError());
    a = TokenData(theirs, TokenUser);
    b = TokenData(own, TokenUser);
    same = EqualSid(a->User.Sid, b->User.Sid);
    free(a);
    free(b);
    CloseHandle(theirs);
    CloseHandle(own);
    return same;
}

/* Whether to start a program from a cut-down copy of our own sign-in. A child of an elevated
   desktop would be elevated, so then we must. Otherwise programs start as a child of the
   desktop, except Edge: started that way from an administrator tool it has been seen to stop
   at once. */
static BOOL UseOwnToken(HANDLE shell, const wchar_t *program)
{
    const wchar_t *name = wcsrchr(program, L'\\');
    if (IsPowerful(shell)) return TRUE;
    return !_wcsicmp(name ? name + 1 : program, L"msedge.exe") &&
           IsPowerful(GetCurrentProcess()) && SameUser(shell);
}

/* A copy of our own sign-in without administrator rights: the Administrators group is
   deny-only, privileges are removed and integrity is Medium. */
/* Which way of removing rights; 1 is what "run" uses, the others exist for token-test. */
static int gToken = 1;

static HANDLE LimitedToken(SECURITY_ATTRIBUTES *sa)
{
    HANDLE own, token;
    BYTE admins[SECURITY_MAX_SID_SIZE], medium[SECURITY_MAX_SID_SIZE];
    DWORD adminsSize = sizeof(admins), mediumSize = sizeof(medium), i;
    SID_AND_ATTRIBUTES disable = { admins, 0 };
    TOKEN_MANDATORY_LABEL label = { { medium, SE_GROUP_INTEGRITY } };
    TOKEN_OWNER owner;
    TOKEN_DEFAULT_DACL dacl = { 0 };
    TOKEN_USER *user;
    TOKEN_GROUPS *groups;
    wchar_t *userText = NULL, *logonText = NULL, sddl[512];
    BOOL present = FALSE, defaulted;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY |
                          TOKEN_ADJUST_DEFAULT, &own) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &adminsSize) ||
        !CreateWellKnownSid(WinMediumLabelSid, NULL, medium, &mediumSize) ||
        (gToken == 6 ? !DuplicateTokenEx(own, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &token)
         : gToken != 4 && !CreateRestrictedToken(own, (gToken == 5 ? 0 : DISABLE_MAX_PRIVILEGE) | LUA_TOKEN,
                                                 1, &disable, 0, NULL, 0, NULL, &token)))
        Die(L"removing administrator rights", GetLastError());
    if (gToken == 4) { /* the "basic user" token Windows itself builds */
        SAFER_LEVEL_HANDLE level;
        if (!SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, &level, NULL) ||
            !SaferComputeTokenFromLevel(level, own, &token, 0, NULL))
            Die(L"removing administrator rights", GetLastError());
        SaferCloseLevel(level);
    }

    /* an administrator's default permissions would lock the program out of its own objects */
    user = TokenData(own, TokenUser);
    groups = TokenData(own, TokenGroups);
    for (i = 0; i < groups->GroupCount; i++)
        if ((groups->Groups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
            ConvertSidToStringSid(groups->Groups[i].Sid, &logonText);
    if (!ConvertSidToStringSid(user->User.Sid, &userText))
        Die(L"naming the user", GetLastError());
    _snwprintf_s(sddl, ARRAYSIZE(sddl), _TRUNCATE, L"D:(A;;GA;;;%ls)(A;;GA;;;SY)", userText);
    if (logonText) {
        size_t n = wcslen(sddl);
        _snwprintf_s(sddl + n, ARRAYSIZE(sddl) - n, _TRUNCATE, L"(A;;GXGR;;;%ls)", logonText);
    }
    sa->nLength = sizeof(*sa);
    sa->bInheritHandle = FALSE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, SDDL_REVISION_1,
            &sa->lpSecurityDescriptor, NULL) ||
        !GetSecurityDescriptorDacl(sa->lpSecurityDescriptor, &present, &dacl.DefaultDacl, &defaulted))
        Die(L"setting permissions", GetLastError());
    owner.Owner = user->User.Sid;
    if ((gToken != 2 && gToken != 6 &&
         (!SetTokenInformation(token, TokenOwner, &owner, sizeof(owner)) ||
          !SetTokenInformation(token, TokenDefaultDacl, &dacl, sizeof(dacl)))) ||
        !SetTokenInformation(token, TokenIntegrityLevel, &label,
                             sizeof(label) + GetLengthSid(medium)))
        Die(L"removing administrator rights", GetLastError());
    LocalFree(userText);
    LocalFree(logonText);
    free(user);
    free(groups);
    CloseHandle(own);
    return token; /* sa is used until the program has started */
}

static void StartFailed(void)
{
    DWORD error = GetLastError();
    if (error == ERROR_ELEVATION_REQUIRED) {
        fwprintf(stderr, L"It needs administrator rights, so it cannot run isolated.\n");
        exit(1);
    }
    Die(L"Starting the program", error);
}

static void IsolationFailed(HRESULT hr)
{
    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)) {
        fwprintf(stderr, L"It has administrator rights, so it cannot be isolated.\n");
        exit(1);
    }
    Die(L"isolating", (unsigned long)hr);
}

static void Isolate(DWORD pid)
{
    GSW_ISOLATE_MSG m = { { GSW_CMD_ISOLATE }, pid };
    DWORD got;
    HRESULT hr = FilterSendMessage(gPort, &m, sizeof(m), NULL, 0, &got);
    if (FAILED(hr)) IsolationFailed(hr);
}

/* Start a program without administrator rights, isolated before it runs. */
/* isolate = FALSE is a diagnostic: start it the same way, without administrator rights,
   but with no isolation, to tell launch problems from rule problems. */
static void Run(int argc, wchar_t **argv, BOOL isolate)
{
    static wchar_t cmd[32767];
    wchar_t home[MAX_PATH];
    HANDLE shell;
    STARTUPINFOEX si = { 0 };
    PROCESS_INFORMATION pi;
    SIZE_T attrSize = 0;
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
    shell = OpenProcess(PROCESS_CREATE_PROCESS | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid);
    if (!shell) Die(L"opening the desktop shell", GetLastError());

    si.StartupInfo.cb = sizeof(si);
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = malloc(attrSize);
    if (!si.lpAttributeList || !InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize) ||
        !UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
                                   &shell, sizeof(shell), NULL, NULL))
        Die(L"preparing program start", GetLastError());
    if (!GetEnvironmentVariable(L"USERPROFILE", home, MAX_PATH)) wcscpy_s(home, MAX_PATH, L"C:\\");
    if (!isolate)
        wprintf(L"Way of starting: %ls\n", UseOwnToken(shell, argv[0]) ? L"reduced rights" : L"child of the desktop");
    if (UseOwnToken(shell, argv[0])) {
        SECURITY_ATTRIBUTES sa = { 0 };
        STARTUPINFO plain = { sizeof(plain) };
        HANDLE token = LimitedToken(&sa);
        if (!CreateProcessAsUser(token, NULL, cmd, &sa, &sa, FALSE, CREATE_SUSPENDED | CREATE_NEW_CONSOLE,
                                 NULL, home, &plain, &pi))
            StartFailed();
        CloseHandle(token);
        LocalFree(sa.lpSecurityDescriptor);
    } else if (!CreateProcess(NULL, cmd, NULL, NULL, FALSE,
                              CREATE_SUSPENDED | CREATE_NEW_CONSOLE | EXTENDED_STARTUPINFO_PRESENT,
                              NULL, home, &si.StartupInfo, &pi)) {
        StartFailed();
    }
    if (isolate) {
        GSW_ISOLATE_MSG m = { { GSW_CMD_ISOLATE }, pi.dwProcessId };
        DWORD got;
        HRESULT hr = FilterSendMessage(gPort, &m, sizeof(m), NULL, 0, &got);
        if (FAILED(hr)) { TerminateProcess(pi.hProcess, 1); IsolationFailed(hr); }
    }
    if (isolate && !Restrict(pi.hProcess, argv[0])) {
        DWORD error = GetLastError();
        TerminateProcess(pi.hProcess, 1);
        Die(L"restricting clipboard and windows", error);
    }
    ResumeThread(pi.hThread);
    wprintf(L"%ls pid %lu\n", isolate ? L"isolated" : L"NOT ISOLATED,", pi.dwProcessId);
}

/* Diagnostic: open Edge, NOT isolated, with a fresh profile, its rights removed in way n
   (0 = not removed at all). 4 to 6 are way 1 plus one of the things "run" does differently:
   4 starts it paused, 5 gives it a new console, 6 starts it in the user's folder, 7 does all
   three. */
static void TokenTest(int n)
{
    static wchar_t edge[MAX_PATH], profile[MAX_PATH], cmd[2048], home[MAX_PATH];
    DWORD flags = (n == 4 || n == 7 ? CREATE_SUSPENDED : 0) | (n == 5 || n == 7 ? CREATE_NEW_CONSOLE : 0);
    const wchar_t *folder = NULL;
    STARTUPINFO si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    SECURITY_ATTRIBUTES sa = { 0 };
    BOOL ok;

    ExpandEnvironmentStrings(L"%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe", edge, MAX_PATH);
    ExpandEnvironmentStrings(L"%LOCALAPPDATA%\\GswTest", profile, MAX_PATH);
    _snwprintf_s(cmd, ARRAYSIZE(cmd), _TRUNCATE, L"\"%ls\" \"--user-data-dir=%ls%d-%lu\" --no-first-run",
                 edge, profile, n, GetTickCount());
    if ((n == 6 || n == 7) && GetEnvironmentVariable(L"USERPROFILE", home, MAX_PATH)) folder = home;
    gToken = n > 3 ? 1 : n;
    if (n) {
        HANDLE token = LimitedToken(&sa);
        ok = CreateProcessAsUser(token, NULL, cmd, n == 3 ? NULL : &sa, n == 3 ? NULL : &sa, FALSE, flags,
                                 NULL, folder, &si, &pi);
    } else {
        ok = CreateProcess(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    }
    if (!ok) StartFailed();
    if (flags & CREATE_SUSPENDED) ResumeThread(pi.hThread);
    wprintf(L"Edge started, method %d, NOT ISOLATED, pid %lu\n", n, pi.dwProcessId);
}

static void Diag(int argc, wchar_t **argv)
{
    static const wchar_t *names[] = { L"files", L"registry", L"network", L"handles", L"labels" };
    GSW_DIAG_MSG m = { { GSW_CMD_DIAG }, 0 };
    int i, n;
    for (i = 0; i < argc; i++) {
        if (!wcscmp(argv[i], L"all")) m.Off = 31;
        else if (wcscmp(argv[i], L"off")) {
            for (n = 0; n < 5 && wcscmp(argv[i], names[n]); n++) ;
            if (n == 5) Die(L"choose files, registry, network, handles, labels, all or off; reading that", 87);
            m.Off |= 1u << n;
        }
    }
    Send(&m, sizeof(m), NULL, 0);
    if (!m.Off) wprintf(L"Full isolation is back on.\n");
    for (n = 0; n < 5; n++)
        if (m.Off & (1u << n)) wprintf(L"TEST MODE: %ls protection is OFF\n", names[n]);
}

/* Diagnostic: what a keylogger or screen grabber started like this would see. Run it from an
   isolated Command Prompt, then type in another program. It only counts. */
static unsigned int gHooked;

static LRESULT CALLBACK CountKey(int code, WPARAM wparam, LPARAM lparam)
{
    if (code == HC_ACTION && wparam == WM_KEYDOWN) gHooked++;
    return CallNextHookEx(NULL, code, wparam, lparam);
}

static unsigned int gRaw;

static LRESULT CALLBACK RawProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_INPUT) {
        RAWINPUT in;
        UINT size = sizeof(in);
        if (GetRawInputData((HRAWINPUT)lparam, RID_INPUT, &in, &size, sizeof(RAWINPUTHEADER)) != (UINT)-1 &&
            in.header.dwType == RIM_TYPEKEYBOARD && in.data.keyboard.Message == WM_KEYDOWN)
            gRaw++;
    }
    return DefWindowProc(window, message, wparam, lparam);
}

/* a hidden window that asks for every key press, wherever it is typed */
static HWND RawWatch(void)
{
    WNDCLASS wc = { 0 };
    RAWINPUTDEVICE keyboard = { 1, 6, RIDEV_INPUTSINK, NULL };
    wc.lpfnWndProc = RawProc;
    wc.hInstance = GetModuleHandle(NULL);
    wc.lpszClassName = L"GswRawTest";
    RegisterClass(&wc);
    keyboard.hwndTarget = CreateWindow(wc.lpszClassName, L"", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    if (!keyboard.hwndTarget || !RegisterRawInputDevices(&keyboard, 1, sizeof(keyboard))) {
        wprintf(L"Raw input: refused (error %lu)\n", GetLastError());
        return NULL;
    }
    return keyboard.hwndTarget;
}

/* Reads pixels from the screen, or from one window, and says how many were not black.
   Nothing is kept or saved. */
static void ReadPixels(const wchar_t *what, HWND window)
{
    enum { SIDE = 200 };
    static DWORD pixels[SIDE * SIDE];
    BITMAPINFO info = { { sizeof(BITMAPINFOHEADER), SIDE, -SIDE, 1, 32, BI_RGB } };
    HDC screen = GetDC(NULL), memory;
    HBITMAP bitmap, old;
    BOOL ok;
    unsigned int i, lit = 0;
    if (!screen) {
        wprintf(L"%ls: refused (no screen, error %lu)\n", what, GetLastError());
        return;
    }
    memory = CreateCompatibleDC(screen);
    bitmap = CreateCompatibleBitmap(screen, SIDE, SIDE);
    old = SelectObject(memory, bitmap);
    ok = window ? PrintWindow(window, memory, 2 /* full content */)
                : BitBlt(memory, 0, 0, SIDE, SIDE, screen, (GetSystemMetrics(SM_CXSCREEN) - SIDE) / 2,
                         (GetSystemMetrics(SM_CYSCREEN) - SIDE) / 2, SRCCOPY | CAPTUREBLT);
    SelectObject(memory, old);
    if (!ok || !GetDIBits(screen, bitmap, 0, SIDE, pixels, &info, DIB_RGB_COLORS)) {
        wprintf(L"%ls: refused (error %lu)\n", what, GetLastError());
    } else {
        for (i = 0; i < SIDE * SIDE; i++) if (pixels[i] & 0x00FFFFFF) lit++;
        wprintf(L"%ls: %ls (%u of %u pixels not black)\n", what, lit ? L"READ" : L"only black", lit,
                SIDE * SIDE);
    }
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(NULL, screen);
}

/* the window the user has been typing in, if it is another program's */
static void ReadOtherWindow(void)
{
    HWND window = GetForegroundWindow();
    DWORD pid = 0;
    if (window) GetWindowThreadProcessId(window, &pid);
    if (!window || pid == GetCurrentProcessId() || window == GetConsoleWindow()) {
        wprintf(L"Other program's window: not tested (click into Notepad during the 15 seconds)\n");
        return;
    }
    wprintf(L"The window in front belongs to process %lu.\n", pid);
    ReadPixels(L"Other program's window", window);
}

static void KeyWatch(void)
{
    HWND raw = RawWatch();
    HHOOK hook = SetWindowsHookEx(WH_KEYBOARD_LL, CountKey, GetModuleHandle(NULL), 0);
    ULONGLONG end = GetTickCount64() + 15000;
    unsigned int polled = 0;
    BOOL down[256] = { 0 };
    MSG m;
    int key;
    if (!hook) wprintf(L"Keyboard hook: refused (error %lu)\n", GetLastError());
    wprintf(L"For 15 seconds, click into another program (such as Notepad) and type...\n");
    while (GetTickCount64() < end) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
        while (PeekMessage(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessage(&m);
        for (key = 'A'; key <= 'Z'; key++) {
            BOOL now = (GetAsyncKeyState(key) & 0x8000) != 0;
            if (now && !down[key]) polled++;
            down[key] = now;
        }
    }
    if (hook) {
        wprintf(L"Keyboard hook: saw %u key presses\n", gHooked);
        UnhookWindowsHookEx(hook);
    }
    wprintf(L"Key polling: saw %u letters\n", polled);
    if (raw) {
        wprintf(L"Raw input: saw %u key presses\n", gRaw);
        DestroyWindow(raw);
    }
    ReadPixels(L"Screen", NULL);
    ReadOtherWindow();
}

static void Log(void)
{
    static const wchar_t *kinds[] = { L"?", L"file", L"registry", L"network", L"process",
        L"allowed (Microsoft)", L"allowed (publisher)", L"allowed (policy)",
        L"redirected file", L"redirected registry",
        L"isolated on open", L"library" };
    GSW_HEADER h = { GSW_CMD_GET_LOG };
    static GSW_LOG_REPLY r;
    unsigned int i, n, start;
    Send(&h, sizeof(h), &r, sizeof(r));
    n = r.Total < GSW_LOG_ENTRIES ? r.Total : GSW_LOG_ENTRIES;
    start = r.Total - n;
    for (i = 0; i < n; i++) {
        GSW_LOG_ENTRY *e = &r.Entries[(start + i) % GSW_LOG_ENTRIES];
        wprintf(L"pid %u  %.*ls  %ls  %.*ls\n", e->Pid, GSW_MAX_IMAGE, e->Image, kinds[e->Kind < ARRAYSIZE(kinds) ? e->Kind : 0], GSW_MAX_PATH, e->Path);
    }
    wprintf(L"%u denials since load\n", r.Total);
}

/* The name of whoever signed the file, if the signature is valid and chains to a root
   this computer trusts. *microsoft says whether that root is Microsoft's own. */
static BOOL Signer(HANDLE file, const wchar_t *path, wchar_t *name, DWORD chars, BOOL *microsoft)
{
    WINTRUST_FILE_INFO info = { sizeof(info), path, file, NULL };
    WINTRUST_DATA data = { sizeof(data) };
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    BOOL ok = FALSE;
    *microsoft = FALSE;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    if (WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data) == ERROR_SUCCESS) {
        CRYPT_PROVIDER_DATA *provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        CRYPT_PROVIDER_SGNR *signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : NULL;
        CRYPT_PROVIDER_CERT *cert = signer ? WTHelperGetProvCertFromChain(signer, 0) : NULL;
        CERT_CHAIN_POLICY_PARA para = { sizeof(para) };
        CERT_CHAIN_POLICY_STATUS status = { sizeof(status) };
        if (cert && CertGetNameString(cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, chars) > 1) {
            ok = TRUE;
            *microsoft = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, signer->pChainContext,
                                                          &para, &status) && !status.dwError;
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);
    return ok;
}

typedef struct { const wchar_t *name; BOOL listed; } PUBLISHER;

static void MatchPublisher(wchar_t *line, void *context)
{
    PUBLISHER *p = context;
    size_t len;
    line[wcscspn(line, L"\r\n")] = 0;
    while (*line == L' ' || *line == L'\t') line++;
    if (wcsncmp(line, L"trust-publisher ", 16)) return;
    for (line += 16; *line == L' '; line++) ;
    for (len = wcslen(line); len && (line[len - 1] == L' ' || line[len - 1] == L'\t'); ) line[--len] = 0;
    if (!wcscmp(line, p->name)) p->listed = TRUE;
}

/* named by Group Policy or by policy.txt beside this program */
static BOOL PublisherListed(const wchar_t *name, DWORD *microsoftSetting)
{
    PUBLISHER p = { name, FALSE };
    wchar_t path[MAX_PATH], line[1024], *slash;
    FILE *f;
    DWORD n = GetModuleFileName(NULL, path, MAX_PATH), v;
    *microsoftSetting = 0;
    ManagedRules(MatchPublisher, &p);
    if (n && n < MAX_PATH && (slash = wcsrchr(path, L'\\')) != NULL &&
        !wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - path), L"policy.txt") &&
        !_wfopen_s(&f, path, L"rt, ccs=UTF-8")) {
        while (fgetws(line, 1024, f)) {
            if (!wcsncmp(line, L"trust-microsoft on", 18)) *microsoftSetting = 1;
            if (!wcsncmp(line, L"trust-microsoft off", 19)) *microsoftSetting = 0;
            MatchPublisher(line, &p);
        }
        fclose(f);
    }
    if (Managed(L"TrustMicrosoft", &v)) *microsoftSetting = v != 0;
    return p.listed;
}

/* writing and deleting are refused while we hold this, so what we check is what we mark */
static HANDLE OpenToCheck(const wchar_t *path)
{
    return CreateFile(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
}

/* prints the signer's name, for adding it to the trusted publishers */
static int PrintSigner(const wchar_t *path)
{
    wchar_t name[256];
    char utf8[1024];
    BOOL microsoft;
    HANDLE file = OpenToCheck(path);
    if (file == INVALID_HANDLE_VALUE) return 1;
    if (!Signer(file, path, name, 256, &microsoft)) { CloseHandle(file); return 2; }
    CloseHandle(file);
    if (!WideCharToMultiByte(CP_UTF8, 0, name, -1, utf8, sizeof(utf8), NULL, NULL)) return 1;
    printf("%s\n", utf8);
    return 0;
}

/* Exit 0 if the file was marked as verified, 2 if nothing in the policy trusts its signer. */
static int TrustSigned(const wchar_t *path)
{
    static const wchar_t *microsofts[] = { L"Microsoft Corporation", L"Microsoft Windows",
                                           L"Microsoft Windows Publisher" };
    GSW_LABEL_MSG m = { { GSW_CMD_SET_LABEL } };
    wchar_t name[256];
    DWORD n, got, setting = 0;
    BOOL microsoft;
    HRESULT hr;
    size_t i;
    HANDLE file = OpenToCheck(path);
    if (file == INVALID_HANDLE_VALUE) return 1;
    if (!Signer(file, path, name, 256, &microsoft)) { CloseHandle(file); return 2; }
    if (PublisherListed(name, &setting)) m.Untrusted = 4;
    /* the same roots also sign other vendors' drivers, so the name must be Microsoft's too */
    for (i = 0; microsoft && setting && i < ARRAYSIZE(microsofts); i++)
        if (!wcscmp(name, microsofts[i])) m.Untrusted = 2;
    if (!m.Untrusted) { CloseHandle(file); return 2; }
    n = GetFinalPathNameByHandle(file, m.Path, ARRAYSIZE(m.Path), VOLUME_NAME_NT);
    if (!n || n >= ARRAYSIZE(m.Path)) { CloseHandle(file); return 1; }
    m.Length = n;
    hr = FilterSendMessage(gPort, &m, sizeof(m), NULL, 0, &got);
    CloseHandle(file);
    return FAILED(hr) ? 1 : 0;
}

/* A diagnostic, not isolation: does Windows itself stop a low integrity program from
   asking Explorer to start things? Opens a console that runs the check and stays open. */
static void LowTest(void)
{
    wchar_t cmd[] = L"cmd.exe /k whoami /groups | findstr /c:\"Mandatory Label\" & "
        L"powershell -NoProfile -c \"$ExecutionContext.SessionState.LanguageMode; "
        L"$w=[activator]::CreateInstance([type]::GetTypeFromCLSID('9BA05972-F6A8-11CF-A442-00A0C90A8F39')); "
        L"$w.Item().Document.Application.ShellExecute('notepad.exe')\"";
    SECURITY_ATTRIBUTES sa = { 0 };
    STARTUPINFO si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    BYTE low[SECURITY_MAX_SID_SIZE];
    DWORD lowSize = sizeof(low);
    TOKEN_MANDATORY_LABEL label = { { low, SE_GROUP_INTEGRITY } };
    wchar_t temp[MAX_PATH], home[MAX_PATH];
    HANDLE token = LimitedToken(&sa);

    if (!CreateWellKnownSid(WinLowLabelSid, NULL, low, &lowSize) ||
        !SetTokenInformation(token, TokenIntegrityLevel, &label, sizeof(label) + GetLengthSid(low)))
        Die(L"lowering integrity", GetLastError());
    /* PowerShell restricts itself if it cannot write its temporary folder */
    if (ExpandEnvironmentStrings(L"%USERPROFILE%\\AppData\\LocalLow\\Temp", temp, MAX_PATH)) {
        CreateDirectory(temp, NULL);
        SetEnvironmentVariable(L"TEMP", temp);
        SetEnvironmentVariable(L"TMP", temp);
    }
    if (!GetEnvironmentVariable(L"USERPROFILE", home, MAX_PATH)) wcscpy_s(home, MAX_PATH, L"C:\\");
    if (!CreateProcessAsUser(token, NULL, cmd, &sa, &sa, FALSE, CREATE_NEW_CONSOLE, NULL, home, &si, &pi))
        StartFailed();
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(token);
    LocalFree(sa.lpSecurityDescriptor);
}

/* Run inside an isolated Command Prompt: tries known ways of getting something done outside
   isolation and says which are open. Nothing is left behind. */
static void Report(const wchar_t *what, BOOL open)
{
    wprintf(L"  %-44ls %ls\n", what, open ? L"OPEN" : L"blocked");
}

static BOOL Succeeds(const wchar_t *commandLine)
{
    wchar_t cmd[1024];
    STARTUPINFO si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    wcscpy_s(cmd, ARRAYSIZE(cmd), commandLine);
    if (!CreateProcess(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return FALSE;
    if (WaitForSingleObject(pi.hProcess, 30000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    else GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code == 0;
}

static void EscapeTest(void)
{
    static const CLSID shellWindows = { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4, 0x42, 0x00, 0xA0, 0xC9, 0x0A, 0x8F, 0x39 } };
    static const wchar_t *pipes[] = { L"svcctl", L"atsvc", L"winreg" };
    IUnknown *object = NULL;
    SC_HANDLE manager;
    HANDLE explorer;
    DWORD pid = 0;
    int i;

    wprintf(L"Ways out of isolation (run this in an isolated Command Prompt):\n");
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) {
        HRESULT hr = CoCreateInstance(&shellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&object);
        Report(L"Ask Explorer to start a program (COM)", SUCCEEDED(hr));
        if (object) object->lpVtbl->Release(object);
        CoUninitialize();
    }
    manager = OpenSCManager(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    Report(L"Create a service", manager != NULL);
    if (manager) CloseServiceHandle(manager);
    if (Succeeds(L"schtasks /create /f /tn GswEscapeTest /tr cmd.exe /sc once /st 23:59")) {
        Report(L"Create a scheduled task", TRUE);
        Succeeds(L"schtasks /delete /f /tn GswEscapeTest");
    } else {
        Report(L"Create a scheduled task", FALSE);
    }
    Report(L"Start a program through WMI", Succeeds(L"powershell -NoProfile -Command \"$ErrorActionPreference='Stop'; "
        L"exit (Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
        L"-Arguments @{CommandLine='cmd /c exit'}).ReturnValue\""));
    for (i = 0; i < (int)ARRAYSIZE(pipes); i++) {
        wchar_t name[64], what[64];
        HANDLE pipe;
        _snwprintf_s(name, ARRAYSIZE(name), _TRUNCATE, L"\\\\.\\pipe\\%ls", pipes[i]);
        _snwprintf_s(what, ARRAYSIZE(what), _TRUNCATE, L"Management pipe %ls", pipes[i]);
        pipe = CreateFile(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        /* busy means we were let through to it */
        Report(what, pipe != INVALID_HANDLE_VALUE || GetLastError() == ERROR_PIPE_BUSY);
        if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
    }
    GetWindowThreadProcessId(GetShellWindow(), &pid);
    explorer = OpenProcess(PROCESS_VM_WRITE | PROCESS_CREATE_THREAD, FALSE, pid);
    Report(L"Tamper with Explorer's memory", explorer != NULL);
    if (explorer) CloseHandle(explorer);
}

int wmain(int argc, wchar_t **argv)
{
    HRESULT hr;
    if (argc < 2) goto usage;
    if (!wcscmp(argv[1], L"token-test") && argc == 3) { TokenTest(_wtoi(argv[2])); return 0; }
    if (!wcscmp(argv[1], L"low-test") && argc == 2) { LowTest(); return 0; }
    if (!wcscmp(argv[1], L"escape-test") && argc == 2) { EscapeTest(); return 0; }
    if (!wcscmp(argv[1], L"restore-folders") && argc == 2) { MarkFolders(NULL, FALSE); return 0; }
    if (!wcscmp(argv[1], L"signer") && argc == 3) return PrintSigner(argv[2]);
    if ((!wcscmp(argv[1], L"privacy-test") || !wcscmp(argv[1], L"key-watch"))) { KeyWatch(); return 0; }
    hr = FilterConnectCommunicationPort(GSW_PORT_NAME, 0, NULL, 0, NULL, &gPort);
    if (FAILED(hr)) {
        fwprintf(stderr, L"Protection is not running. Choose Start protection. (0x%08lx)\n", (unsigned long)hr);
        return 1;
    }
    if (!wcscmp(argv[1], L"apply") && argc == 3) Apply(argv[2]);
    else if (!wcscmp(argv[1], L"run") && argc >= 3) Run(argc - 2, argv + 2, TRUE);
    else if (!wcscmp(argv[1], L"test-run") && argc >= 3) Run(argc - 2, argv + 2, FALSE);
    else if (!wcscmp(argv[1], L"isolate") && argc == 3) Isolate(wcstoul(argv[2], NULL, 10));
    else if (!wcscmp(argv[1], L"log") && argc == 2) Log();
    else if (!wcscmp(argv[1], L"diag") && argc >= 3) Diag(argc - 2, argv + 2);
    else if (!wcscmp(argv[1], L"trust-signed") && argc == 3) return TrustSigned(argv[2]);
    else goto usage;
    CloseHandle(gPort);
    return 0;
usage:
    fwprintf(stderr, L"usage: gswctl apply <policy.txt> | run <program.exe> [args] | isolate <pid> | log\n");
    return 1;
}

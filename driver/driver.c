/* Entry point, process table, policy store and the control port. */
#include "gsw.h"

PFLT_FILTER gFilter;
volatile LONG gNetMode = GSW_NET_INTERNET;
volatile LONG gLevel = GSW_LEVEL_ALL;
volatile LONG gTrustMicrosoft = 0;
volatile LONG gPublishers = 0;
volatile LONG gKeys = 1;
volatile LONG gLowIntegrity, gIsolateOnOpen, gCopyMarks = 1;
volatile LONG gLibraries;
volatile LONG gOrigins = 0;
volatile LONG gDiag = 0;

typedef struct { LIST_ENTRY Link; HANDLE Pid; BOOLEAN Isolated; WCHAR Name[GSW_MAX_IMAGE]; ULONG App; ULONG Net; BOOLEAN Spawned; BOOLEAN Guarded; BOOLEAN Lowered; } PROC;
#define BUCKETS 256
static LIST_ENTRY gProcs[BUCKETS];
static KSPIN_LOCK gProcLock;

static EX_PUSH_LOCK gPolicyLock;
static GSW_RULE *gRules;
static unsigned int gRuleCount;
static BOOLEAN gRedirectAll;
static WCHAR gRoot[GSW_MAX_PATH];
static USHORT gRootBytes;

static KSPIN_LOCK gLogLock;
static GSW_LOG_REPLY *gLog;

static PFLT_PORT gServerPort;

static ULONG Bucket(HANDLE pid) { return (ULONG)(((ULONG_PTR)pid >> 2) % BUCKETS); }

static PROC *Find(HANDLE pid) /* lock held */
{
    PLIST_ENTRY head = &gProcs[Bucket(pid)], e;
    for (e = head->Flink; e != head; e = e->Flink) {
        PROC *p = CONTAINING_RECORD(e, PROC, Link);
        if (p->Pid == pid) return p;
    }
    return NULL;
}

void ProcInit(void)
{
    ULONG i;
    KeInitializeSpinLock(&gProcLock);
    for (i = 0; i < BUCKETS; i++) InitializeListHead(&gProcs[i]);
}

void ProcFree(void)
{
    ULONG i;
    for (i = 0; i < BUCKETS; i++)
        while (!IsListEmpty(&gProcs[i]))
            ExFreePoolWithTag(CONTAINING_RECORD(RemoveHeadList(&gProcs[i]), PROC, Link), GSW_TAG);
}

BOOLEAN ProcIsIsolated(HANDLE pid)
{
    KIRQL irql; PROC *p; BOOLEAN r;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    r = p && p->Isolated;
    KeReleaseSpinLock(&gProcLock, irql);
    return r;
}

BOOLEAN ProcIsKnown(HANDLE pid)
{
    KIRQL irql; BOOLEAN r;
    KeAcquireSpinLock(&gProcLock, &irql);
    r = Find(pid) != NULL;
    KeReleaseSpinLock(&gProcLock, irql);
    return r;
}

/* Isolation is one-way: an existing isolated entry is never cleared. */
NTSTATUS ProcSet(HANDLE pid, BOOLEAN isolated)
{
    KIRQL irql; PROC *p, *fresh;
    fresh = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*fresh), GSW_TAG);
    if (!fresh) return STATUS_INSUFFICIENT_RESOURCES;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    if (p) {
        if (isolated) p->Isolated = TRUE;
    } else {
        fresh->Pid = pid;
        fresh->Isolated = isolated;
        fresh->Name[0] = 0;
        fresh->App = fresh->Net = 0;
        fresh->Spawned = fresh->Guarded = fresh->Lowered = FALSE;
        InsertHeadList(&gProcs[Bucket(pid)], &fresh->Link);
        fresh = NULL;
    }
    KeReleaseSpinLock(&gProcLock, irql);
    if (fresh) ExFreePoolWithTag(fresh, GSW_TAG);
    return STATUS_SUCCESS;
}

BOOLEAN ProcIsLowered(HANDLE pid)
{
    KIRQL irql; PROC *p; BOOLEAN r;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    r = p && p->Lowered;
    KeReleaseSpinLock(&gProcLock, irql);
    return r;
}

void ProcSetLowered(HANDLE pid)
{
    KIRQL irql; PROC *p;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    if (p) p->Lowered = TRUE;
    KeReleaseSpinLock(&gProcLock, irql);
}

/* remember the file name so a denial can say which program it was, even after it exits */
void ProcSetName(HANDLE pid, PCUNICODE_STRING image)
{
    KIRQL irql; PROC *p;
    WCHAR name[GSW_MAX_IMAGE] = { 0 };
    USHORT end, start;
    if (!image || !image->Buffer) return;
    end = start = image->Length / sizeof(WCHAR);
    while (start && image->Buffer[start - 1] != L'\\') start--;
    RtlCopyMemory(name, image->Buffer + start,
                  min((ULONG)(end - start), GSW_MAX_IMAGE - 1) * sizeof(WCHAR));
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    if (p) RtlCopyMemory(p->Name, name, sizeof(name));
    KeReleaseSpinLock(&gProcLock, irql);
}

void ProcRemove(HANDLE pid)
{
    KIRQL irql; PROC *p;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    if (p) RemoveEntryList(&p->Link);
    KeReleaseSpinLock(&gProcLock, irql);
    if (p) ExFreePoolWithTag(p, GSW_TAG);
}

void ProcListIsolated(GSW_ISOLATED_REPLY *reply)
{
    KIRQL irql; ULONG i; PLIST_ENTRY e;
    KeAcquireSpinLock(&gProcLock, &irql);
    for (i = 0; i < BUCKETS; i++)
        for (e = gProcs[i].Flink; e != &gProcs[i]; e = e->Flink) {
            PROC *p = CONTAINING_RECORD(e, PROC, Link);
            if (p->Isolated && reply->Count < GSW_MAX_ISOLATED)
                reply->Pids[reply->Count++] = HandleToULong(p->Pid);
        }
    KeReleaseSpinLock(&gProcLock, irql);
}

BOOLEAN ProcIsGuarded(HANDLE pid)
{
    KIRQL irql; PROC *p; BOOLEAN r;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    r = p && p->Guarded;
    KeReleaseSpinLock(&gProcLock, irql);
    return r;
}

void ProcSetGuarded(HANDLE pid)
{
    KIRQL irql; PROC *p;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    if (p) p->Guarded = TRUE;
    KeReleaseSpinLock(&gProcLock, irql);
}

ULONG64 ProcApp(HANDLE pid)
{
    KIRQL irql; PROC *p; ULONG64 r;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    r = p ? p->App | (p->Spawned ? GSW_SPAWNED : 0) : 0;
    KeReleaseSpinLock(&gProcLock, irql);
    return r;
}

ULONG ProcNet(HANDLE pid)
{
    KIRQL irql; PROC *p; ULONG r;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    r = p ? p->Net : 0;
    KeReleaseSpinLock(&gProcLock, irql);
    return r;
}

void ProcSetApp(HANDLE pid, ULONG64 who, ULONG net)
{
    KIRQL irql; PROC *p;
    KeAcquireSpinLock(&gProcLock, &irql);
    p = Find(pid);
    if (p) { p->App = (ULONG)who; p->Spawned = (who & GSW_SPAWNED) != 0; p->Net = net; }
    KeReleaseSpinLock(&gProcLock, irql);
}

/* running programs pick up a changed network setting */
static void ProcRefreshNet(const ULONG *ids, const ULONG *nets, ULONG count)
{
    KIRQL irql; ULONG i, j; PLIST_ENTRY e;
    KeAcquireSpinLock(&gProcLock, &irql);
    for (i = 0; i < BUCKETS; i++)
        for (e = gProcs[i].Flink; e != &gProcs[i]; e = e->Flink) {
            PROC *p = CONTAINING_RECORD(e, PROC, Link);
            if (!p->App) continue;
            p->Net = 0;
            for (j = 0; j < count; j++)
                if (ids[j] == p->App) p->Net = nets[j];
            /* a launched program never gets a looser network than everyone else */
            if (p->Spawned && p->Net && (LONG)p->Net - 1 < gNetMode) p->Net = 0;
        }
    KeReleaseSpinLock(&gProcLock, irql);
}

GSW_CLASS PolicyClass(GSW_KIND kind, PCUNICODE_STRING path, ULONG64 who)
{
    GSW_CLASS c;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&gPolicyLock);
    c = GswClassify(gRules, gRuleCount, kind, path->Buffer, path->Length / sizeof(WCHAR), who);
    ExReleasePushLockShared(&gPolicyLock);
    KeLeaveCriticalRegion();
    return c;
}

void PolicyProgram(PCUNICODE_STRING image, ULONG *cls, ULONG *app, ULONG *net)
{
    const GSW_RULE *r;
    *cls = *app = *net = 0;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&gPolicyLock);
    r = GswFindProgram(gRules, gRuleCount, image->Buffer, image->Length / sizeof(WCHAR));
    if (r) { *cls = r->Class; *app = r->App; *net = r->Net & 0xFF; }
    ExReleasePushLockShared(&gPolicyLock);
    KeLeaveCriticalRegion();
}

BOOLEAN PolicyLeavesApp(ULONG app, PCUNICODE_STRING image)
{
    BOOLEAN leaves = FALSE;
    unsigned int i;
    if (!app) return FALSE;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&gPolicyLock);
    for (i = 0; i < gRuleCount; i++) {
        const GSW_RULE *r = &gRules[i];
        UNICODE_STRING folder;
        unsigned int n;
        if (r->Kind != GSW_KIND_PROGRAM || r->App != app || !(r->Net & GSW_PROGRAM_BROWSER))
            continue;
        for (n = r->Length; n && r->Path[n - 1] != L'\\'; n--) ;
        folder.Buffer = (PWCH)r->Path;
        folder.Length = folder.MaximumLength = (USHORT)(n * sizeof(WCHAR));
        leaves = !image || !n || !RtlPrefixUnicodeString(&folder, image, TRUE);
        break;
    }
    ExReleasePushLockShared(&gPolicyLock);
    KeLeaveCriticalRegion();
    return leaves;
}

BOOLEAN PolicyRedirectAll(void) { return gRedirectAll; }

BOOLEAN PolicyHashWantsSize(ULONG size)
{
    BOOLEAN r;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&gPolicyLock);
    r = GswHashWantsSize(gRules, gRuleCount, size) != 0;
    ExReleasePushLockShared(&gPolicyLock);
    KeLeaveCriticalRegion();
    return r;
}

GSW_CLASS PolicyHashClass(ULONG size, PCWSTR hex, unsigned int length)
{
    GSW_CLASS c;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&gPolicyLock);
    c = GswHashClass(gRules, gRuleCount, size, hex, length);
    ExReleasePushLockShared(&gPolicyLock);
    KeLeaveCriticalRegion();
    return c;
}

BOOLEAN PolicyRedirectRoot(PUNICODE_STRING out)
{
    BOOLEAN ok = FALSE;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&gPolicyLock);
    if (gRootBytes && gRootBytes <= out->MaximumLength) {
        RtlCopyMemory(out->Buffer, gRoot, gRootBytes);
        out->Length = gRootBytes;
        ok = TRUE;
    }
    ExReleasePushLockShared(&gPolicyLock);
    KeLeaveCriticalRegion();
    return ok;
}

BOOLEAN PolicyHasRuleBeneath(GSW_KIND kind, PCUNICODE_STRING path)
{
    BOOLEAN r;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&gPolicyLock);
    r = GswHasRuleBeneath(gRules, gRuleCount, kind, path->Buffer, path->Length / sizeof(WCHAR)) != 0;
    ExReleasePushLockShared(&gPolicyLock);
    KeLeaveCriticalRegion();
    return r;
}

void LogDeny(unsigned int kind, HANDLE pid, PCUNICODE_STRING path)
{
    KIRQL irql; GSW_LOG_ENTRY e;
    /* path may be paged: copy it before raising IRQL */
    RtlZeroMemory(&e, sizeof(e));
    e.Pid = HandleToULong(pid);
    e.Kind = kind;
    if (path && path->Buffer)
        RtlCopyMemory(e.Path, path->Buffer,
                      min(path->Length, (GSW_MAX_PATH - 1) * sizeof(WCHAR)));
    {
        PROC *p;
        KeAcquireSpinLock(&gProcLock, &irql);
        p = Find(pid);
        if (p) RtlCopyMemory(e.Image, p->Name, sizeof(e.Image));
        KeReleaseSpinLock(&gProcLock, irql);
    }
    KeAcquireSpinLock(&gLogLock, &irql);
    /* programs retry the same registry keys constantly: do not let that bury everything else */
    if (kind == GSW_DENY_NET || kind == GSW_DENY_REG || kind == GSW_REDIRECT_REG || kind == GSW_REDIRECT_FILE) {
        unsigned int i, n = gLog->Total < GSW_LOG_ENTRIES ? gLog->Total : GSW_LOG_ENTRIES;
        for (i = 1; i <= n && i <= 4; i++) /* the last few only */
            if (RtlCompareMemory(&gLog->Entries[(gLog->Total - i) % GSW_LOG_ENTRIES], &e, sizeof(e)) == sizeof(e)) {
                KeReleaseSpinLock(&gLogLock, irql);
                return;
            }
    }
    gLog->Entries[gLog->Total % GSW_LOG_ENTRIES] = e;
    gLog->Total++;
    KeReleaseSpinLock(&gLogLock, irql);
}

static NTSTATUS SetPolicy(const GSW_POLICY_MSG *msg, ULONG size)
{
    GSW_RULE *rules = NULL, *old;
    unsigned int count, i, apps = 0;
    ULONG ids[GSW_MAX_APPS], nets[GSW_MAX_APPS];
    if (size < (ULONG)FIELD_OFFSET(GSW_POLICY_MSG, Rules)) return STATUS_INVALID_PARAMETER;
    count = msg->Count;
    if (count > GSW_MAX_RULES || msg->NetMode > GSW_NET_NONE || msg->Level > GSW_LEVEL_ALL ||
        msg->RootLength >= GSW_MAX_PATH ||
        size < FIELD_OFFSET(GSW_POLICY_MSG, Rules) + count * sizeof(GSW_RULE))
        return STATUS_INVALID_PARAMETER;
    if (count) {
        /* paged: only touched at <= APC_LEVEL */
        rules = ExAllocatePool2(POOL_FLAG_PAGED, count * sizeof(GSW_RULE), GSW_TAG);
        if (!rules) return STATUS_INSUFFICIENT_RESOURCES;
        RtlCopyMemory(rules, msg->Rules, count * sizeof(GSW_RULE));
        for (i = 0; i < count; i++)
            if (rules[i].Length > GSW_MAX_PATH || (rules[i].Net & ~GSW_PROGRAM_BROWSER) > GSW_NET_NONE + 1) {
                ExFreePoolWithTag(rules, GSW_TAG);
                return STATUS_INVALID_PARAMETER;
            }
    }
    /* collected while the new rules are still ours: they are paged, the process lock is not */
    for (i = 0; i < count && apps < GSW_MAX_APPS; i++)
        if (rules[i].Kind == GSW_KIND_PROGRAM && rules[i].App) {
            ids[apps] = rules[i].App;
            nets[apps++] = rules[i].Net & 0xFF;
        }
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&gPolicyLock);
    old = gRules;
    gRules = rules;
    gRuleCount = count;
    gRedirectAll = msg->Redirect != 0;
    gRootBytes = (USHORT)(msg->RootLength * sizeof(WCHAR));
    RtlCopyMemory(gRoot, msg->Root, gRootBytes);
    ExReleasePushLockExclusive(&gPolicyLock);
    KeLeaveCriticalRegion();
    InterlockedExchange(&gNetMode, (LONG)msg->NetMode);
    InterlockedExchange(&gLevel, (LONG)msg->Level);
    InterlockedExchange(&gTrustMicrosoft, msg->TrustMicrosoft != 0);
    InterlockedExchange(&gPublishers, msg->Publishers != 0);
    InterlockedExchange(&gKeys, msg->Keys != 0);
    InterlockedExchange(&gLowIntegrity, msg->LowIntegrity != 0);
    InterlockedExchange(&gIsolateOnOpen, msg->IsolateOnOpen != 0);
    InterlockedExchange(&gCopyMarks, msg->CopyMarks != 0);
    InterlockedExchange(&gLibraries, msg->LibraryGuard != 0);
    InterlockedExchange(&gOrigins, msg->Origins != 0);
    InterlockedExchange(&gDiag, 0);
    ProcRefreshNet(ids, nets, apps);
    if (old) ExFreePoolWithTag(old, GSW_TAG);
    return STATUS_SUCCESS;
}

static NTSTATUS OnMessage(PVOID cookie, PVOID in, ULONG inLen, PVOID out, ULONG outLen, PULONG retLen)
{
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    PVOID copy = NULL;
    UNREFERENCED_PARAMETER(cookie);
    *retLen = 0;
    if (!in || inLen < sizeof(GSW_HEADER) ||
        inLen > FIELD_OFFSET(GSW_POLICY_MSG, Rules) + GSW_MAX_RULES * sizeof(GSW_RULE))
        return STATUS_INVALID_PARAMETER;

    copy = ExAllocatePool2(POOL_FLAG_PAGED, inLen, GSW_TAG);
    if (!copy) return STATUS_INSUFFICIENT_RESOURCES;
    __try {
        RtlCopyMemory(copy, in, inLen); /* user buffer */
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ExFreePoolWithTag(copy, GSW_TAG);
        return GetExceptionCode();
    }

    if (ProcIsIsolated(PsGetCurrentProcessId())) {
        ExFreePoolWithTag(copy, GSW_TAG);
        return STATUS_ACCESS_DENIED;
    }

    switch (((GSW_HEADER *)copy)->Command) {
    case GSW_CMD_SET_POLICY:
        status = SetPolicy(copy, inLen);
        break;
    case GSW_CMD_ISOLATE:
        if (inLen >= sizeof(GSW_ISOLATE_MSG)) {
            HANDLE pid = ULongToHandle(((GSW_ISOLATE_MSG *)copy)->Pid);
            PEPROCESS process;
            status = PsLookupProcessByProcessId(pid, &process);
            if (NT_SUCCESS(status)) {
                /* an administrator token cannot be contained by these rules */
                status = ProcessIsElevated(process) ? STATUS_NOT_SUPPORTED : ProcSet(pid, TRUE);
                if (NT_SUCCESS(status)) LowerIntegrity(process, NULL);
                ObDereferenceObject(process);
            }
        }
        break;
    case GSW_CMD_DIAG:
        if (inLen >= sizeof(GSW_DIAG_MSG)) {
            InterlockedExchange(&gDiag, (LONG)((GSW_DIAG_MSG *)copy)->Off);
            status = STATUS_SUCCESS;
        }
        break;
    case GSW_CMD_SET_LABEL:
        if (inLen >= sizeof(GSW_LABEL_MSG)) {
            GSW_LABEL_MSG *m = copy;
            UNICODE_STRING path;
            if (m->Length == 0 || m->Length >= GSW_LABEL_PATH) break;
            path.Buffer = m->Path;
            path.Length = path.MaximumLength = (USHORT)(m->Length * sizeof(WCHAR));
            if (m->Untrusted > GSW_LABEL_PUBLISHER) break;
            status = FileSetLabel(&path, (UCHAR)m->Untrusted);
        }
        break;
    case GSW_CMD_GET_ISOLATED:
        if (out && outLen >= sizeof(GSW_ISOLATED_REPLY)) {
            GSW_ISOLATED_REPLY *list = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*list), GSW_TAG);
            if (!list) { status = STATUS_INSUFFICIENT_RESOURCES; break; }
            ProcListIsolated(list); /* ExAllocatePool2 zeroed it */
            __try {
                RtlCopyMemory(out, list, sizeof(*list));
                *retLen = sizeof(*list);
                status = STATUS_SUCCESS;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                status = GetExceptionCode();
            }
            ExFreePoolWithTag(list, GSW_TAG);
        }
        break;
    case GSW_CMD_GET_LOG:
        if (out && outLen >= sizeof(GSW_LOG_REPLY)) {
            GSW_LOG_REPLY *snap = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*snap), GSW_TAG);
            KIRQL irql;
            if (!snap) { status = STATUS_INSUFFICIENT_RESOURCES; break; }
            KeAcquireSpinLock(&gLogLock, &irql);
            RtlCopyMemory(snap, gLog, sizeof(*snap));
            KeReleaseSpinLock(&gLogLock, irql);
            __try {
                RtlCopyMemory(out, snap, sizeof(*snap));
                *retLen = sizeof(*snap);
                status = STATUS_SUCCESS;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                status = GetExceptionCode();
            }
            ExFreePoolWithTag(snap, GSW_TAG);
        }
        break;
    }
    ExFreePoolWithTag(copy, GSW_TAG);
    return status;
}

static NTSTATUS OnConnect(PFLT_PORT client, PVOID serverCookie, PVOID ctx, ULONG size, PVOID *cookie)
{
    UNREFERENCED_PARAMETER(serverCookie);
    UNREFERENCED_PARAMETER(ctx);
    UNREFERENCED_PARAMETER(size);
    *cookie = NULL;
    if (ProcIsIsolated(PsGetCurrentProcessId())) return STATUS_ACCESS_DENIED;
    *cookie = client; /* per connection: the tray and gswctl may both be connected */
    return STATUS_SUCCESS;
}

static void OnDisconnect(PVOID cookie)
{
    PFLT_PORT client = cookie;
    FltCloseClientPort(gFilter, &client);
}

static NTSTATUS PortCreate(void)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(GSW_PORT_NAME);
    PSECURITY_DESCRIPTOR sd;
    OBJECT_ATTRIBUTES oa;
    NTSTATUS status;
    /* SYSTEM and administrators only */
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) return status;
    InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
    status = FltCreateCommunicationPort(gFilter, &gServerPort, &oa, NULL,
                                        OnConnect, OnDisconnect, OnMessage, 8);
    FltFreeSecurityDescriptor(sd);
    return status;
}

/* Undo whatever was set up; safe on a partial start. */
static void Cleanup(void)
{
    if (gServerPort) { FltCloseCommunicationPort(gServerPort); gServerPort = NULL; }
    NetworkUnregister();
    ProcessUnregister();
    RegistryUnregister();
    if (gFilter) { FltUnregisterFilter(gFilter); gFilter = NULL; }
    ProcFree();
    if (gRules) { ExFreePoolWithTag(gRules, GSW_TAG); gRules = NULL; }
    if (gLog) { ExFreePoolWithTag(gLog, GSW_TAG); gLog = NULL; }
}

NTSTATUS Unload(FLT_FILTER_UNLOAD_FLAGS flags)
{
    UNREFERENCED_PARAMETER(flags);
    Cleanup();
    return STATUS_SUCCESS;
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    NTSTATUS status;
    UNREFERENCED_PARAMETER(registryPath);
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    ProcInit();
    ExInitializePushLock(&gPolicyLock);
    KeInitializeSpinLock(&gLogLock);
    gLog = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*gLog), GSW_TAG);
    if (!gLog) return STATUS_INSUFFICIENT_RESOURCES;

    status = FilesRegister(driver);
    if (NT_SUCCESS(status)) status = ProcessRegister();
    if (NT_SUCCESS(status)) status = RegistryRegister(driver);
    if (NT_SUCCESS(status)) status = NetworkRegister(driver);
    if (NT_SUCCESS(status)) status = PortCreate();
    if (NT_SUCCESS(status)) status = FltStartFiltering(gFilter);
    if (!NT_SUCCESS(status)) Cleanup();
    return status;
}

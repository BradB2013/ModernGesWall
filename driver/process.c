/* Process tracking, isolation inheritance, and protection of trusted processes. */
#include "gsw.h"
#include <bcrypt.h>

/* documented access rights that the kernel headers leave out */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE 0x0001
#endif
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD 0x0002
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ 0x0010
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE 0x0020
#endif
#ifndef PROCESS_DUP_HANDLE
#define PROCESS_DUP_HANDLE 0x0040
#endif
#ifndef PROCESS_CREATE_PROCESS
#define PROCESS_CREATE_PROCESS 0x0080
#endif
#ifndef PROCESS_SET_QUOTA
#define PROCESS_SET_QUOTA 0x0100
#endif
#ifndef PROCESS_SET_INFORMATION
#define PROCESS_SET_INFORMATION 0x0200
#endif
#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME 0x0800
#endif
#ifndef THREAD_SET_THREAD_TOKEN
#define THREAD_SET_THREAD_TOKEN 0x0080
#endif
#ifndef THREAD_IMPERSONATE
#define THREAD_IMPERSONATE 0x0100
#endif
#ifndef THREAD_DIRECT_IMPERSONATION
#define THREAD_DIRECT_IMPERSONATION 0x0200
#endif

#ifndef SE_GROUP_INTEGRITY
#define SE_GROUP_INTEGRITY 0x00000020L
#endif

/* access an isolated process may NOT get on a trusted process or thread */
#define PROC_DENY (PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_READ | \
    PROCESS_VM_WRITE | PROCESS_DUP_HANDLE | PROCESS_CREATE_PROCESS | PROCESS_SET_QUOTA | \
    PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME | WRITE_DAC | WRITE_OWNER | DELETE)
#define THREAD_DENY (THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT | \
    THREAD_SET_INFORMATION | THREAD_SET_THREAD_TOKEN | THREAD_IMPERSONATE | \
    THREAD_DIRECT_IMPERSONATION | WRITE_DAC | WRITE_OWNER | DELETE)

static BOOLEAN gNotify;
static PVOID gObHandle, gDesktopHandle;

/* desktop rights that let a program watch or replay what is typed into other programs
   (hook control, journal record, journal playback) */
#define DESKTOP_DENY (0x0008 | 0x0010 | 0x0020)
static LONGLONG gLoadTime;

NTKERNELAPI LONGLONG PsGetProcessCreateTimeQuadPart(PEPROCESS Process);

/* TRUE if the token carries administrator power. Judged by what it can do, not by the
   elevation flag, so a stripped-down copy of an administrator's token passes.
   Fails closed. IRQL PASSIVE_LEVEL. */
BOOLEAN ProcessIsElevated(PEPROCESS process)
{
    /* take ownership, load driver, tcb, backup, restore, debug */
    static const ULONG powerful[] = { 9, 10, 7, 17, 18, 20 };
    PACCESS_TOKEN token = PsReferencePrimaryToken(process);
    UCHAR label[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
    TOKEN_PRIVILEGES *privileges = NULL;
    HANDLE handle = NULL;
    BOOLEAN elevated = TRUE;
    ULONG length = 0, i, j;
    PSID sid;

    if (SeTokenIsAdmin(token) ||
        !NT_SUCCESS(ObOpenObjectByPointer(token, OBJ_KERNEL_HANDLE, NULL, TOKEN_QUERY,
                                          *SeTokenObjectType, KernelMode, &handle)))
        goto done;
    if (!NT_SUCCESS(ZwQueryInformationToken(handle, TokenIntegrityLevel, label, sizeof(label), &length)))
        goto done;
    sid = ((TOKEN_MANDATORY_LABEL *)label)->Label.Sid;
    if (*RtlSubAuthoritySid(sid, *RtlSubAuthorityCountSid(sid) - 1) > SECURITY_MANDATORY_MEDIUM_PLUS_RID)
        goto done;
    privileges = ExAllocatePool2(POOL_FLAG_PAGED, PAGE_SIZE, GSW_TAG);
    if (!privileges || !NT_SUCCESS(ZwQueryInformationToken(handle, TokenPrivileges, privileges,
                                                          PAGE_SIZE, &length)))
        goto done;
    for (i = 0; i < privileges->PrivilegeCount; i++)
        for (j = 0; j < RTL_NUMBER_OF(powerful); j++)
            if (privileges->Privileges[i].Luid.LowPart == powerful[j] &&
                !privileges->Privileges[i].Luid.HighPart)
                goto done;
    elevated = FALSE;

done:
    if (privileges) ExFreePoolWithTag(privileges, GSW_TAG);
    if (handle) ZwClose(handle);
    PsDereferencePrimaryToken(token);
    return elevated;
}

/* Browsers keep their level: their own sandbox needs it. Only an installed copy counts,
   so a program cannot earn this by taking a browser's name. */
static BOOLEAN IsInstalledBrowser(PCUNICODE_STRING image)
{
    static const PCWSTR ends[] = { L"\\Microsoft\\Edge\\Application\\msedge.exe",
        L"\\Google\\Chrome\\Application\\chrome.exe", L"\\Mozilla Firefox\\firefox.exe" };
    UNICODE_STRING programs = RTL_CONSTANT_STRING(L"\\Program Files\\");
    UNICODE_STRING programs86 = RTL_CONSTANT_STRING(L"\\Program Files (x86)\\");
    UNICODE_STRING rest, end;
    USHORT i, slashes = 0, n = image->Length / sizeof(WCHAR);
    ULONG j;

    /* skip \Device\HarddiskVolumeN */
    for (i = 0; i < n; i++)
        if (image->Buffer[i] == L'\\' && ++slashes == 3) break;
    if (i == n) return FALSE;
    rest.Buffer = image->Buffer + i;
    rest.Length = rest.MaximumLength = (USHORT)((n - i) * sizeof(WCHAR));
    if (!RtlPrefixUnicodeString(&programs, &rest, TRUE) && !RtlPrefixUnicodeString(&programs86, &rest, TRUE))
        return FALSE;
    for (j = 0; j < RTL_NUMBER_OF(ends); j++) {
        RtlInitUnicodeString(&end, ends[j]);
        if (rest.Length >= end.Length) {
            UNICODE_STRING tail;
            tail.Buffer = rest.Buffer + (rest.Length - end.Length) / sizeof(WCHAR);
            tail.Length = tail.MaximumLength = end.Length;
            if (RtlEqualUnicodeString(&tail, &end, TRUE)) return TRUE;
        }
    }
    return FALSE;
}

/* the integrity level of an open token; 0 if it cannot be read */
static ULONG TokenLevel(HANDLE token)
{
    UCHAR label[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
    ULONG length = 0;
    PSID sid;
    if (!NT_SUCCESS(ZwQueryInformationToken(token, TokenIntegrityLevel, label, sizeof(label), &length)))
        return 0;
    sid = ((TOKEN_MANDATORY_LABEL *)label)->Label.Sid;
    return *RtlSubAuthoritySid(sid, *RtlSubAuthorityCountSid(sid) - 1);
}

BOOLEAN AtLoweredLevel(void)
{
    PACCESS_TOKEN token;
    HANDLE handle = NULL;
    BOOLEAN low = FALSE;
    if (!ProcIsLowered(PsGetCurrentProcessId())) return FALSE;
    token = PsReferencePrimaryToken(PsGetCurrentProcess());
    if (NT_SUCCESS(ObOpenObjectByPointer(token, OBJ_KERNEL_HANDLE, NULL, TOKEN_QUERY,
                                         *SeTokenObjectType, KernelMode, &handle))) {
        low = TokenLevel(handle) == SECURITY_MANDATORY_LOW_RID;
        ZwClose(handle);
    }
    PsDereferencePrimaryToken(token);
    return low;
}

/* Windows itself then refuses the program's requests to higher programs, such as asking
   Explorer to start something for it. Lowering only: nothing is ever raised. */
void LowerIntegrity(PEPROCESS process, PCUNICODE_STRING image)
{
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_MANDATORY_LABEL_AUTHORITY;
    UCHAR sid[SECURITY_MAX_SID_SIZE];
    TOKEN_MANDATORY_LABEL label;
    PUNICODE_STRING found = NULL;
    PACCESS_TOKEN token;
    HANDLE handle = NULL;

    if (!gLowIntegrity || KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    if (!image && NT_SUCCESS(SeLocateProcessImageName(process, &found))) image = found;
    if (!image || !IsInstalledBrowser(image)) {
        RtlInitializeSid(sid, &authority, 1);
        *RtlSubAuthoritySid(sid, 0) = SECURITY_MANDATORY_LOW_RID;
        label.Label.Sid = sid;
        label.Label.Attributes = SE_GROUP_INTEGRITY;
        token = PsReferencePrimaryToken(process);
        if (NT_SUCCESS(ObOpenObjectByPointer(token, OBJ_KERNEL_HANDLE, NULL, TOKEN_ADJUST_DEFAULT | TOKEN_QUERY,
                                             *SeTokenObjectType, KernelMode, &handle))) {
            /* one already this low or lower is left alone, and not counted as ours */
            if (TokenLevel(handle) > SECURITY_MANDATORY_LOW_RID &&
                NT_SUCCESS(ZwSetInformationToken(handle, TokenIntegrityLevel, &label,
                                                 sizeof(label) + RtlLengthSid(sid))))
                ProcSetLowered(PsGetProcessId(process));
            ZwClose(handle);
        }
        PsDereferencePrimaryToken(token);
    }
    if (found) ExFreePool(found);
}

/* What a hash rule says about this program. Reads the file only if some rule is about one
   of exactly its size. PASSIVE_LEVEL. */
static GSW_CLASS HashClass(PFILE_OBJECT file, PUNICODE_STRING name)
{
    static const WCHAR digits[] = L"0123456789abcdef";
    LARGE_INTEGER size, offset = { 0 };
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE handle = NULL;
    PFILE_OBJECT opened = NULL;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    UCHAR digest[32], *buffer = NULL;
    WCHAR hex[64];
    GSW_CLASS result = GSW_CLASS_DEFAULT;
    BOOLEAN done = FALSE;
    ULONG i;
    const ULONG chunk = 64 * 1024;

    if (!NT_SUCCESS(FsRtlGetFileSize(file, &size)) || size.HighPart || !PolicyHashWantsSize(size.LowPart))
        return GSW_CLASS_DEFAULT;
    InitializeObjectAttributes(&oa, name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    buffer = ExAllocatePool2(POOL_FLAG_PAGED, chunk, GSW_TAG);
    if (buffer &&
        NT_SUCCESS(FltCreateFileEx(gFilter, NULL, &handle, &opened, FILE_READ_DATA | SYNCHRONIZE, &oa, &io, NULL,
            FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0, IO_IGNORE_SHARE_ACCESS_CHECK)) &&
        NT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0)) &&
        NT_SUCCESS(BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0))) {
        while (offset.LowPart < size.LowPart) {
            if (!NT_SUCCESS(ZwReadFile(handle, NULL, NULL, NULL, &io, buffer, chunk, &offset, NULL)) ||
                !io.Information || !NT_SUCCESS(BCryptHashData(hash, buffer, (ULONG)io.Information, 0)))
                break;
            offset.LowPart += (ULONG)io.Information;
        }
        if (offset.LowPart == size.LowPart && NT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0))) {
            for (i = 0; i < sizeof(digest); i++) {
                hex[2 * i] = digits[digest[i] >> 4];
                hex[2 * i + 1] = digits[digest[i] & 15];
            }
            result = PolicyHashClass(size.LowPart, hex, 64);
            done = TRUE;
        }
    }
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (opened) ObDereferenceObject(opened);
    if (handle) FltClose(handle);
    if (buffer) ExFreePoolWithTag(buffer, GSW_TAG);
    /* it could be a file we were told to isolate and we cannot tell: isolate it */
    return done ? result : GSW_CLASS_ISOLATE;
}

static void OnProcess(PEPROCESS process, HANDLE pid, PPS_CREATE_NOTIFY_INFO info)
{
    BOOLEAN isolate, inherited, guarded = FALSE;
    PFLT_FILE_NAME_INFORMATION image = NULL;
    ULONG64 who;
    ULONG cls = 0, app = 0, net = 0, allowed = 0;
    UCHAR label;
    LONG level = gLevel;
    HANDLE from;

    if (!info) { ProcRemove(pid); return; }

    /* either the named parent or the real creator passes isolation on */
    from = ProcIsIsolated(info->ParentProcessId) ? info->ParentProcessId : info->CreatingThreadId.UniqueProcess;
    inherited = ProcIsIsolated(from);
    isolate = inherited;

    /* normalized name, so short names match the rule */
    if (info->FileObject && NT_SUCCESS(FltGetFileNameInformationUnsafe(info->FileObject,
            NULL, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &image))) {
        PolicyProgram(&image->Name, &cls, &app, &net);
    } else {
        image = NULL;
    }
    who = app;
    if (inherited) {
        /* an isolated parent's rules follow its children, so starting another listed
           program cannot be used to borrow that program's permissions. What a browser
           launches from outside its own folder keeps none of the browser's permissions. */
        who = ProcApp(from);
        net = ProcNet(from);
        if (!(who & GSW_SPAWNED) && PolicyLeavesApp((ULONG)who, image ? &image->Name : NULL))
            who |= GSW_SPAWNED;
        if ((who & GSW_SPAWNED) && net && (LONG)net - 1 < gNetMode) net = 0;
    } else if (level != GSW_LEVEL_MANUAL) {
        /* an exact file the policy knows by its hash, wherever it is and whatever its name */
        GSW_CLASS known = image ? HashClass(info->FileObject, &image->Name) : GSW_CLASS_DEFAULT;
        if (known == GSW_CLASS_ISOLATE) cls = GSW_CLASS_ISOLATE;
        if (known == GSW_CLASS_NEVER) {
            cls = GSW_CLASS_NEVER;
            guarded = TRUE; /* still watched for untrusted libraries beside it */
        }
        if (cls == GSW_CLASS_NEVER) {
            allowed = GSW_ALLOW_RULE;
            goto decided;
        }
        isolate = cls == GSW_CLASS_ISOLATE ||
                  (level == GSW_LEVEL_ALL && info->FileObject &&
                   (FileIsLabeled(info->FileObject) ||
                    FileIsForeign(info->FileObject, image ? &image->Name : NULL)));
        /* a viewer opening a downloaded document is isolated before it reads it */
        if (!isolate && level == GSW_LEVEL_ALL && !(gDiag & GSW_DIAG_LABELS) && image && info->CommandLine &&
            !IsDocumentExempt(&image->Name) && NamesUntrustedDocument(info->CommandLine))
            isolate = TRUE;
        /* downloaded but signed by Microsoft: allowed, unless it is a tool that runs other content */
        label = !isolate && level == GSW_LEVEL_ALL && info->FileObject ? FileLabel(info->FileObject) : 0;
        if (LabelVerified(label)) {
            if (info->ImageFileName && IsHostImage(info->ImageFileName)) isolate = TRUE;
            else {
                guarded = TRUE;
                allowed = label == GSW_LABEL_MICROSOFT ? GSW_ALLOW_MICROSOFT : GSW_ALLOW_PUBLISHER;
            }
        }
    }

decided:
    if (isolate && ProcessIsElevated(process)) {
        /* say so: the tray offers to start it isolated, without administrator rights */
        if (image) {
            LogDeny(GSW_DENY_PROC, pid, &image->Name);
            FltReleaseFileNameInformation(image);
        }
        info->CreationStatus = STATUS_ACCESS_DENIED;
        return;
    }

    /* if we cannot record an isolated process, do not let it run */
    if (!NT_SUCCESS(ProcSet(pid, isolate)) && isolate)
        info->CreationStatus = STATUS_INSUFFICIENT_RESOURCES;
    else {
        ProcSetName(pid, info->ImageFileName);
        ProcSetApp(pid, who, net);
        if (ProcIsLowered(from)) ProcSetLowered(pid); /* a child inherits the low token */
        if (isolate) LowerIntegrity(process, image ? &image->Name : NULL);
        if (guarded || ProcIsGuarded(from)) ProcSetGuarded(pid);
        if (allowed && image) LogDeny(allowed, pid, &image->Name); /* after the name is recorded */
    }
    if (image) FltReleaseFileNameInformation(image);
}

/* Isolated programs get their desktop without the keyboard-watching rights. SetWindowsHookEx
   and reading other programs' key state both need them. */
static OB_PREOP_CALLBACK_STATUS PreDesktop(PVOID context, POB_PRE_OPERATION_INFORMATION op)
{
    UNREFERENCED_PARAMETER(context);
    if (op->KernelHandle || !gKeys || (gDiag & GSW_DIAG_HANDLES) || !ProcIsIsolated(PsGetCurrentProcessId()))
        return OB_PREOP_SUCCESS;
    if (op->Operation == OB_OPERATION_HANDLE_CREATE)
        op->Parameters->CreateHandleInformation.DesiredAccess &= ~DESKTOP_DENY;
    else
        op->Parameters->DuplicateHandleInformation.DesiredAccess &= ~DESKTOP_DENY;
    return OB_PREOP_SUCCESS;
}

static OB_PREOP_CALLBACK_STATUS PreHandle(PVOID context, POB_PRE_OPERATION_INFORMATION op)
{
    PEPROCESS target;
    HANDLE targetPid;
    ACCESS_MASK deny, *access;
    UNREFERENCED_PARAMETER(context);

    if (op->KernelHandle || (gDiag & GSW_DIAG_HANDLES) || !ProcIsIsolated(PsGetCurrentProcessId()))
        return OB_PREOP_SUCCESS;

    if (op->ObjectType == *PsProcessType) {
        target = (PEPROCESS)op->Object;
        deny = PROC_DENY;
    } else {
        target = IoThreadToProcess((PETHREAD)op->Object);
        deny = THREAD_DENY;
    }
    targetPid = PsGetProcessId(target);
    if (ProcIsIsolated(targetPid)) return OB_PREOP_SUCCESS;

    /* A child being created gets its first handle before the notify routine runs.
       Any process born after load and not yet recorded is in that window. */
    if (!ProcIsKnown(targetPid) && PsGetProcessCreateTimeQuadPart(target) >= gLoadTime)
        return OB_PREOP_SUCCESS;

    access = op->Operation == OB_OPERATION_HANDLE_CREATE
        ? &op->Parameters->CreateHandleInformation.DesiredAccess
        : &op->Parameters->DuplicateHandleInformation.DesiredAccess;
    *access &= ~deny;
    return OB_PREOP_SUCCESS;
}

NTSTATUS ProcessRegister(void)
{
    OB_OPERATION_REGISTRATION ops[2] = { 0 };
    OB_CALLBACK_REGISTRATION reg = { 0 };
    LARGE_INTEGER now;
    NTSTATUS status;

    KeQuerySystemTime(&now);
    gLoadTime = now.QuadPart;

    status = PsSetCreateProcessNotifyRoutineEx(OnProcess, FALSE);
    if (!NT_SUCCESS(status)) return status;
    gNotify = TRUE;

    ops[0].ObjectType = PsProcessType;
    ops[1].ObjectType = PsThreadType;
    ops[0].Operations = ops[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[0].PreOperation = ops[1].PreOperation = PreHandle;

    reg.Version = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 2;
    RtlInitUnicodeString(&reg.Altitude, L"370099.1");
    reg.OperationRegistration = ops;
    status = ObRegisterCallbacks(&reg, &gObHandle);
    if (!NT_SUCCESS(status)) return status;

    /* registered on its own: if Windows refuses it, the rest of the protection still loads */
    ops[0].ObjectType = ExDesktopObjectType;
    ops[0].PreOperation = PreDesktop;
    reg.OperationRegistrationCount = 1;
    RtlInitUnicodeString(&reg.Altitude, L"370099.2");
    if (!NT_SUCCESS(ObRegisterCallbacks(&reg, &gDesktopHandle))) gDesktopHandle = NULL;
    return STATUS_SUCCESS;
}

void ProcessUnregister(void)
{
    if (gDesktopHandle) { ObUnRegisterCallbacks(gDesktopHandle); gDesktopHandle = NULL; }
    if (gObHandle) { ObUnRegisterCallbacks(gObHandle); gObHandle = NULL; }
    if (gNotify) { PsSetCreateProcessNotifyRoutineEx(OnProcess, TRUE); gNotify = FALSE; }
}

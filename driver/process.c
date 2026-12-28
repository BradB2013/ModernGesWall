/* Process tracking, isolation inheritance, and protection of trusted processes. */
#include "gsw.h"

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

/* access an isolated process may NOT get on a trusted process or thread */
#define PROC_DENY (PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_READ | \
    PROCESS_VM_WRITE | PROCESS_DUP_HANDLE | PROCESS_CREATE_PROCESS | PROCESS_SET_QUOTA | \
    PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME | WRITE_DAC | WRITE_OWNER | DELETE)
#define THREAD_DENY (THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT | \
    THREAD_SET_INFORMATION | THREAD_SET_THREAD_TOKEN | THREAD_IMPERSONATE | \
    THREAD_DIRECT_IMPERSONATION | WRITE_DAC | WRITE_OWNER | DELETE)

static BOOLEAN gNotify;
static PVOID gObHandle;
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

static void OnProcess(PEPROCESS process, HANDLE pid, PPS_CREATE_NOTIFY_INFO info)
{
    BOOLEAN isolate, inherited, guarded = FALSE;
    PFLT_FILE_NAME_INFORMATION image = NULL;
    ULONG64 who;
    ULONG cls = 0, app = 0, net = 0;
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
    } else if (level != GSW_LEVEL_MANUAL && cls != GSW_CLASS_NEVER) {
        isolate = cls == GSW_CLASS_ISOLATE ||
                  (level == GSW_LEVEL_ALL && info->FileObject &&
                   (FileIsLabeled(info->FileObject) ||
                    FileIsForeign(info->FileObject, image ? &image->Name : NULL)));
        /* downloaded but signed by Microsoft: allowed, unless it is a tool that runs other content */
        if (!isolate && level == GSW_LEVEL_ALL && gTrustMicrosoft && info->FileObject &&
            FileLabel(info->FileObject) == GSW_LABEL_MICROSOFT) {
            if (info->ImageFileName && IsHostImage(info->ImageFileName)) isolate = TRUE;
            else guarded = TRUE;
        }
    }

    if (isolate && ProcessIsElevated(process)) {
        /* say so: the tray offers to start it isolated, without administrator rights */
        if (image) {
            LogDeny(GSW_DENY_PROC, pid, &image->Name);
            FltReleaseFileNameInformation(image);
        }
        info->CreationStatus = STATUS_ACCESS_DENIED;
        return;
    }
    if (image) FltReleaseFileNameInformation(image);

    /* if we cannot record an isolated process, do not let it run */
    if (!NT_SUCCESS(ProcSet(pid, isolate)) && isolate)
        info->CreationStatus = STATUS_INSUFFICIENT_RESOURCES;
    else {
        ProcSetName(pid, info->ImageFileName);
        ProcSetApp(pid, who, net);
        if (guarded || ProcIsGuarded(from)) ProcSetGuarded(pid);
    }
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
    return ObRegisterCallbacks(&reg, &gObHandle);
}

void ProcessUnregister(void)
{
    if (gObHandle) { ObUnRegisterCallbacks(gObHandle); gObHandle = NULL; }
    if (gNotify) { PsSetCreateProcessNotifyRoutineEx(OnProcess, TRUE); gNotify = FALSE; }
}

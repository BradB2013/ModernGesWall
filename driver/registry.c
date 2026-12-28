/* Registry rules via CmRegisterCallbackEx. */
#include "gsw.h"

static LARGE_INTEGER gCookie;
static BOOLEAN gRegistered;

/* Opening an existing key is judged as a read, whatever access it asks for: programs
   routinely ask for full access just to read, and refusing them breaks things such as
   downloading in a browser. Every change is still checked when it is made (create, set,
   delete, rename, security). */
/* the history says which operation was refused */
static void ReportKey(unsigned int kind, PCUNICODE_STRING name, PCWSTR operation)
{
    WCHAR buf[GSW_MAX_PATH];
    UNICODE_STRING text;
    size_t length = 0, room;
    RtlInitEmptyUnicodeString(&text, buf, sizeof(buf));
    (void)RtlStringCchLengthW(operation, 32, &length);
    room = sizeof(buf) - (length + 3) * sizeof(WCHAR); /* never cut the operation off */
    if (name) {
        UNICODE_STRING head = *name;
        if (head.Length > room) head.Length = (USHORT)room;
        RtlCopyUnicodeString(&text, &head);
    }
    RtlAppendUnicodeToString(&text, L" [");
    RtlAppendUnicodeToString(&text, operation);
    RtlAppendUnicodeToString(&text, L"]");
    LogDeny(kind, PsGetCurrentProcessId(), &text);
}

static void LogKey(PCUNICODE_STRING name, PCWSTR operation)
{
    ReportKey(GSW_DENY_REG, name, operation);
}

static BOOLEAN OwnStore(PCUNICODE_STRING name, ULONG64 who); /* regredirect.h */

static BOOLEAN MayDo(PCUNICODE_STRING name, BOOLEAN write)
{
    /* A private application hive, such as a Store app's own settings. It can only be reached
       by a program that loaded the file itself, so the file rules already decide who that is. */
    UNICODE_STRING private = RTL_CONSTANT_STRING(L"\\REGISTRY\\A\\");
    ULONG64 who = ProcApp(PsGetCurrentProcessId());
    GSW_CLASS cls;
    if (RtlPrefixUnicodeString(&private, name, TRUE)) return TRUE;
    cls = PolicyClass(GSW_KIND_REG, name, who);
    return GswAllowed(cls, write) || (cls == GSW_CLASS_DEFAULT && OwnStore(name, who));
}

static NTSTATUS Decide(PCUNICODE_STRING name, BOOLEAN write, PCWSTR operation)
{
    if (MayDo(name, write)) return STATUS_SUCCESS;
    LogKey(name, operation);
    return STATUS_ACCESS_DENIED;
}

/* operation on an already open key */
static NTSTATUS CheckObject(PVOID object, PCWSTR operation)
{
    PCUNICODE_STRING name = NULL;
    NTSTATUS status;
    if (!object || !NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&gCookie, object, NULL, &name, 0))) {
        LogKey(NULL, operation);
        return STATUS_ACCESS_DENIED;
    }
    status = Decide(name, TRUE, operation);
    CmCallbackReleaseKeyObjectIDEx(name);
    return status;
}

static BOOLEAN KeyExists(PUNICODE_STRING path)
{
    OBJECT_ATTRIBUTES oa;
    HANDLE key;
    InitializeObjectAttributes(&oa, path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_QUERY_VALUE, &oa))) return FALSE;
    ZwClose(key);
    return TRUE;
}

#include "regredirect.h"

/* set or delete value: allowed, redirected to the private copy, or refused */
static NTSTATUS CheckValue(PVOID object, PUNICODE_STRING value, ULONG type, PVOID data, ULONG size,
                           BOOLEAN remove)
{
    PCWSTR operation = remove ? L"delete value" : L"set value";
    PCUNICODE_STRING name = NULL;
    NTSTATUS status;
    if (!object || !NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&gCookie, object, NULL, &name, 0))) {
        LogKey(NULL, operation);
        return STATUS_ACCESS_DENIED;
    }
    if (MayDo(name, TRUE)) {
        status = STATUS_SUCCESS;
    } else {
        status = RedirectValue(object, name, value, type, data, size, remove);
        if (status == STATUS_ACCESS_DENIED) LogKey(name, operation);
        else if (status == STATUS_CALLBACK_BYPASS) ReportKey(GSW_REDIRECT_REG, name, operation);
    }
    CmCallbackReleaseKeyObjectIDEx(name);
    return status;
}

/* rename: the old location must not shield rules, and the new name must be writable */
static NTSTATUS CheckRename(PREG_RENAME_KEY_INFORMATION info)
{
    PCUNICODE_STRING old = NULL;
    UNICODE_STRING full = { 0 };
    PWCHAR buf = NULL;
    NTSTATUS status = STATUS_ACCESS_DENIED;

    if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&gCookie, info->Object, NULL, &old, 0)))
        return status;
    __try {
        UNICODE_STRING leaf = *info->NewName;
        USHORT parent = old->Length / sizeof(WCHAR);
        ULONG len;
        while (parent && old->Buffer[parent - 1] != L'\\') parent--;
        len = parent * sizeof(WCHAR) + leaf.Length;
        if (len > 0xFFFE || PolicyHasRuleBeneath(GSW_KIND_REG, old) ||
            !NT_SUCCESS(Decide(old, TRUE, L"rename")))
            __leave;
        buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, len + sizeof(WCHAR), GSW_TAG);
        if (!buf) __leave;
        RtlCopyMemory(buf, old->Buffer, parent * sizeof(WCHAR));
        RtlCopyMemory(buf + parent, leaf.Buffer, leaf.Length);
        full.Buffer = buf;
        full.Length = full.MaximumLength = (USHORT)len;
        status = Decide(&full, TRUE, L"rename");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_ACCESS_DENIED;
    }
    if (buf) ExFreePoolWithTag(buf, GSW_TAG);
    CmCallbackReleaseKeyObjectIDEx(old);
    return status;
}

/* open or create: the name may be relative to RootObject */
static NTSTATUS CheckOpen(PREG_CREATE_KEY_INFORMATION info, BOOLEAN create)
{
    UNICODE_STRING full = { 0 };
    PCUNICODE_STRING root = NULL;
    PWCHAR buf = NULL;
    BOOLEAN write;
    NTSTATUS status = STATUS_ACCESS_DENIED;

    __try {
        UNICODE_STRING part = *info->CompleteName;
        ULONG len;
        if (part.Length && part.Buffer[0] == L'\\') {
            len = part.Length;
        } else {
            if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&gCookie, info->RootObject, NULL, &root, 0)))
                __leave;
            len = root->Length + sizeof(WCHAR) + part.Length;
        }
        if (len > 0xFFFE) __leave;
        buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, len + sizeof(WCHAR), GSW_TAG);
        if (!buf) __leave;
        full.Buffer = buf;
        full.MaximumLength = (USHORT)len;
        if (root) {
            RtlAppendUnicodeStringToString(&full, root);
            if (part.Length) RtlAppendUnicodeToString(&full, L"\\");
        }
        RtlAppendUnicodeStringToString(&full, &part);
        while (full.Length > sizeof(WCHAR) && full.Buffer[full.Length / sizeof(WCHAR) - 1] == L'\\')
            full.Length -= sizeof(WCHAR);
        /* a link in the private store could lead our own writes to a real key */
        if (create && (((PREG_CREATE_KEY_INFORMATION_V1)info)->Options & REG_OPTION_CREATE_LINK)) {
            LogKey(&full, L"create link");
        } else {
            BOOLEAN exists = KeyExists(&full);
            if (exists || !RedirectNewKey(info, &full, create, &status)) {
                /* creating a missing key is a change */
                write = create && !exists;
                status = Decide(&full, write, write ? L"create" : L"read");
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_ACCESS_DENIED;
        LogKey(NULL, L"open failed");
    }
    if (buf) ExFreePoolWithTag(buf, GSW_TAG);
    if (root) CmCallbackReleaseKeyObjectIDEx(root);
    return status;
}

static NTSTATUS OnRegistry(PVOID context, PVOID argument1, PVOID argument2)
{
    REG_NOTIFY_CLASS cls = (REG_NOTIFY_CLASS)(ULONG_PTR)argument1;
    UNREFERENCED_PARAMETER(context);

    if (!argument2 || ExGetPreviousMode() == KernelMode || (gDiag & GSW_DIAG_REGISTRY) ||
        !ProcIsIsolated(PsGetCurrentProcessId()))
        return STATUS_SUCCESS;

    switch (cls) {
    case RegNtPreCreateKeyEx:
        return CheckOpen(argument2, TRUE);
    case RegNtPreOpenKeyEx:
        return CheckOpen(argument2, FALSE);
    case RegNtPreSetValueKey: {
        PREG_SET_VALUE_KEY_INFORMATION set = argument2;
        return CheckValue(set->Object, set->ValueName, set->Type, set->Data, set->DataSize, FALSE);
    }
    case RegNtPreDeleteKey:
        return CheckObject(((PREG_DELETE_KEY_INFORMATION)argument2)->Object, L"delete key");
    case RegNtPreDeleteValueKey: {
        PREG_DELETE_VALUE_KEY_INFORMATION gone = argument2;
        return CheckValue(gone->Object, gone->ValueName, 0, NULL, 0, TRUE);
    }
    case RegNtPreQueryValueKey:
        return OnQueryValue(argument2);
    case RegNtPreEnumerateKey:
        return OnEnumerateKey(argument2);
    case RegNtPreEnumerateValueKey:
        return OnEnumerateValue(argument2);
    case RegNtPostQueryKey:
        OnQueriedKey(argument2);
        return STATUS_SUCCESS;
    case RegNtPreRenameKey:
        return CheckRename(argument2);
    case RegNtPreSetInformationKey:
        /* tagging the program's own handle changes nothing in the registry */
        if (((PREG_SET_INFORMATION_KEY_INFORMATION)argument2)->KeySetInformationClass == KeySetHandleTagsInformation)
            return STATUS_SUCCESS;
        return CheckObject(((PREG_SET_INFORMATION_KEY_INFORMATION)argument2)->Object, L"key settings");
    case RegNtPreSetKeySecurity:
        return CheckObject(((PREG_SET_KEY_SECURITY_INFORMATION)argument2)->Object, L"permissions");
    default:
        return STATUS_SUCCESS;
    }
}

NTSTATUS RegistryRegister(PDRIVER_OBJECT driver)
{
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"370099.2");
    NTSTATUS status = CmRegisterCallbackEx(OnRegistry, &altitude, driver, NULL, &gCookie, NULL);
    gRegistered = NT_SUCCESS(status);
    return status;
}

void RegistryUnregister(void)
{
    if (gRegistered) { CmUnRegisterCallback(gCookie); gRegistered = FALSE; }
}

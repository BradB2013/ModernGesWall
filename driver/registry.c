/* Registry rules via CmRegisterCallbackEx. */
#include "gsw.h"

static LARGE_INTEGER gCookie;
static BOOLEAN gRegistered;

/* Not MAXIMUM_ALLOWED: Windows opens HKLM and HKCU that way just to read, and refusing it
   breaks DNS and much else. Every change made through such a handle is still checked below
   (set, delete, rename, security), and so is creating a key. */
#define KEY_WRITE_BITS (KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | DELETE | WRITE_DAC | \
    WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL)

static NTSTATUS Decide(PCUNICODE_STRING name, BOOLEAN write)
{
    if (GswAllowed(PolicyClass(GSW_KIND_REG, name, ProcApp(PsGetCurrentProcessId())), write)) return STATUS_SUCCESS;
    LogDeny(GSW_DENY_REG, PsGetCurrentProcessId(), name);
    return STATUS_ACCESS_DENIED;
}

/* operation on an already open key */
static NTSTATUS CheckObject(PVOID object)
{
    PCUNICODE_STRING name = NULL;
    NTSTATUS status;
    if (!object || !NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&gCookie, object, NULL, &name, 0)))
        return STATUS_ACCESS_DENIED;
    status = Decide(name, TRUE);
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
            !NT_SUCCESS(Decide(old, TRUE)))
            __leave;
        buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, len + sizeof(WCHAR), GSW_TAG);
        if (!buf) __leave;
        RtlCopyMemory(buf, old->Buffer, parent * sizeof(WCHAR));
        RtlCopyMemory(buf + parent, leaf.Buffer, leaf.Length);
        full.Buffer = buf;
        full.Length = full.MaximumLength = (USHORT)len;
        status = Decide(&full, TRUE);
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
    BOOLEAN write = (info->DesiredAccess & KEY_WRITE_BITS) != 0;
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
        /* creating a missing key is a write, whatever access was asked for */
        if (create && !write && !KeyExists(&full)) write = TRUE;
        status = Decide(&full, write);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_ACCESS_DENIED;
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
    case RegNtPreSetValueKey:
        return CheckObject(((PREG_SET_VALUE_KEY_INFORMATION)argument2)->Object);
    case RegNtPreDeleteKey:
        return CheckObject(((PREG_DELETE_KEY_INFORMATION)argument2)->Object);
    case RegNtPreDeleteValueKey:
        return CheckObject(((PREG_DELETE_VALUE_KEY_INFORMATION)argument2)->Object);
    case RegNtPreRenameKey:
        return CheckRename(argument2);
    case RegNtPreSetInformationKey:
        return CheckObject(((PREG_SET_INFORMATION_KEY_INFORMATION)argument2)->Object);
    case RegNtPreSetKeySecurity:
        return CheckObject(((PREG_SET_KEY_SECURITY_INFORMATION)argument2)->Object);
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

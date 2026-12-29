/* Minifilter: enforce file rules and label files created by isolated processes. */
#include "gsw.h"

#define EA_NAME "$Kernel.GSW.Untrusted"

NTSTATUS Unload(FLT_FILTER_UNLOAD_FLAGS flags);

#define WRITE_ACCESS_BITS (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | \
    FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL | \
    MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY)
#define READ_ACCESS_BITS (FILE_READ_DATA | FILE_EXECUTE | FILE_READ_EA | GENERIC_READ | \
    GENERIC_EXECUTE | GENERIC_ALL | MAXIMUM_ALLOWED)

static FLT_PREOP_CALLBACK_STATUS Deny(PFLT_CALLBACK_DATA data, PCUNICODE_STRING name)
{
    LogDeny(GSW_DENY_FILE, ULongToHandle(FltGetRequestorProcessId(data)), name);
    data->IoStatus.Status = STATUS_ACCESS_DENIED;
    data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static BOOLEAN FromIsolated(PFLT_CALLBACK_DATA data)
{
    return data->RequestorMode == UserMode &&
           ProcIsIsolated(ULongToHandle(FltGetRequestorProcessId(data)));
}

static NTSTATUS WriteLabel(PFILE_OBJECT file, UCHAR value)
{
    UCHAR buf[sizeof(FILE_FULL_EA_INFORMATION) + sizeof(EA_NAME) + 1] = { 0 };
    PFILE_FULL_EA_INFORMATION ea = (PFILE_FULL_EA_INFORMATION)buf;
    ea->EaNameLength = sizeof(EA_NAME) - 1;
    ea->EaValueLength = value ? 1 : 0; /* an empty value removes the EA */
    RtlCopyMemory(ea->EaName, EA_NAME, sizeof(EA_NAME));
    if (value) ea->EaName[sizeof(EA_NAME)] = value;
    return FsRtlSetKernelEaFile(file, ea,
        FIELD_OFFSET(FILE_FULL_EA_INFORMATION, EaName) + sizeof(EA_NAME) + ea->EaValueLength);
}

static void Label(PFILE_OBJECT file)
{
    /* best effort: volumes without EA support simply stay unlabeled */
    (void)WriteLabel(file, GSW_LABEL_UNTRUSTED);
}

#include "redirect.h"
#include "copymark.h"

/* what PostCreate is asked to do for a program that is not isolated */
#define POST_SCRIPT      1
#define POST_DOCUMENT    2
#define POST_COPY_SOURCE 4
#define POST_COPY_DEST   8
#define POST_LIBRARY     16

static GSW_CLASS ClassFor(PFLT_CALLBACK_DATA data, PFLT_FILE_NAME_INFORMATION info)
{
    ULONG64 who = ProcApp(ULongToHandle(FltGetRequestorProcessId(data)));
    GSW_CLASS cls;
    if (StoreClass(&info->Name, &info->Volume, who, &cls)) return cls;
    return PolicyClass(GSW_KIND_FILE, &info->Name, who);
}

/* TRUE if allowed. Fails closed when the name cannot be obtained. */
static BOOLEAN Check(PFLT_CALLBACK_DATA data, BOOLEAN wantsWrite, BOOLEAN wantsRead)
{
    PFLT_FILE_NAME_INFORMATION info;
    BOOLEAN ok;
    GSW_CLASS cls;
    NTSTATUS status = FltGetFileNameInformation(data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
    /* No name because the folder does not exist: let Windows say "not found". Nothing can be
       opened or created there, and programs treat "access denied" very differently. */
    if (status == STATUS_OBJECT_PATH_NOT_FOUND) return TRUE;
    if (!NT_SUCCESS(status)) { /* fail closed */
        LogDeny(GSW_DENY_FILE, ULongToHandle(FltGetRequestorProcessId(data)),
                &data->Iopb->TargetFileObject->FileName);
        return FALSE;
    }
    cls = ClassFor(data, info);
    ok = TRUE;
    if (wantsWrite) ok = (BOOLEAN)GswAllowed(cls, 1);
    if (ok && wantsRead) ok = (BOOLEAN)GswAllowed(cls, 0);
    /* UNC paths (including \\localhost shares) would sidestep local rules */
    {
        UNICODE_STRING mup = RTL_CONSTANT_STRING(L"\\Device\\Mup");
        if (cls != GSW_CLASS_WRITABLE && RtlPrefixUnicodeString(&mup, &info->Name, TRUE)) ok = FALSE;
    }
    if (!ok) LogDeny(GSW_DENY_FILE, ULongToHandle(FltGetRequestorProcessId(data)), &info->Name);
    FltReleaseFileNameInformation(info);
    return ok;
}

static BOOLEAN EndsWith(PCUNICODE_STRING name, PCWSTR suffix)
{
    UNICODE_STRING s, tail;
    RtlInitUnicodeString(&s, suffix);
    if (name->Length < s.Length || !name->Buffer) return FALSE;
    tail.Buffer = name->Buffer + (name->Length - s.Length) / sizeof(WCHAR);
    tail.Length = tail.MaximumLength = s.Length;
    return RtlEqualUnicodeString(&tail, &s, TRUE);
}

/* script, installer and library types */
static BOOLEAN IsActiveContent(PCUNICODE_STRING file)
{
    static const PCWSTR types[] = { L".ps1", L".psm1", L".psd1", L".bat", L".cmd", L".vbs", L".vbe",
        L".js", L".jse", L".wsf", L".hta", L".msi", L".msp", L".jar", L".py", L".pyw", L".dll", L".cpl" };
    UNICODE_STRING name = *file, stream = RTL_CONSTANT_STRING(L"::$DATA");
    ULONG i;
    if (EndsWith(&name, L"::$DATA")) name.Length -= stream.Length;
    for (i = 0; i < RTL_NUMBER_OF(types); i++)
        if (EndsWith(&name, types[i])) return TRUE;
    return FALSE;
}

BOOLEAN IsHostImage(PCUNICODE_STRING image)
{
    static const PCWSTR hosts[] = { L"\\cmd.exe", L"\\powershell.exe", L"\\powershell_ise.exe", L"\\pwsh.exe",
        L"\\wscript.exe", L"\\cscript.exe", L"\\mshta.exe", L"\\msiexec.exe", L"\\rundll32.exe",
        L"\\regsvr32.exe", L"\\control.exe", L"\\python.exe", L"\\pythonw.exe", L"\\py.exe",
        L"\\java.exe", L"\\javaw.exe", L"\\node.exe", L"\\msbuild.exe", L"\\installutil.exe",
        L"\\msedge.exe", L"\\iexplore.exe", L"\\chrome.exe", L"\\firefox.exe" };
    ULONG i;
    for (i = 0; i < RTL_NUMBER_OF(hosts); i++)
        if (EndsWith(image, hosts[i])) return TRUE;
    return FALSE;
}

/* Programs that handle documents without showing them: the shell, search and antivirus, and
   our own tools. Browsers are left out too: a new one hands the file to the copy already
   running, so isolating it only breaks the hand-off. */
BOOLEAN IsDocumentExempt(PCUNICODE_STRING image)
{
    static const PCWSTR names[] = { L"\\explorer.exe", L"\\searchprotocolhost.exe", L"\\searchfilterhost.exe",
        L"\\msmpeng.exe", L"\\gswctl.exe", L"\\gsw-tray.exe", L"\\msedge.exe", L"\\chrome.exe",
        L"\\firefox.exe", L"\\iexplore.exe" };
    ULONG i;
    for (i = 0; i < RTL_NUMBER_OF(names); i++)
        if (EndsWith(image, names[i])) return TRUE;
    return FALSE;
}

static BOOLEAN IsDocument(PCUNICODE_STRING file)
{
    static const PCWSTR types[] = { L".pdf", L".doc", L".docx", L".docm", L".dot", L".dotm", L".xls", L".xlsx",
        L".xlsm", L".xlsb", L".csv", L".ppt", L".pptx", L".pptm", L".pps", L".ppsx", L".rtf", L".odt", L".ods",
        L".odp", L".txt", L".htm", L".html", L".mht", L".mhtml", L".svg", L".xml", L".chm", L".one", L".pub",
        L".xps", L".zip", L".rar", L".7z", L".iso", L".img" };
    ULONG i;
    for (i = 0; i < RTL_NUMBER_OF(types); i++)
        if (EndsWith(file, types[i])) return TRUE;
    return FALSE;
}

/* a file named on a command line, by its drive or network path */
static BOOLEAN IsUntrustedFile(PCUNICODE_STRING path)
{
    UNICODE_STRING nt = { 0 };
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE handle;
    PFILE_OBJECT file;
    PFLT_FILE_NAME_INFORMATION info;
    BOOLEAN untrusted = FALSE;
    BOOLEAN share = path->Buffer[0] == L'\\';
    ULONG bytes = path->Length + 16 * sizeof(WCHAR);

    if (bytes > 0xFFFE) return FALSE;
    nt.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, bytes, GSW_TAG);
    if (!nt.Buffer) return FALSE;
    nt.MaximumLength = (USHORT)bytes;
    RtlAppendUnicodeToString(&nt, share ? L"\\??\\UNC" : L"\\??\\");
    if (share) {
        UNICODE_STRING rest = *path; /* from the second backslash */
        rest.Buffer++;
        rest.Length -= sizeof(WCHAR);
        rest.MaximumLength = rest.Length;
        RtlAppendUnicodeStringToString(&nt, &rest);
    } else {
        RtlAppendUnicodeStringToString(&nt, path);
    }
    InitializeObjectAttributes(&oa, &nt, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(FltCreateFileEx(gFilter, NULL, &handle, &file, FILE_READ_EA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0, IO_IGNORE_SHARE_ACCESS_CHECK))) {
        untrusted = FileIsLabeled(file);
        if (!untrusted && NT_SUCCESS(FltGetFileNameInformationUnsafe(file, NULL,
                FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info))) {
            untrusted = FileIsForeign(file, &info->Name);
            FltReleaseFileNameInformation(info);
        }
        ObDereferenceObject(file);
        FltClose(handle);
    }
    ExFreePoolWithTag(nt.Buffer, GSW_TAG);
    return untrusted;
}

/* TRUE if a program is being started with an untrusted document to open. Arguments are split at
   spaces outside quotes; the first one is the program itself. */
BOOLEAN NamesUntrustedDocument(PCUNICODE_STRING line)
{
    USHORT n = line->Length / sizeof(WCHAR), i = 0, start, checked = 0;
    BOOLEAN first = TRUE;
    while (i < n && checked < 8) {
        UNICODE_STRING arg;
        BOOLEAN quoted = FALSE;
        while (i < n && line->Buffer[i] == L' ') i++;
        start = i;
        while (i < n && (quoted || line->Buffer[i] != L' ')) {
            if (line->Buffer[i] == L'"') quoted = !quoted;
            i++;
        }
        arg.Buffer = line->Buffer + start;
        arg.Length = (USHORT)((i - start) * sizeof(WCHAR));
        if (first) { first = FALSE; continue; }
        if (arg.Length && arg.Buffer[0] == L'"') { arg.Buffer++; arg.Length -= sizeof(WCHAR); }
        if (arg.Length && arg.Buffer[arg.Length / sizeof(WCHAR) - 1] == L'"') arg.Length -= sizeof(WCHAR);
        arg.MaximumLength = arg.Length;
        if (arg.Length < 4 * sizeof(WCHAR) || !IsDocument(&arg) ||
            !(arg.Buffer[1] == L':' && arg.Buffer[2] == L'\\') && !(arg.Buffer[0] == L'\\' && arg.Buffer[1] == L'\\'))
            continue;
        checked++;
        if (IsUntrustedFile(&arg)) return TRUE;
    }
    return FALSE;
}

/* a program that runs the content of other files */
static BOOLEAN IsScriptHost(void)
{
    PUNICODE_STRING image = NULL;
    BOOLEAN host;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;
    if (ProcIsGuarded(PsGetCurrentProcessId())) return TRUE;
    if (!NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &image))) return FALSE;
    host = IsHostImage(image);
    ExFreePool(image);
    return host;
}

/* The mark browsers put on downloads; Explorer carries it over when unpacking a zip. */
static BOOLEAN HasInternetMark(PCUNICODE_STRING name)
{
    static const WCHAR suffix[] = L":Zone.Identifier";
    UNICODE_STRING stream;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE handle;
    PFILE_OBJECT file;
    LARGE_INTEGER offset = { 0 };
    CHAR text[256] = { 0 };
    BOOLEAN marked = FALSE;
    ULONG bytes = (ULONG)name->Length + sizeof(suffix), i;

    if (bytes > 0xFFFE) return FALSE;
    stream.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, bytes, GSW_TAG);
    if (!stream.Buffer) return FALSE;
    stream.Length = 0;
    stream.MaximumLength = (USHORT)bytes;
    RtlCopyUnicodeString(&stream, name);
    RtlAppendUnicodeToString(&stream, suffix);
    InitializeObjectAttributes(&oa, &stream, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(FltCreateFileEx(gFilter, NULL, &handle, &file, FILE_READ_DATA | SYNCHRONIZE, &oa, &io, NULL,
            FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0, IO_IGNORE_SHARE_ACCESS_CHECK))) {
        if (NT_SUCCESS(ZwReadFile(handle, NULL, NULL, NULL, &io, text, sizeof(text) - 1, &offset, NULL))) {
            for (i = 0; i + 8 < sizeof(text); i++)
                if (RtlEqualMemory(text + i, "ZoneId=", 7) && (text[i + 7] == '3' || text[i + 7] == '4'))
                    marked = TRUE;
        }
        ObDereferenceObject(file);
        FltClose(handle);
    }
    ExFreePoolWithTag(stream.Buffer, GSW_TAG);
    return marked;
}

BOOLEAN LabelVerified(UCHAR label)
{
    return (label == GSW_LABEL_MICROSOFT && gTrustMicrosoft) ||
           (label == GSW_LABEL_PUBLISHER && gPublishers);
}

BOOLEAN FileIsForeign(PFILE_OBJECT file, PCUNICODE_STRING name)
{
    UNICODE_STRING mup = RTL_CONSTANT_STRING(L"\\Device\\Mup\\");
    if (!gOrigins || !name || KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;
    /* a verified Microsoft download stays trusted while that option is on */
    if (LabelVerified(FileLabel(file))) return FALSE;
    if (file->DeviceObject && (file->DeviceObject->Characteristics & FILE_REMOVABLE_MEDIA)) return TRUE;
    return RtlPrefixUnicodeString(&mup, name, TRUE) || HasInternetMark(name);
}

/* A script host opened an untrusted file: isolate it before it can read a line.
   One with administrator rights cannot be contained, so it is refused the file. */
static void OnUntrustedContent(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs)
{
    HANDLE pid = PsGetCurrentProcessId();
    PFLT_FILE_NAME_INFORMATION info;
    BOOLEAN untrusted;
    if (ProcIsIsolated(pid)) return;
    untrusted = FileIsLabeled(objs->FileObject);
    if (!untrusted && NT_SUCCESS(FltGetFileNameInformation(data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info))) {
        untrusted = FileIsForeign(objs->FileObject, &info->Name);
        FltReleaseFileNameInformation(info);
    }
    if (!untrusted) return;
    if (!ProcessIsElevated(PsGetCurrentProcess()) && NT_SUCCESS(ProcSet(pid, TRUE))) {
        LowerIntegrity(PsGetCurrentProcess(), NULL);
        return;
    }
    LogDeny(GSW_DENY_PROC, pid, &objs->FileObject->FileName);
    FltCancelFileOpen(objs->Instance, objs->FileObject);
    data->IoStatus.Status = STATUS_ACCESS_DENIED;
    data->IoStatus.Information = 0;
}

/* document types worth isolating a running program over: containers such as zip and iso
   are left out, since opening one is mostly to copy or list it */
static BOOLEAN IsReadableDocument(PCUNICODE_STRING file)
{
    static const PCWSTR types[] = { L".zip", L".rar", L".7z", L".iso", L".img" };
    ULONG i;
    for (i = 0; i < RTL_NUMBER_OF(types); i++)
        if (EndsWith(file, types[i])) return FALSE;
    return IsDocument(file);
}

/* Windows parts and tools that open documents without acting on them */
static BOOLEAN IsOpenExempt(PCUNICODE_STRING image)
{
    static const PCWSTR names[] = { L"\\dllhost.exe", L"\\prevhost.exe", L"\\svchost.exe", L"\\onedrive.exe",
        L"\\searchindexer.exe", L"\\backgroundtaskhost.exe", L"\\taskhostw.exe", L"\\smartscreen.exe",
        L"\\mpdefendercoreservice.exe", L"\\nissrv.exe", L"\\compattelrunner.exe", L"\\vmtoolsd.exe" };
    ULONG cls = 0, app = 0, net = 0, i;
    if (IsDocumentExempt(image)) return TRUE;
    for (i = 0; i < RTL_NUMBER_OF(names); i++)
        if (EndsWith(image, names[i])) return TRUE;
    PolicyProgram(image, &cls, &app, &net);
    return cls == GSW_CLASS_NEVER;
}

/* A running program opened an untrusted document: isolate it before it reads it. */
static void OnUntrustedDocument(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs)
{
    HANDLE pid = PsGetCurrentProcessId();
    PFLT_FILE_NAME_INFORMATION info;
    PUNICODE_STRING image = NULL;
    ULONG session = 0;
    BOOLEAN untrusted;

    if (ProcIsIsolated(pid) || !NT_SUCCESS(FltGetRequestorSessionId(data, &session)) || !session) return;
    if (!NT_SUCCESS(FltGetFileNameInformation(data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info)))
        return;
    untrusted = FileIsLabeled(objs->FileObject) || FileIsForeign(objs->FileObject, &info->Name);
    if (untrusted && NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &image))) {
        if (!IsOpenExempt(image) && !ProcessIsElevated(PsGetCurrentProcess()) && NT_SUCCESS(ProcSet(pid, TRUE))) {
            LowerIntegrity(PsGetCurrentProcess(), image);
            LogDeny(GSW_ISOLATED_OPEN, pid, &info->Name);
        }
        ExFreePool(image);
    }
    FltReleaseFileNameInformation(info);
}

/* A trusted program is loading a library that came from somewhere untrusted: refuse it. */
static void OnUntrustedLibrary(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs)
{
    HANDLE pid = PsGetCurrentProcessId();
    PFLT_FILE_NAME_INFORMATION info;
    if (ProcIsIsolated(pid) || !NT_SUCCESS(FltGetFileNameInformation(data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info)))
        return;
    if (FileIsLabeled(objs->FileObject) || FileIsForeign(objs->FileObject, &info->Name)) {
        LogDeny(GSW_DENY_LIBRARY, pid, &info->Name);
        FltCancelFileOpen(objs->Instance, objs->FileObject);
        data->IoStatus.Status = STATUS_ACCESS_DENIED;
        data->IoStatus.Information = 0;
    }
    FltReleaseFileNameInformation(info);
}

/* What to check after a program that is not isolated has opened a file. */
static ULONG_PTR Watch(PFLT_CALLBACK_DATA data)
{
    PUNICODE_STRING name = &data->Iopb->TargetFileObject->FileName;
    ACCESS_MASK access = data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    ULONG options = data->Iopb->Parameters.Create.Options & 0x00ffffff;
    ULONG disposition = data->Iopb->Parameters.Create.Options >> 24;
    BOOLEAN reads = (access & (FILE_READ_DATA | GENERIC_READ)) != 0;
    ULONG_PTR what = 0;

    if (data->RequestorMode != UserMode || (options & (FILE_OPEN_BY_FILE_ID | FILE_DIRECTORY_FILE)) ||
        FlagOn(data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY) || !name->Length)
        return 0;
    if (gLevel == GSW_LEVEL_ALL && (access & READ_ACCESS_BITS) && IsActiveContent(name) && IsScriptHost())
        what |= POST_SCRIPT;
    if (gLevel == GSW_LEVEL_ALL && gIsolateOnOpen && reads && !(gDiag & GSW_DIAG_LABELS) && IsReadableDocument(name))
        what |= POST_DOCUMENT;
    /* the loader asks to execute what it is about to map; reading for an icon does not */
    if (gLevel == GSW_LEVEL_ALL && gLibraries && !(gDiag & GSW_DIAG_LABELS) &&
        (access & (FILE_EXECUTE | GENERIC_EXECUTE)) &&
        (EndsWith(name, L".dll") || EndsWith(name, L".ocx") || EndsWith(name, L".cpl")))
        what |= POST_LIBRARY;
    /* leave alone anyone negotiating an oplock: looking at the file would break it */
    if (gCopyMarks && !(gDiag & GSW_DIAG_LABELS) &&
        !(options & (FILE_COMPLETE_IF_OPLOCKED | FILE_OPEN_REQUIRING_OPLOCK | FILE_RESERVE_OPFILTER))) {
        if (reads) what |= POST_COPY_SOURCE;
        if ((access & (FILE_WRITE_DATA | GENERIC_WRITE)) && disposition != FILE_OPEN && CopyPending(NULL))
            what |= POST_COPY_DEST;
    }
    return what;
}

/* named pipes and mailslots are not files: file rules do not apply to them */
static BOOLEAN IsPipe(PCFLT_RELATED_OBJECTS objs)
{
    PDEVICE_OBJECT device = objs->FileObject ? objs->FileObject->DeviceObject : NULL;
    return device && (device->DeviceType == FILE_DEVICE_NAMED_PIPE || device->DeviceType == FILE_DEVICE_MAILSLOT);
}

/* Pipes are open to isolated programs unless a rule says otherwise. */
static FLT_PREOP_CALLBACK_STATUS PrePipe(PFLT_CALLBACK_DATA data)
{
    PFLT_FILE_NAME_INFORMATION info;
    HANDLE pid = ULongToHandle(FltGetRequestorProcessId(data));
    BOOLEAN denied;
    if (!FromIsolated(data) || (gDiag & GSW_DIAG_FILES) ||
        !NT_SUCCESS(FltGetFileNameInformation(data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &info)))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    denied = PolicyClass(GSW_KIND_PIPE, &info->Name, ProcApp(pid)) == GSW_CLASS_SECRET;
    if (denied) LogDeny(GSW_DENY_FILE, pid, &info->Name);
    FltReleaseFileNameInformation(info);
    if (!denied) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    data->IoStatus.Status = STATUS_ACCESS_DENIED;
    data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static FLT_PREOP_CALLBACK_STATUS PreCreate(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs, PVOID *ctx)
{
    ACCESS_MASK access;
    ULONG options, disposition;
    BOOLEAN wantsWrite, wantsRead;

    *ctx = NULL;
    if (FlagOn(data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (IsPipe(objs)) return PrePipe(data);
    if (!FromIsolated(data)) {
        ULONG_PTR what = Watch(data);
        if (!what) return FLT_PREOP_SUCCESS_NO_CALLBACK;
        *ctx = (PVOID)what;
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    access = data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    options = data->Iopb->Parameters.Create.Options & 0x00ffffff;
    disposition = data->Iopb->Parameters.Create.Options >> 24;

    wantsWrite = (access & WRITE_ACCESS_BITS) != 0 || disposition != FILE_OPEN ||
                 (options & FILE_DELETE_ON_CLOSE) != 0;
    wantsRead = (access & READ_ACCESS_BITS) != 0;
    if (gDiag & GSW_DIAG_FILES)
        return wantsWrite ? FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
    /* complete-if-oplocked would deadlock the copying and labeling below */
    if (wantsWrite && (options & FILE_COMPLETE_IF_OPLOCKED)) {
        LogDeny(GSW_DENY_FILE, ULongToHandle(FltGetRequestorProcessId(data)),
                &data->Iopb->TargetFileObject->FileName);
        data->IoStatus.Status = STATUS_ACCESS_DENIED;
        data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    /* may rewrite the request to point at a private copy */
    if (!(options & (FILE_OPEN_BY_FILE_ID | FILE_DIRECTORY_FILE))) {
        FLT_PREOP_CALLBACK_STATUS result;
        if (Redirect(data, objs, access, options, disposition, wantsWrite, &result))
            return result;
    }

    /* by-ID opens have no path to match */
    if (options & FILE_OPEN_BY_FILE_ID) {
        UNICODE_STRING byId = RTL_CONSTANT_STRING(L"(a file opened by its ID number)");
        LogDeny(GSW_DENY_FILE, ULongToHandle(FltGetRequestorProcessId(data)), &byId);
    }
    if ((options & FILE_OPEN_BY_FILE_ID) ||
        !Check(data, wantsWrite, wantsRead)) {
        data->IoStatus.Status = STATUS_ACCESS_DENIED;
        data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return wantsWrite ? FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* administrator request from the control port */
NTSTATUS FileSetLabel(PUNICODE_STRING path, UCHAR value)
{
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE handle;
    PFILE_OBJECT file;
    NTSTATUS status;
    /* the tray sends a \Device\ path it has already resolved; follow no links */
    InitializeObjectAttributes(&oa, path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE, NULL, NULL);
    status = FltCreateFileEx(gFilter, NULL, &handle, &file, FILE_READ_EA | FILE_WRITE_EA | SYNCHRONIZE,
        &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0,
        IO_IGNORE_SHARE_ACCESS_CHECK);
    if (!NT_SUCCESS(status)) return status;
    status = WriteLabel(file, value);
    ObDereferenceObject(file);
    FltClose(handle);
    return status;
}

UCHAR FileLabel(PFILE_OBJECT file)
{
    UCHAR listBuf[sizeof(FILE_GET_EA_INFORMATION) + sizeof(EA_NAME)] = { 0 };
    UCHAR out[sizeof(FILE_FULL_EA_INFORMATION) + sizeof(EA_NAME) + 8] = { 0 };
    PFILE_GET_EA_INFORMATION want = (PFILE_GET_EA_INFORMATION)listBuf;
    PFILE_FULL_EA_INFORMATION got = (PFILE_FULL_EA_INFORMATION)out;
    ULONG len = 0;
    NTSTATUS status;
    want->EaNameLength = sizeof(EA_NAME) - 1;
    RtlCopyMemory(want->EaName, EA_NAME, sizeof(EA_NAME));
    status = FsRtlQueryKernelEaFile(file, out, sizeof(out), FALSE, want,
                                    sizeof(listBuf), NULL, TRUE, &len);
    /* a missing EA comes back as success with an empty value */
    if (!NT_SUCCESS(status) || len == 0 || got->EaValueLength == 0 || got->EaNameLength >= sizeof(EA_NAME) + 8)
        return 0;
    return (UCHAR)got->EaName[got->EaNameLength + 1];
}

BOOLEAN FileIsLabeled(PFILE_OBJECT file)
{
    UCHAR value = FileLabel(file);
    return value != 0 && !LabelVerified(value);
}

static FLT_POSTOP_CALLBACK_STATUS PostCreate(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs,
                                             PVOID ctx, FLT_POST_OPERATION_FLAGS flags)
{
    BOOLEAN isDir = FALSE;
    if ((flags & FLTFL_POST_OPERATION_DRAINING) || !NT_SUCCESS(data->IoStatus.Status) ||
        data->IoStatus.Status == STATUS_REPARSE ||
        data->IoStatus.Status == STATUS_OPLOCK_BREAK_IN_PROGRESS || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return FLT_POSTOP_FINISHED_PROCESSING;
    if (ctx) {
        ULONG_PTR what = (ULONG_PTR)ctx;
        if (what & (POST_COPY_SOURCE | POST_COPY_DEST)) {
            if (NT_SUCCESS(FltIsDirectory(objs->FileObject, objs->Instance, &isDir)) && !isDir) {
                WCHAR ext[COPY_EXT];
                if ((what & POST_COPY_DEST) &&
                    (data->IoStatus.Information == FILE_CREATED || data->IoStatus.Information == FILE_OVERWRITTEN ||
                     data->IoStatus.Information == FILE_SUPERSEDED) &&
                    Extension(&objs->FileObject->FileName, ext) && CopyPending(ext))
                    Label(objs->FileObject);
                else if ((what & POST_COPY_SOURCE) && FileIsLabeled(objs->FileObject))
                    CopyRemember(objs->FileObject);
            }
        }
        if (what & POST_DOCUMENT) OnUntrustedDocument(data, objs);
        if (what & POST_SCRIPT) OnUntrustedContent(data, objs);
        if ((what & POST_LIBRARY) && NT_SUCCESS(data->IoStatus.Status)) OnUntrustedLibrary(data, objs);
        /* a refused open gets no cleanup, so drop what was remembered about it */
        if (!NT_SUCCESS(data->IoStatus.Status)) CopyForget(objs->FileObject);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (NT_SUCCESS(FltIsDirectory(objs->FileObject, objs->Instance, &isDir)) && !isDir)
        if (!(gDiag & GSW_DIAG_LABELS)) Label(objs->FileObject);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* Rename, hard link, delete, truncate, attributes. */
static FLT_PREOP_CALLBACK_STATUS PreSetInfo(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs, PVOID *ctx)
{
    FILE_INFORMATION_CLASS cls = data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    PFLT_FILE_NAME_INFORMATION dest;
    PFILE_RENAME_INFORMATION r;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(ctx);

    if (IsPipe(objs) || !FromIsolated(data) || cls == FilePositionInformation || (gDiag & GSW_DIAG_FILES))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!Check(data, TRUE, FALSE)) {
        data->IoStatus.Status = STATUS_ACCESS_DENIED;
        data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    if (cls == FileRenameInformation || cls == FileRenameInformationEx) {
        PFLT_FILE_NAME_INFORMATION src;
        BOOLEAN shields;
        if (!NT_SUCCESS(FltGetFileNameInformation(data,
                FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &src)))
            return Deny(data, NULL);
        shields = PolicyHasRuleBeneath(GSW_KIND_FILE, &src->Name);
        FltReleaseFileNameInformation(src);
        if (shields) return Deny(data, NULL);
    }
    if (cls != FileRenameInformation && cls != FileRenameInformationEx &&
        cls != FileLinkInformation && cls != FileLinkInformationEx)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* FILE_LINK_INFORMATION has the same layout as FILE_RENAME_INFORMATION for these fields */
    r = data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    status = FltGetDestinationFileNameInformation(objs->Instance, objs->FileObject,
        r->RootDirectory, r->FileName, r->FileNameLength,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &dest);
    if (!NT_SUCCESS(status)) return Deny(data, NULL);
    if (!GswAllowed(ClassFor(data, dest), 1)) {
        FLT_PREOP_CALLBACK_STATUS res = Deny(data, &dest->Name);
        FltReleaseFileNameInformation(dest);
        return res;
    }
    FltReleaseFileNameInformation(dest);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

#ifndef FSCTL_SET_REPARSE_POINT_EX
#define FSCTL_SET_REPARSE_POINT_EX CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 259, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#endif

/* Isolated programs may not create junctions or other links: they could point the
   store, or a tool that tidies it, at protected files. */
static FLT_PREOP_CALLBACK_STATUS PreFsControl(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs, PVOID *ctx)
{
    ULONG code = data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
    UNREFERENCED_PARAMETER(ctx);
    if (IsPipe(objs) || (code != FSCTL_SET_REPARSE_POINT && code != FSCTL_SET_REPARSE_POINT_EX) || !FromIsolated(data) || (gDiag & GSW_DIAG_FILES))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    return Deny(data, NULL);
}

#include "dirmerge.h"

static const FLT_CONTEXT_REGISTRATION Contexts[] = {
    { FLT_STREAMHANDLE_CONTEXT, 0, CleanupListing, sizeof(LISTING), GSW_TAG },
    { FLT_CONTEXT_END }
};

static const FLT_OPERATION_REGISTRATION Ops[] = {
    { IRP_MJ_FILE_SYSTEM_CONTROL, 0, PreFsControl, NULL },
    { IRP_MJ_CREATE, 0, PreCreate, PostCreate },
    { IRP_MJ_SET_INFORMATION, 0, PreSetInfo, NULL },
    { IRP_MJ_DIRECTORY_CONTROL, 0, PreDirectory, PostDirectory },
    { IRP_MJ_CLEANUP, 0, PreCleanup, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION Registration = {
    sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION, FLTFL_REGISTRATION_SUPPORT_NPFS_MSFS,
    Contexts, Ops, Unload,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

NTSTATUS FilesRegister(PDRIVER_OBJECT driver)
{
    return FltRegisterFilter(driver, &Registration, &gFilter);
}

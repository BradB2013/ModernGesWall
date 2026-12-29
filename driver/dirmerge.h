/* Merged folder listings, included by files.c after redirect.h.

   An isolated program listing a folder sees the real entries, with the size and times of its
   private copy where it has one, followed by the files that exist only in its copy of the
   folder. The file system formats those entries itself: we ask it for one at a time from the
   store folder. Everything here runs on the requesting thread with that user's access. */

#define LIST_LIMIT (64 * 1024)

typedef struct {
    EX_PUSH_LOCK Lock;
    UNICODE_STRING Original; /* the folder being listed, no trailing separator */
    UNICODE_STRING Shadow;   /* the program's copy of it; empty if listings are left alone */
    UNICODE_STRING Pattern;  /* what was asked for; empty means everything */
    OPENED Copy;             /* the copy folder, open while the program's handle is */
    BOOLEAN Started;         /* its own entries are being read */
} LISTING;

/* Where each listing format keeps the file name. FALSE for formats we leave alone. */
static BOOLEAN NameAt(FILE_INFORMATION_CLASS cls, ULONG *name, ULONG *length, BOOLEAN *details)
{
    *length = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileNameLength);
    *details = TRUE; /* times and sizes at the usual offsets */
    switch (cls) {
    case FileDirectoryInformation: *name = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileName); return TRUE;
    case FileFullDirectoryInformation: *name = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileName); return TRUE;
    case FileBothDirectoryInformation: *name = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileName); return TRUE;
    case FileIdBothDirectoryInformation: *name = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileName); return TRUE;
    case FileIdFullDirectoryInformation: *name = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileName); return TRUE;
    case FileIdExtdDirectoryInformation: *name = FIELD_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, FileName); return TRUE;
    case FileIdExtdBothDirectoryInformation:
        *name = FIELD_OFFSET(FILE_ID_EXTD_BOTH_DIR_INFORMATION, FileName);
        return TRUE;
    case FileNamesInformation:
        *name = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName);
        *length = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileNameLength);
        *details = FALSE;
        return TRUE;
    default: return FALSE;
    }
}

/* folder\name in new paged memory; name must be a single component */
static BOOLEAN Join(PCUNICODE_STRING folder, PCWCH name, ULONG bytes, UNICODE_STRING *out)
{
    ULONG total = (ULONG)folder->Length + sizeof(WCHAR) + bytes, i;
    if (!bytes || total > 0xFFFE) return FALSE;
    for (i = 0; i < bytes / sizeof(WCHAR); i++)
        if (name[i] == L'\\' || name[i] == L':') return FALSE;
    out->Buffer = ExAllocatePool2(POOL_FLAG_PAGED, total, GSW_TAG);
    if (!out->Buffer) return FALSE;
    RtlCopyMemory(out->Buffer, folder->Buffer, folder->Length);
    out->Buffer[folder->Length / sizeof(WCHAR)] = L'\\';
    RtlCopyMemory(out->Buffer + folder->Length / sizeof(WCHAR) + 1, name, bytes);
    out->Length = out->MaximumLength = (USHORT)total;
    return TRUE;
}

/* FALSE if the program has no copy of this folder, which is the usual case */
static BOOLEAN OpenCopyFolder(PCFLT_RELATED_OBJECTS objs, LISTING *list)
{
    if (list->Copy.Object) return TRUE;
    list->Started = FALSE;
    return NT_SUCCESS(OpenAs(objs, &list->Shadow, FILE_LIST_DIRECTORY,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                             FILE_DIRECTORY_FILE, &list->Copy, NULL));
}

/* show the private copy's size and times on an entry for a file that has one */
static void UseCopyDetails(PCFLT_RELATED_OBJECTS objs, LISTING *list, PFILE_DIRECTORY_INFORMATION entry,
                           PCWCH name, ULONG bytes)
{
    UNICODE_STRING path;
    OPENED copy = { 0 };
    FILE_NETWORK_OPEN_INFORMATION now;
    if (!Join(&list->Shadow, name, bytes, &path)) return;
    if (NT_SUCCESS(OpenAs(objs, &path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          FILE_OPEN, FILE_NON_DIRECTORY_FILE, &copy, NULL)) &&
        NT_SUCCESS(FltQueryInformationFile(objs->Instance, copy.Object, &now, sizeof(now),
                                           FileNetworkOpenInformation, NULL))) {
        entry->CreationTime = now.CreationTime;
        entry->LastAccessTime = now.LastAccessTime;
        entry->LastWriteTime = now.LastWriteTime;
        entry->ChangeTime = now.ChangeTime;
        entry->EndOfFile = now.EndOfFile;
        entry->AllocationSize = now.AllocationSize;
    }
    CloseOpened(&copy);
    ExFreePoolWithTag(path.Buffer, GSW_TAG);
}

/* real entries: work on our own copy, so the program cannot change them while we read */
static void UpdateEntries(PCFLT_RELATED_OBJECTS objs, LISTING *list, FILE_INFORMATION_CLASS cls,
                          PUCHAR buffer, ULONG length)
{
    ULONG nameAt, lengthAt, at = 0, next, bytes;
    BOOLEAN details;
    PUCHAR mine;
    if (!NameAt(cls, &nameAt, &lengthAt, &details) || !details || !length || length > LIST_LIMIT) return;
    mine = ExAllocatePool2(POOL_FLAG_PAGED, length, GSW_TAG);
    if (!mine) return;
    __try {
        RtlCopyMemory(mine, buffer, length);
        while (at <= length && nameAt <= length - at) {
            bytes = *(ULONG *)(mine + at + lengthAt);
            next = *(ULONG *)(mine + at);
            if (bytes > length - at - nameAt) break;
            UseCopyDetails(objs, list, (PFILE_DIRECTORY_INFORMATION)(mine + at),
                           (PCWCH)(mine + at + nameAt), bytes);
            if (!next || next > length - at) break;
            at += next;
        }
        RtlCopyMemory(buffer, mine, length);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    ExFreePoolWithTag(mine, GSW_TAG);
}

/* TRUE for a name the real listing did not contain */
static BOOLEAN OnlyInCopy(PCFLT_RELATED_OBJECTS objs, LISTING *list, PCWCH name, ULONG bytes)
{
    static const WCHAR temp[] = L".gswtmp";
    UNICODE_STRING path, tail;
    OPENED real = { 0 };
    NTSTATUS status;
    ULONG chars = bytes / sizeof(WCHAR);

    if ((chars == 1 && name[0] == L'.') || (chars == 2 && name[0] == L'.' && name[1] == L'.')) return FALSE;
    if (bytes >= sizeof(temp) - sizeof(WCHAR)) { /* a copy still being made */
        RtlInitUnicodeString(&tail, temp);
        path.Buffer = (PWCH)name + chars - tail.Length / sizeof(WCHAR);
        path.Length = path.MaximumLength = tail.Length;
        if (RtlEqualUnicodeString(&path, &tail, TRUE)) return FALSE;
    }
    if (!Join(&list->Original, name, bytes, &path)) return FALSE;
    status = OpenAs(objs, &path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    FILE_OPEN, 0, &real, NULL);
    CloseOpened(&real);
    ExFreePoolWithTag(path.Buffer, GSW_TAG);
    return status == STATUS_OBJECT_NAME_NOT_FOUND;
}

/* The real folder has nothing more: hand out the next entry only the copy has. */
static void NextFromCopy(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs, LISTING *list,
                         FILE_INFORMATION_CLASS cls, PUCHAR buffer, ULONG length)
{
    ULONG nameAt, lengthAt, got, bytes, tries;
    BOOLEAN details, restart;
    PUCHAR entry;

    if (!NameAt(cls, &nameAt, &lengthAt, &details)) return;
    if (length > LIST_LIMIT) length = LIST_LIMIT;
    if (length < nameAt + sizeof(WCHAR)) return;
    if (!OpenCopyFolder(objs, list)) return;
    entry = ExAllocatePool2(POOL_FLAG_PAGED, length, GSW_TAG);
    if (!entry) return;
    for (tries = 0; tries < 100000; tries++) {
        got = 0;
        restart = !list->Started;
        list->Started = TRUE;
        if (!NT_SUCCESS(FltQueryDirectoryFile(objs->Instance, list->Copy.Object, entry, length, cls, TRUE,
                restart && list->Pattern.Length ? &list->Pattern : NULL, restart, &got)))
            break;
        if (got < nameAt || got > length) break;
        bytes = *(ULONG *)(entry + lengthAt);
        if (bytes > got - nameAt) break;
        if (!OnlyInCopy(objs, list, (PCWCH)(entry + nameAt), bytes)) continue;
        *(ULONG *)entry = 0; /* a single entry */
        __try {
            RtlCopyMemory(buffer, entry, got);
            data->IoStatus.Status = STATUS_SUCCESS;
            data->IoStatus.Information = got;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            data->IoStatus.Status = GetExceptionCode();
            data->IoStatus.Information = 0;
        }
        break;
    }
    ExFreePoolWithTag(entry, GSW_TAG);
}

static VOID CleanupListing(PFLT_CONTEXT context, FLT_CONTEXT_TYPE type)
{
    LISTING *list = context;
    UNREFERENCED_PARAMETER(type);
    CloseOpened(&list->Copy);
    if (list->Original.Buffer) ExFreePoolWithTag(list->Original.Buffer, GSW_TAG);
    if (list->Shadow.Buffer) ExFreePoolWithTag(list->Shadow.Buffer, GSW_TAG);
    if (list->Pattern.Buffer) ExFreePoolWithTag(list->Pattern.Buffer, GSW_TAG);
}

/* Fills Original, Shadow and Pattern for a newly listed folder. */
static void DescribeListing(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs, LISTING *list)
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    PUNICODE_STRING pattern = data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileName;
    UNICODE_STRING root, name;
    WCHAR rootBuf[GSW_MAX_PATH], own[APP_CHARS];
    ULONG64 who = ProcApp(PsGetCurrentProcessId());
    GSW_CLASS cls;
    ULONG len;
    USHORT rest;
    UNREFERENCED_PARAMETER(objs);

    RtlInitEmptyUnicodeString(&root, rootBuf, sizeof(rootBuf));
    if (!PolicyRedirectRoot(&root) ||
        !NT_SUCCESS(FltGetFileNameInformation(data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info)))
        return;
    if (!NT_SUCCESS(FltParseFileNameInformation(info)) || StoreClass(&info->Name, &info->Volume, 0, &cls))
        goto done;
    name = info->Name;
    while (name.Length > info->Volume.Length && name.Buffer[name.Length / sizeof(WCHAR) - 1] == L'\\')
        name.Length -= sizeof(WCHAR);
    /* the same places, on the same volume, that writes are redirected */
    cls = PolicyClass(GSW_KIND_FILE, &name, who);
    if ((cls != GSW_CLASS_REDIRECT && !(cls == GSW_CLASS_DEFAULT && PolicyRedirectAll())) ||
        !info->Volume.Length || name.Length < info->Volume.Length ||
        !RtlPrefixUnicodeString(&info->Volume, &root, TRUE) || root.Length <= info->Volume.Length ||
        root.Buffer[info->Volume.Length / sizeof(WCHAR)] != L'\\')
        goto done;

    rest = name.Length - info->Volume.Length;
    len = (ULONG)root.Length + sizeof(own) + rest;
    if (len > 0xFFFE) goto done;
    list->Original.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, name.Length, GSW_TAG);
    list->Shadow.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, len, GSW_TAG);
    if (!list->Original.Buffer || !list->Shadow.Buffer) goto done; /* Shadow.Length stays 0 */
    RtlCopyMemory(list->Original.Buffer, name.Buffer, name.Length);
    list->Original.Length = list->Original.MaximumLength = name.Length;
    if (pattern && pattern->Length && pattern->Length <= 1024) {
        list->Pattern.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, pattern->Length, GSW_TAG);
        if (!list->Pattern.Buffer) goto done;
        RtlCopyMemory(list->Pattern.Buffer, pattern->Buffer, pattern->Length);
        list->Pattern.Length = list->Pattern.MaximumLength = pattern->Length;
    }
    AppFolder(own, (who & GSW_SPAWNED) ? 0 : (ULONG)who);
    RtlCopyMemory(list->Shadow.Buffer, root.Buffer, root.Length);
    RtlCopyMemory(list->Shadow.Buffer + root.Length / sizeof(WCHAR), own, sizeof(own));
    RtlCopyMemory(list->Shadow.Buffer + (root.Length + sizeof(own)) / sizeof(WCHAR),
                  name.Buffer + info->Volume.Length / sizeof(WCHAR), rest);
    list->Shadow.MaximumLength = list->Shadow.Length = (USHORT)len;
done:
    FltReleaseFileNameInformation(info);
}

/* the program closed its handle: close ours now, on its thread */
static FLT_PREOP_CALLBACK_STATUS PreCleanup(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs, PVOID *ctx)
{
    LISTING *list;
    UNREFERENCED_PARAMETER(data);
    UNREFERENCED_PARAMETER(ctx);
    CopyForget(objs->FileObject);
    if (KeGetCurrentIrql() == PASSIVE_LEVEL &&
        NT_SUCCESS(FltGetStreamHandleContext(objs->Instance, objs->FileObject, (PFLT_CONTEXT *)&list))) {
        KeEnterCriticalRegion();
        ExAcquirePushLockExclusive(&list->Lock);
        CloseOpened(&list->Copy);
        ExReleasePushLockExclusive(&list->Lock);
        KeLeaveCriticalRegion();
        FltReleaseContext(list);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS PreDirectory(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs, PVOID *ctx)
{
    UNREFERENCED_PARAMETER(ctx);
    if (data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY || IsPipe(objs) || !FromIsolated(data) ||
        (gDiag & GSW_DIAG_FILES) ||
        FltGetRequestorProcessId(data) != HandleToULong(PsGetCurrentProcessId()))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    return FLT_PREOP_SYNCHRONIZE; /* the rest runs on this thread */
}

static FLT_POSTOP_CALLBACK_STATUS PostDirectory(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs,
                                                PVOID ctx, FLT_POST_OPERATION_FLAGS flags)
{
    NTSTATUS status = data->IoStatus.Status;
    FILE_INFORMATION_CLASS cls;
    LISTING *list = NULL, *old = NULL;
    PUCHAR buffer;
    ULONG length;
    BOOLEAN done;
    UNREFERENCED_PARAMETER(ctx);

    done = status == STATUS_NO_MORE_FILES || status == STATUS_NO_SUCH_FILE;
    if ((flags & FLTFL_POST_OPERATION_DRAINING) || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        (!done && status != STATUS_SUCCESS))
        return FLT_POSTOP_FINISHED_PROCESSING;

    if (!NT_SUCCESS(FltGetStreamHandleContext(objs->Instance, objs->FileObject, (PFLT_CONTEXT *)&list))) {
        if (!NT_SUCCESS(FltAllocateContext(gFilter, FLT_STREAMHANDLE_CONTEXT, sizeof(*list), PagedPool,
                                           (PFLT_CONTEXT *)&list)))
            return FLT_POSTOP_FINISHED_PROCESSING;
        RtlZeroMemory(list, sizeof(*list));
        ExInitializePushLock(&list->Lock);
        DescribeListing(data, objs, list);
        status = FltSetStreamHandleContext(objs->Instance, objs->FileObject, FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                           list, (PFLT_CONTEXT *)&old);
        if (!NT_SUCCESS(status)) {
            FltReleaseContext(list);
            if (status != STATUS_FLT_CONTEXT_ALREADY_DEFINED || !old) return FLT_POSTOP_FINISHED_PROCESSING;
            list = old;
        }
    }

    if (list->Shadow.Length) {
        cls = data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass;
        length = data->Iopb->Parameters.DirectoryControl.QueryDirectory.Length;
        buffer = data->Iopb->Parameters.DirectoryControl.QueryDirectory.MdlAddress
            ? MmGetSystemAddressForMdlSafe(data->Iopb->Parameters.DirectoryControl.QueryDirectory.MdlAddress,
                                           NormalPagePriority | MdlMappingNoExecute)
            : data->Iopb->Parameters.DirectoryControl.QueryDirectory.DirectoryBuffer;
        if (buffer) {
            KeEnterCriticalRegion();
            ExAcquirePushLockExclusive(&list->Lock);
            if (data->Iopb->OperationFlags & SL_RESTART_SCAN) list->Started = FALSE;
            if (done)
                NextFromCopy(data, objs, list, cls, buffer, length);
            else if (data->IoStatus.Information && data->IoStatus.Information <= length &&
                     OpenCopyFolder(objs, list))
                UpdateEntries(objs, list, cls, buffer, (ULONG)data->IoStatus.Information);
            ExReleasePushLockExclusive(&list->Lock);
            KeLeaveCriticalRegion();
        }
    }
    FltReleaseContext(list);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

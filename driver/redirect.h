/* File redirection (copy on write), included by files.c.
   Every file the driver opens here is access-checked against the requesting user, so a
   redirected program can never read or create anything it could not have without us. */

#define COPY_CHUNK (64 * 1024)
#define COPY_LIMIT (64LL * 1024 * 1024)

/* strictly below the store; the store folder itself stays protected */
static BOOLEAN InStore(PCUNICODE_STRING name)
{
    WCHAR buf[GSW_MAX_PATH];
    UNICODE_STRING root;
    RtlInitEmptyUnicodeString(&root, buf, sizeof(buf));
    return PolicyRedirectRoot(&root) && name->Length > root.Length &&
           name->Buffer[root.Length / sizeof(WCHAR)] == L'\\' &&
           RtlPrefixUnicodeString(&root, name, TRUE);
}

typedef struct { HANDLE Handle; PFILE_OBJECT Object; } OPENED;

static void CloseOpened(OPENED *o)
{
    if (o->Object) { ObDereferenceObject(o->Object); o->Object = NULL; }
    if (o->Handle) { FltClose(o->Handle); o->Handle = NULL; }
}

/* Open below this filter with the caller's rights. Fails if a link leads elsewhere. */
static NTSTATUS OpenAs(PCFLT_RELATED_OBJECTS objs, PUNICODE_STRING path, ACCESS_MASK access,
                       ULONG share, ULONG disposition, ULONG options, OPENED *out, ULONG_PTR *information)
{
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io = { 0 };
    PFLT_FILE_NAME_INFORMATION real;
    NTSTATUS status;
    out->Handle = NULL;
    out->Object = NULL;
    InitializeObjectAttributes(&oa, path,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE | OBJ_FORCE_ACCESS_CHECK, NULL, NULL);
    status = FltCreateFileEx(gFilter, objs->Instance, &out->Handle, &out->Object, access | SYNCHRONIZE,
        &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, share, disposition,
        options | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0, IO_FORCE_ACCESS_CHECK);
    if (!NT_SUCCESS(status)) return status;
    if (information) *information = io.Information;
    status = FltGetFileNameInformationUnsafe(out->Object, objs->Instance,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &real);
    if (NT_SUCCESS(status)) {
        if (!RtlEqualUnicodeString(&real->Name, path, TRUE)) status = STATUS_ACCESS_DENIED;
        FltReleaseFileNameInformation(real);
    }
    if (!NT_SUCCESS(status)) CloseOpened(out);
    return status;
}

/* Create each folder of the store path that leads to 'path'. */
static NTSTATUS MakeParents(PCFLT_RELATED_OBJECTS objs, PUNICODE_STRING path, USHORT rootBytes)
{
    USHORT i;
    for (i = rootBytes / sizeof(WCHAR) + 1; i < path->Length / sizeof(WCHAR); i++) {
        UNICODE_STRING part;
        OPENED dir;
        NTSTATUS status;
        if (path->Buffer[i] != L'\\') continue;
        part = *path;
        part.Length = i * sizeof(WCHAR);
        status = OpenAs(objs, &part, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        FILE_OPEN_IF, FILE_DIRECTORY_FILE, &dir, NULL);
        if (!NT_SUCCESS(status)) return status;
        CloseOpened(&dir);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS CopyContents(PCFLT_RELATED_OBJECTS objs, PFILE_OBJECT from, PFILE_OBJECT to)
{
    FILE_STANDARD_INFORMATION size;
    LARGE_INTEGER offset = { 0 };
    PVOID buffer;
    NTSTATUS status = FltQueryInformationFile(objs->Instance, from, &size, sizeof(size),
                                              FileStandardInformation, NULL);
    if (!NT_SUCCESS(status)) return status;
    if (size.EndOfFile.QuadPart > COPY_LIMIT) return STATUS_FILE_TOO_LARGE;
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, COPY_CHUNK, GSW_TAG);
    if (!buffer) return STATUS_INSUFFICIENT_RESOURCES;
    while (offset.QuadPart < size.EndOfFile.QuadPart) {
        ULONG got = 0, put = 0;
        status = FltReadFile(objs->Instance, from, &offset, COPY_CHUNK, buffer,
                             FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET, &got, NULL, NULL);
        if (!NT_SUCCESS(status) || got == 0) break;
        status = FltWriteFile(objs->Instance, to, &offset, got, buffer,
                              FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET, &put, NULL, NULL);
        if (NT_SUCCESS(status) && put != got) status = STATUS_DISK_FULL;
        if (!NT_SUCCESS(status)) break;
        offset.QuadPart += got;
    }
    ExFreePoolWithTag(buffer, GSW_TAG);
    return status;
}

/* Make the private copy of an existing file, if there is not one already. */
static NTSTATUS MakeCopy(PCFLT_RELATED_OBJECTS objs, PFILE_OBJECT original, PUNICODE_STRING copy)
{
    OPENED out;
    ULONG_PTR how = 0;
    NTSTATUS status = OpenAs(objs, copy, FILE_WRITE_DATA | DELETE, 0, FILE_CREATE,
                             FILE_NON_DIRECTORY_FILE, &out, &how);
    if (status == STATUS_OBJECT_NAME_COLLISION) return STATUS_SUCCESS;
    if (!NT_SUCCESS(status)) return status;
    status = CopyContents(objs, original, out.Object);
    if (NT_SUCCESS(status)) {
        Label(out.Object);
    } else {
        /* never leave a partial copy behind */
        FILE_DISPOSITION_INFORMATION gone = { TRUE };
        (void)FltSetInformationFile(objs->Instance, out.Object, &gone, sizeof(gone), FileDispositionInformation);
    }
    CloseOpened(&out);
    return status;
}

static BOOLEAN Complete(PFLT_CALLBACK_DATA data, NTSTATUS status, ULONG_PTR information,
                        FLT_PREOP_CALLBACK_STATUS *result)
{
    data->IoStatus.Status = status;
    data->IoStatus.Information = information;
    *result = FLT_PREOP_COMPLETE;
    return TRUE;
}

/* TRUE if this request was decided here (*result), FALSE to apply the normal rules. */
static BOOLEAN Redirect(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objs, ACCESS_MASK access,
                        ULONG options, ULONG disposition, BOOLEAN wantsWrite, FLT_PREOP_CALLBACK_STATUS *result)
{
    static const ACCESS_MASK changes = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES | DELETE | GENERIC_WRITE | GENERIC_ALL;
    PFLT_FILE_NAME_INFORMATION info = NULL;
    UNICODE_STRING root, shadow = { 0 }, name, relative, parent;
    WCHAR rootBuf[GSW_MAX_PATH];
    OPENED opened = { 0 };
    BOOLEAN handled = FALSE, mayCreate, mayModify;
    GSW_CLASS cls;
    NTSTATUS status;
    ULONG len;

    /* the access checks below are only meaningful on the caller's own thread */
    if (FltGetRequestorProcessId(data) != HandleToULong(PsGetCurrentProcessId()) ||
        KeGetCurrentIrql() != PASSIVE_LEVEL)
        return FALSE;
    RtlInitEmptyUnicodeString(&root, rootBuf, sizeof(rootBuf));
    if (!PolicyRedirectRoot(&root)) return FALSE;
    if (!NT_SUCCESS(FltGetFileNameInformation(data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info)))
        return FALSE;
    if (!NT_SUCCESS(FltParseFileNameInformation(info)) || info->Stream.Length || InStore(&info->Name))
        goto done;

    name = info->Name;
    cls = PolicyClass(GSW_KIND_FILE, &name, ProcApp(PsGetCurrentProcessId()));
    if (cls != GSW_CLASS_REDIRECT && !(cls == GSW_CLASS_DEFAULT && PolicyRedirectAll()))
        goto done;
    /* the store has to be on the same volume as the file */
    if (!info->Volume.Length || name.Length <= info->Volume.Length + sizeof(WCHAR) ||
        !RtlPrefixUnicodeString(&info->Volume, &root, TRUE) ||
        root.Length <= info->Volume.Length || root.Buffer[info->Volume.Length / sizeof(WCHAR)] != L'\\' ||
        name.Buffer[name.Length / sizeof(WCHAR) - 1] == L'\\')
        goto done;

    relative.Buffer = name.Buffer + info->Volume.Length / sizeof(WCHAR);
    relative.Length = relative.MaximumLength = name.Length - info->Volume.Length;
    len = (ULONG)root.Length + relative.Length;
    if (len > 0xFFFE) goto done;
    shadow.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, len, GSW_TAG);
    if (!shadow.Buffer) goto done;
    shadow.MaximumLength = (USHORT)len;
    RtlCopyUnicodeString(&shadow, &root);
    RtlAppendUnicodeStringToString(&shadow, &relative);

    /* a private copy that already exists is what the program sees from now on */
    status = OpenAs(objs, &shadow, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    FILE_OPEN, FILE_NON_DIRECTORY_FILE, &opened, NULL);
    if (NT_SUCCESS(status)) {
        CloseOpened(&opened);
        goto reparse;
    }
    if (!wantsWrite) goto done;

    mayCreate = disposition == FILE_CREATE || disposition == FILE_OPEN_IF ||
                disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE;
    mayModify = (access & changes) != 0 || disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF ||
                disposition == FILE_SUPERSEDE || (options & FILE_DELETE_ON_CLOSE) != 0;

    /* succeeds only if the user could have changed the original anyway */
    status = OpenAs(objs, &name, mayModify ? FILE_READ_DATA | FILE_WRITE_DATA : FILE_READ_DATA,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                    FILE_NON_DIRECTORY_FILE, &opened, NULL);
    if (NT_SUCCESS(status)) {
        if (disposition == FILE_CREATE) {
            handled = Complete(data, STATUS_OBJECT_NAME_COLLISION, 0, result);
            goto done;
        }
        if (!mayModify) goto done; /* normal rules */
        if (!NT_SUCCESS(MakeParents(objs, &shadow, root.Length)) ||
            !NT_SUCCESS(MakeCopy(objs, opened.Object, &shadow)))
            goto done; /* normal rules deny the write */
    } else if (status == STATUS_OBJECT_NAME_NOT_FOUND && mayCreate) {
        OPENED dir;
        USHORT n = name.Length / sizeof(WCHAR);
        while (n && name.Buffer[n - 1] != L'\\') n--;
        if (n < 2) goto done;
        parent = name;
        parent.Length = (n - 1) * sizeof(WCHAR);
        if (!NT_SUCCESS(OpenAs(objs, &parent, FILE_ADD_FILE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               FILE_OPEN, FILE_DIRECTORY_FILE, &dir, NULL)))
            goto done;
        CloseOpened(&dir);
        if (!NT_SUCCESS(MakeParents(objs, &shadow, root.Length))) goto done;
    } else {
        goto done;
    }

reparse:
    /* the I/O manager starts over with the new name and checks access again */
    if (NT_SUCCESS(IoReplaceFileObjectName(data->Iopb->TargetFileObject, shadow.Buffer, shadow.Length)))
        handled = Complete(data, STATUS_REPARSE, IO_REPARSE, result);
    else
        handled = Complete(data, STATUS_ACCESS_DENIED, 0, result);

done:
    CloseOpened(&opened);
    if (shadow.Buffer) ExFreePoolWithTag(shadow.Buffer, GSW_TAG);
    if (info) FltReleaseFileNameInformation(info);
    return handled;
}

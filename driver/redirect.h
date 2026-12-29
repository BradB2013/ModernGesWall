/* File redirection (copy on write), included by files.c.
   Every file the driver opens here is access-checked against the requesting user, so a
   redirected program can never read or create anything it could not have without us. */

#define COPY_CHUNK (64 * 1024)
#define COPY_LIMIT (64LL * 1024 * 1024)

#ifndef OBJ_DONT_REPARSE
#define OBJ_DONT_REPARSE 0x00001000L
#endif

/* "\xxxxxxxx": each application has its own folder in the store */
#define APP_CHARS 9

static void AppFolder(WCHAR *out, ULONG app)
{
    static const WCHAR hex[] = L"0123456789abcdef";
    int i;
    out[0] = L'\\';
    for (i = 0; i < 8; i++) out[1 + i] = hex[(app >> (28 - 4 * i)) & 15];
}

/* TRUE if name is the store or inside it, with the class that applies to this application.
   Nothing there is open to it except its own copies, judged by the rules for the original. */
static BOOLEAN StoreClass(PCUNICODE_STRING name, PCUNICODE_STRING volume, ULONG64 who, GSW_CLASS *cls)
{
    WCHAR buf[GSW_MAX_PATH], own[APP_CHARS];
    UNICODE_STRING root, folder, mine, original;
    USHORT skip, rest;
    ULONG len;

    RtlInitEmptyUnicodeString(&root, buf, sizeof(buf));
    if (!PolicyRedirectRoot(&root) || !RtlPrefixUnicodeString(&root, name, TRUE)) return FALSE;
    if (name->Length == root.Length) { *cls = GSW_CLASS_READONLY; return TRUE; }
    if (name->Buffer[root.Length / sizeof(WCHAR)] != L'\\') return FALSE;

    *cls = GSW_CLASS_SECRET;
    skip = root.Length + sizeof(own);
    if (name->Length < skip) return TRUE;
    AppFolder(own, (who & GSW_SPAWNED) ? 0 : (ULONG)who);
    folder.Buffer = name->Buffer + root.Length / sizeof(WCHAR);
    folder.Length = folder.MaximumLength = sizeof(own);
    mine.Buffer = own;
    mine.Length = mine.MaximumLength = sizeof(own);
    if (!RtlEqualUnicodeString(&folder, &mine, TRUE)) return TRUE;
    if (name->Length == skip) { *cls = GSW_CLASS_READONLY; return TRUE; }
    if (name->Buffer[skip / sizeof(WCHAR)] != L'\\') return TRUE;

    rest = name->Length - skip;
    len = (ULONG)volume->Length + rest;
    if (!volume->Length || len > 0xFFFE) return TRUE;
    original.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, len, GSW_TAG);
    if (!original.Buffer) return TRUE;
    original.Length = 0;
    original.MaximumLength = (USHORT)len;
    RtlCopyUnicodeString(&original, volume);
    RtlCopyMemory(original.Buffer + volume->Length / sizeof(WCHAR), name->Buffer + skip / sizeof(WCHAR), rest);
    original.Length = (USHORT)len;
    {
        GSW_CLASS c = PolicyClass(GSW_KIND_FILE, &original, who);
        if (c == GSW_CLASS_REDIRECT || (c == GSW_CLASS_DEFAULT && PolicyRedirectAll()))
            *cls = GSW_CLASS_WRITABLE;
    }
    ExFreePoolWithTag(original.Buffer, GSW_TAG);
    return TRUE;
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
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE | OBJ_FORCE_ACCESS_CHECK | OBJ_DONT_REPARSE, NULL, NULL);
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

/* For a program we put at low integrity: would its account be allowed this, leaving the
   integrity level aside? The file's own permissions are checked against the program's
   token, with a low label in place of the file's, so that only the permissions decide. */
static BOOLEAN AccountMay(PCFLT_RELATED_OBJECTS objs, PFILE_OBJECT file, ACCESS_MASK want)
{
    /* an ACL holding one "low, no write up" label */
    static const UCHAR low[] = { 2,0, 28,0, 1,0, 0,0,  0x11,0, 20,0,  1,0,0,0,
                                 1,1, 0,0,0,0,0,16,  0x00,0x10,0,0 };
    const SECURITY_INFORMATION what = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                      DACL_SECURITY_INFORMATION;
    SECURITY_SUBJECT_CONTEXT subject;
    PISECURITY_DESCRIPTOR_RELATIVE sd;
    ULONG needed = 0, got = 0, at;
    ACCESS_MASK granted = 0;
    NTSTATUS status;
    BOOLEAN ok = FALSE;

    status = FltQuerySecurityObject(objs->Instance, file, what, NULL, 0, &needed);
    if (status != STATUS_BUFFER_TOO_SMALL || !needed || needed > 0x20000) return FALSE;
    at = (needed + 3) & ~3UL;
    sd = ExAllocatePool2(POOL_FLAG_PAGED, at + sizeof(low), GSW_TAG);
    if (!sd) return FALSE;
    if (NT_SUCCESS(FltQuerySecurityObject(objs->Instance, file, what, sd, needed, &got)) &&
        (sd->Control & SE_SELF_RELATIVE)) {
        RtlCopyMemory((PUCHAR)sd + at, low, sizeof(low));
        sd->Sacl = at;
        sd->Control |= SE_SACL_PRESENT;
        SeCaptureSubjectContext(&subject);
        ok = SeAccessCheck(sd, &subject, FALSE, want, 0, NULL, IoGetFileObjectGenericMapping(), UserMode,
                           &granted, &status);
        SeReleaseSubjectContext(&subject);
    }
    ExFreePoolWithTag(sd, GSW_TAG);
    return ok;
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

static volatile LONG gCopySerial;

/* Make the private copy of an existing file, if there is not one already. It is written
   under a temporary name, so a half-written copy is never used. */
static NTSTATUS MakeCopy(PCFLT_RELATED_OBJECTS objs, PFILE_OBJECT original, PUNICODE_STRING copy)
{
    OPENED out = { 0 };
    UNICODE_STRING temp;
    FILE_DISPOSITION_INFORMATION gone = { TRUE };
    PFILE_RENAME_INFORMATION rename;
    ULONG bytes = (ULONG)copy->Length + 32 * sizeof(WCHAR), size;
    USHORT n = copy->Length / sizeof(WCHAR), leaf;
    NTSTATUS status;

    if (bytes > 0xFFFE) return STATUS_NAME_TOO_LONG;
    temp.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, bytes, GSW_TAG);
    if (!temp.Buffer) return STATUS_INSUFFICIENT_RESOURCES;
    temp.Length = 0;
    temp.MaximumLength = (USHORT)bytes;
    status = RtlUnicodeStringPrintf(&temp, L"%wZ.%08x.gswtmp", copy, InterlockedIncrement(&gCopySerial));
    if (NT_SUCCESS(status))
        status = OpenAs(objs, &temp, FILE_WRITE_DATA | DELETE, 0, FILE_OVERWRITE_IF,
                        FILE_NON_DIRECTORY_FILE, &out, NULL);
    ExFreePoolWithTag(temp.Buffer, GSW_TAG);
    if (!NT_SUCCESS(status)) return status;

    status = CopyContents(objs, original, out.Object);
    if (NT_SUCCESS(status)) {
        Label(out.Object);
        for (leaf = n; leaf && copy->Buffer[leaf - 1] != L'\\'; leaf--) ;
        size = sizeof(*rename) + (n - leaf) * sizeof(WCHAR) + 16 * sizeof(WCHAR);
        rename = ExAllocatePool2(POOL_FLAG_PAGED, size, GSW_TAG);
        if (!rename) {
            status = STATUS_INSUFFICIENT_RESOURCES;
        } else {
            /* a bare name renames within the same folder; never replaces */
            rename->FileNameLength = (n - leaf) * sizeof(WCHAR);
            RtlCopyMemory(rename->FileName, copy->Buffer + leaf, rename->FileNameLength);
            status = FltSetInformationFile(objs->Instance, out.Object, rename, size, FileRenameInformation);
            ExFreePoolWithTag(rename, GSW_TAG);
        }
    }
    if (!NT_SUCCESS(status)) {
        (void)FltSetInformationFile(objs->Instance, out.Object, &gone, sizeof(gone), FileDispositionInformation);
        if (status == STATUS_OBJECT_NAME_COLLISION) status = STATUS_SUCCESS; /* someone else made it */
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
    UNICODE_STRING root, shadow = { 0 }, name, relative, parent, folder;
    WCHAR rootBuf[GSW_MAX_PATH];
    OPENED opened = { 0 };
    BOOLEAN handled = FALSE, mayCreate, mayModify, lowered;
    GSW_CLASS cls;
    NTSTATUS status;
    ULONG len;
    ULONG64 app;
    WCHAR own[APP_CHARS];

    /* the access checks below are only meaningful on the caller's own thread */
    if (FltGetRequestorProcessId(data) != HandleToULong(PsGetCurrentProcessId()) ||
        KeGetCurrentIrql() != PASSIVE_LEVEL)
        return FALSE;
    RtlInitEmptyUnicodeString(&root, rootBuf, sizeof(rootBuf));
    if (!PolicyRedirectRoot(&root)) return FALSE;
    if (!NT_SUCCESS(FltGetFileNameInformation(data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info)))
        return FALSE;
    if (!NT_SUCCESS(FltParseFileNameInformation(info)) || info->Stream.Length ||
        StoreClass(&info->Name, &info->Volume, 0, &cls))
        goto done;

    name = info->Name;
    app = ProcApp(PsGetCurrentProcessId());
    cls = PolicyClass(GSW_KIND_FILE, &name, app);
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
    len = (ULONG)root.Length + sizeof(own) + relative.Length;
    if (len > 0xFFFE) goto done;
    shadow.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, len, GSW_TAG);
    if (!shadow.Buffer) goto done;
    shadow.MaximumLength = (USHORT)len;
    RtlCopyUnicodeString(&shadow, &root);
    AppFolder(own, (app & GSW_SPAWNED) ? 0 : (ULONG)app);
    folder.Buffer = own;
    folder.Length = folder.MaximumLength = sizeof(own);
    RtlAppendUnicodeStringToString(&shadow, &folder);
    RtlAppendUnicodeStringToString(&shadow, &relative);

    mayCreate = disposition == FILE_CREATE || disposition == FILE_OPEN_IF ||
                disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE;
    mayModify = (access & changes) != 0 || disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF ||
                disposition == FILE_SUPERSEDE || (options & FILE_DELETE_ON_CLOSE) != 0;

    /* a private copy that already exists is what the program sees from now on */
    status = OpenAs(objs, &shadow, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    FILE_OPEN, FILE_NON_DIRECTORY_FILE, &opened, NULL);
    if (NT_SUCCESS(status)) {
        CloseOpened(&opened);
        goto reparse;
    }
    if (!wantsWrite) goto done;

    /* succeeds only if the user could have changed the original anyway */
    /* at low integrity Windows refuses the write itself, so read and then ask about the account */
    lowered = AtLoweredLevel();
    status = OpenAs(objs, &name, lowered ? FILE_READ_DATA | READ_CONTROL
                               : mayModify ? FILE_READ_DATA | FILE_WRITE_DATA : FILE_READ_DATA,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                    FILE_NON_DIRECTORY_FILE, &opened, NULL);
    if (NT_SUCCESS(status) && lowered && mayModify && !AccountMay(objs, opened.Object, FILE_WRITE_DATA))
        goto done;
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
        if (!NT_SUCCESS(OpenAs(objs, &parent, lowered ? FILE_LIST_DIRECTORY | READ_CONTROL : FILE_ADD_FILE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               FILE_OPEN, FILE_DIRECTORY_FILE, &dir, NULL)))
            goto done;
        if (lowered && !AccountMay(objs, dir.Object, FILE_ADD_FILE)) {
            CloseOpened(&dir);
            goto done;
        }
        CloseOpened(&dir);
        if (!NT_SUCCESS(MakeParents(objs, &shadow, root.Length))) goto done;
        mayModify = TRUE; /* a new file: report it */
    } else {
        goto done;
    }

reparse:
    /* the I/O manager starts over with the new name and checks access again */
    if (NT_SUCCESS(IoReplaceFileObjectName(data->Iopb->TargetFileObject, shadow.Buffer, shadow.Length))) {
        /* name still holds the original path, which is what the user knows */
        if (mayModify) LogDeny(GSW_REDIRECT_FILE, PsGetCurrentProcessId(), &name);
        handled = Complete(data, STATUS_REPARSE, IO_REPARSE, result);
    } else
        handled = Complete(data, STATUS_ACCESS_DENIED, 0, result);

done:
    CloseOpened(&opened);
    if (shadow.Buffer) ExFreePoolWithTag(shadow.Buffer, GSW_TAG);
    if (info) FltReleaseFileNameInformation(info);
    return handled;
}

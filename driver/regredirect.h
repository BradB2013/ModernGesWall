/* Registry redirection, included by registry.c.

   With redirection on, a value an isolated program sets or deletes in the user's own hive,
   where it may not write, goes to a private key under HKCU\Software\GswRedirect\<app id>.
   Reads and listings of that key show the private values. A key the program creates there
   is made in the private store and handed to it in place of the real one; from then on it
   is an ordinary key that the program may use freely. The real keys are never changed:
   an operation is either answered here or refused. Existing keys cannot be deleted or renamed.

   Value names and data handed to us are already captured by the system; output buffers are
   the caller's and are only touched inside __try. Our own Zw calls are kernel mode, so the
   callback ignores them, and they are access-checked against the calling user. */

#define VALUE_LIMIT (1024 * 1024)
#define NAME_INFO_BYTES (sizeof(KEY_VALUE_BASIC_INFORMATION) + 16384 * sizeof(WCHAR))
#define VALUE_DELETED 0x47535744u /* value type marking a value the program deleted */

static const WCHAR gUsers[] = L"\\REGISTRY\\USER\\";

static BOOLEAN StartsWith(PCUNICODE_STRING name, PCWSTR prefix)
{
    UNICODE_STRING p;
    RtlInitUnicodeString(&p, prefix);
    return RtlPrefixUnicodeString(&p, name, TRUE);
}

/* The private key for 'name', or FALSE if changes there are not redirected. */
static BOOLEAN ShadowPath(PCUNICODE_STRING name, UNICODE_STRING *out, USHORT *fixedBytes)
{
    static const WCHAR hex[] = L"0123456789abcdef";
    UNICODE_STRING rest, classes;
    ULONG64 who;
    ULONG app, len;
    USHORT users = sizeof(gUsers) - sizeof(WCHAR), sid, chars, i;
    BOOLEAN isClasses = FALSE;
    WCHAR id[9];

    out->Buffer = NULL;
    if (!PolicyRedirectAll() || KeGetCurrentIrql() != PASSIVE_LEVEL || !StartsWith(name, gUsers)) return FALSE;
    who = ProcApp(PsGetCurrentProcessId());
    if (PolicyClass(GSW_KIND_REG, name, who) != GSW_CLASS_DEFAULT) return FALSE;

    chars = name->Length / sizeof(WCHAR);
    for (sid = users / sizeof(WCHAR); sid < chars && name->Buffer[sid] != L'\\'; sid++) ;
    rest.Buffer = name->Buffer + users / sizeof(WCHAR);
    rest.Length = rest.MaximumLength = name->Length - users;
    if (!StartsWith(&rest, L"S-1-5-21-") && !StartsWith(&rest, L"S-1-12-1-")) return FALSE;
    if (sid >= (USHORT)(users / sizeof(WCHAR) + 8)) {
        classes.Buffer = name->Buffer + sid - 8;
        classes.Length = classes.MaximumLength = 8 * sizeof(WCHAR);
        isClasses = StartsWith(&classes, L"_Classes");
        if (isClasses) sid -= 8;
    }
    /* what follows the account: "", "\Software\..." */
    i = sid + (isClasses ? 8 : 0);
    rest.Buffer = name->Buffer + i;
    rest.Length = rest.MaximumLength = (USHORT)((chars - i) * sizeof(WCHAR));
    if (!isClasses && StartsWith(&rest, L"\\Software\\GswRedirect")) return FALSE; /* the store itself */

    len = (ULONG)sid * sizeof(WCHAR) + sizeof(L"\\Software\\GswRedirect\\00000000\\_Classes") + rest.Length;
    if (len > 0xFFFE) return FALSE;
    out->Buffer = ExAllocatePool2(POOL_FLAG_PAGED, len, GSW_TAG);
    if (!out->Buffer) return FALSE;
    out->MaximumLength = (USHORT)len;
    RtlCopyMemory(out->Buffer, name->Buffer, sid * sizeof(WCHAR));
    out->Length = (USHORT)(sid * sizeof(WCHAR));
    *fixedBytes = out->Length;
    app = (who & GSW_SPAWNED) ? 0 : (ULONG)who;
    for (i = 0; i < 8; i++) id[i] = hex[(app >> (28 - 4 * i)) & 15];
    id[8] = 0;
    RtlAppendUnicodeToString(out, L"\\Software\\GswRedirect\\");
    RtlAppendUnicodeToString(out, id);
    if (isClasses) RtlAppendUnicodeToString(out, L"\\_Classes");
    RtlAppendUnicodeStringToString(out, &rest);
    return TRUE;
}

static NTSTATUS OpenStore(PUNICODE_STRING path, ACCESS_MASK access, BOOLEAN create, HANDLE *key)
{
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, path,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE | OBJ_FORCE_ACCESS_CHECK, NULL, NULL);
    *key = NULL;
    return create ? ZwCreateKey(key, access, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, NULL)
                  : ZwOpenKey(key, access, &oa);
}

/* make the keys above the private key */
static NTSTATUS CreateStoreParents(PUNICODE_STRING path, USHORT fixedBytes)
{
    USHORT i, chars = path->Length / sizeof(WCHAR);
    for (i = fixedBytes / sizeof(WCHAR) + 1; i < chars; i++) {
        UNICODE_STRING part = *path;
        HANDLE parent;
        NTSTATUS status;
        if (path->Buffer[i] != L'\\') continue;
        part.Length = i * sizeof(WCHAR);
        status = OpenStore(&part, KEY_CREATE_SUB_KEY, TRUE, &parent);
        if (!NT_SUCCESS(status)) return status;
        ZwClose(parent);
    }
    return STATUS_SUCCESS;
}

/* open the private key, making it and the keys above it */
static NTSTATUS CreateStore(PUNICODE_STRING path, USHORT fixedBytes, HANDLE *key)
{
    NTSTATUS status = CreateStoreParents(path, fixedBytes);
    *key = NULL;
    if (!NT_SUCCESS(status)) return status;
    return OpenStore(path, KEY_QUERY_VALUE | KEY_SET_VALUE, TRUE, key);
}

/* TRUE if name is strictly inside this program's own store, which it may change */
static BOOLEAN OwnStore(PCUNICODE_STRING name, ULONG64 who)
{
    static const WCHAR hex[] = L"0123456789abcdef";
    WCHAR own[] = L"\\Software\\GswRedirect\\00000000\\";
    UNICODE_STRING rest;
    ULONG app = (who & GSW_SPAWNED) ? 0 : (ULONG)who;
    USHORT i, chars = name->Length / sizeof(WCHAR);
    if (!PolicyRedirectAll() || !StartsWith(name, gUsers)) return FALSE;
    for (i = sizeof(gUsers) / sizeof(WCHAR) - 1; i < chars && name->Buffer[i] != L'\\'; i++) ;
    rest.Buffer = name->Buffer + i;
    rest.Length = rest.MaximumLength = (USHORT)((chars - i) * sizeof(WCHAR));
    /* the eight digits before the last separator */
    for (i = 0; i < 8; i++) own[sizeof(own) / sizeof(WCHAR) - 10 + i] = hex[(app >> (28 - 4 * i)) & 15];
    return StartsWith(&rest, own) && rest.Length > (USHORT)(sizeof(own) - sizeof(WCHAR));
}

/* TRUE if the key has this value; *type receives its type */
static BOOLEAN HasValue(HANDLE key, PUNICODE_STRING value, ULONG *type)
{
    KEY_VALUE_BASIC_INFORMATION info;
    ULONG got = 0;
    NTSTATUS status = ZwQueryValueKey(key, value, KeyValueBasicInformation, &info, sizeof(info), &got);
    if (!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) return FALSE;
    if (type) *type = info.Type;
    return TRUE;
}

/* Give the program this private key as the result of its open or create. Takes the handle. */
static NTSTATUS HandOut(PREG_CREATE_KEY_INFORMATION info, HANDLE key, BOOLEAN create, ULONG disposition)
{
    OBJECT_HANDLE_INFORMATION access;
    PVOID object = NULL;
    NTSTATUS status = ObReferenceObjectByHandle(key, 0, *CmKeyObjectType, KernelMode, &object, &access);
    ZwClose(key);
    if (!NT_SUCCESS(status)) return status;
    if (!info->ResultObject) {
        ObDereferenceObject(object);
        return STATUS_ACCESS_DENIED;
    }
    __try {
        /* only a create has somewhere to report this */
        if (create && info->Disposition) *info->Disposition = disposition;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ObDereferenceObject(object);
        return GetExceptionCode();
    }
    *info->ResultObject = object; /* the system owns this reference now */
    info->GrantedAccess = access.GrantedAccess;
    return STATUS_CALLBACK_BYPASS;
}

/* An open or create of a key that does not really exist. TRUE if decided here (*result). */
static BOOLEAN RedirectNewKey(PREG_CREATE_KEY_INFORMATION info, PUNICODE_STRING full, BOOLEAN create,
                              NTSTATUS *result)
{
    UNICODE_STRING path, parent, parentPath = { 0 };
    USHORT fixedBytes, parentFixed, i;
    ACCESS_MASK access = info->DesiredAccess & ~(ACCESS_MASK)(KEY_WOW64_32KEY | KEY_WOW64_64KEY);
    ULONG options = ((PREG_CREATE_KEY_INFORMATION_V1)info)->Options & REG_OPTION_VOLATILE;
    ULONG disposition = REG_OPENED_EXISTING_KEY;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    BOOLEAN handled = FALSE;
    NTSTATUS status;

    if (!ShadowPath(full, &path, &fixedBytes)) return FALSE;
    if (NT_SUCCESS(OpenStore(&path, access, FALSE, &key))) {
        *result = HandOut(info, key, create, REG_OPENED_EXISTING_KEY);
        handled = TRUE;
        goto done;
    }
    if (!create) goto done; /* not found, as usual */

    for (i = full->Length / sizeof(WCHAR); i && full->Buffer[i - 1] != L'\\'; i--) ;
    if (i < 2) goto done;
    parent = *full;
    parent.Length = (i - 1) * sizeof(WCHAR);
    if (KeyExists(&parent)) {
        /* only where the user could have created the real key */
        if (!NT_SUCCESS(OpenStore(&parent, KEY_CREATE_SUB_KEY, FALSE, &key))) goto done;
        ZwClose(key);
        key = NULL;
    } else {
        /* a private parent will do; otherwise "not found" makes the caller create it first */
        BOOLEAN have = FALSE;
        if (ShadowPath(&parent, &parentPath, &parentFixed)) {
            have = NT_SUCCESS(OpenStore(&parentPath, KEY_QUERY_VALUE, FALSE, &key));
            if (have) ZwClose(key);
            key = NULL;
            ExFreePoolWithTag(parentPath.Buffer, GSW_TAG);
        }
        if (!have) {
            *result = STATUS_OBJECT_NAME_NOT_FOUND;
            handled = TRUE;
            goto done;
        }
    }
    status = CreateStoreParents(&path, fixedBytes);
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&oa, &path,
            OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE | OBJ_FORCE_ACCESS_CHECK, NULL, NULL);
        status = ZwCreateKey(&key, access, &oa, 0, NULL, options, &disposition);
        if (NT_SUCCESS(status) && disposition == REG_CREATED_NEW_KEY)
            LogDeny(GSW_REDIRECT_REG, PsGetCurrentProcessId(), full);
    }
    *result = NT_SUCCESS(status) ? HandOut(info, key, create, disposition) : status;
    handled = TRUE;
done:
    ExFreePoolWithTag(path.Buffer, GSW_TAG);
    return handled;
}

/* the program's real key, for reading */
static HANDLE OpenReal(PVOID object)
{
    HANDLE key = NULL;
    if (!NT_SUCCESS(ObOpenObjectByPointer(object, OBJ_KERNEL_HANDLE, NULL, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS,
                                          *CmKeyObjectType, KernelMode, &key)))
        return NULL;
    return key;
}

/* The private key that shows through this open key, or FALSE: the usual case. */
static BOOLEAN OpenShadowOf(PVOID object, HANDLE *shadow)
{
    PCUNICODE_STRING name = NULL;
    UNICODE_STRING path;
    USHORT fixedBytes;
    BOOLEAN opened = FALSE;
    if (!PolicyRedirectAll() || !object ||
        !NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&gCookie, object, NULL, &name, 0)))
        return FALSE;
    if (ShadowPath(name, &path, &fixedBytes)) {
        opened = NT_SUCCESS(OpenStore(&path, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, FALSE, shadow));
        ExFreePoolWithTag(path.Buffer, GSW_TAG);
    }
    CmCallbackReleaseKeyObjectIDEx(name);
    return opened;
}

/* Set or delete a value the program may not change for real. Returns
   STATUS_CALLBACK_BYPASS when done, or the error to give the program. */
static NTSTATUS RedirectValue(PVOID object, PCUNICODE_STRING name, PUNICODE_STRING value,
                              ULONG type, PVOID data, ULONG size, BOOLEAN remove)
{
    UNICODE_STRING path, none = { 0 };
    USHORT fixedBytes;
    HANDLE shadow = NULL, real = NULL;
    ULONG had = 0;
    BOOLEAN inShadow, inReal;
    NTSTATUS status = STATUS_ACCESS_DENIED;

    if (!value) value = &none;
    if (size > VALUE_LIMIT || (!remove && type == VALUE_DELETED) || !ShadowPath(name, &path, &fixedBytes))
        return STATUS_ACCESS_DENIED;
    if (NT_SUCCESS(CreateStore(&path, fixedBytes, &shadow))) {
        if (!remove) {
            status = ZwSetValueKey(shadow, value, 0, type, data, size);
        } else if ((real = OpenReal(object)) != NULL) {
            inShadow = HasValue(shadow, value, &had);
            inReal = HasValue(real, value, NULL);
            if ((inShadow && had == VALUE_DELETED) || (!inShadow && !inReal))
                status = STATUS_OBJECT_NAME_NOT_FOUND;
            else if (inReal)
                status = ZwSetValueKey(shadow, value, 0, VALUE_DELETED, NULL, 0);
            else
                status = ZwDeleteValueKey(shadow, value);
            ZwClose(real);
        }
        ZwClose(shadow);
    }
    ExFreePoolWithTag(path.Buffer, GSW_TAG);
    return NT_SUCCESS(status) ? STATUS_CALLBACK_BYPASS : status;
}

/* Answer a value query or listing from this key, the way the registry itself would. */
static NTSTATUS Answer(HANDLE key, PUNICODE_STRING value, KEY_VALUE_INFORMATION_CLASS cls,
                       PVOID out, ULONG length, PULONG resultLength)
{
    ULONG size = length > VALUE_LIMIT + 65536 ? VALUE_LIMIT + 65536 : length, got = 0;
    PVOID mine = ExAllocatePool2(POOL_FLAG_PAGED, size ? size : 1, GSW_TAG);
    NTSTATUS status;
    if (!mine) return STATUS_INSUFFICIENT_RESOURCES;
    status = ZwQueryValueKey(key, value, cls, mine, size, &got);
    if (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW || status == STATUS_BUFFER_TOO_SMALL) {
        __try {
            if (status != STATUS_BUFFER_TOO_SMALL && out) RtlCopyMemory(out, mine, got < size ? got : size);
            *resultLength = got;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }
    }
    ExFreePoolWithTag(mine, GSW_TAG);
    return status == STATUS_SUCCESS ? STATUS_CALLBACK_BYPASS : status;
}

static NTSTATUS OnQueryValue(PREG_QUERY_VALUE_KEY_INFORMATION info)
{
    UNICODE_STRING none = { 0 }, *value = info->ValueName ? info->ValueName : &none;
    HANDLE shadow;
    ULONG type = 0;
    NTSTATUS status = STATUS_SUCCESS; /* let the registry answer */
    if (!OpenShadowOf(info->Object, &shadow)) return status;
    if (HasValue(shadow, value, &type))
        status = type == VALUE_DELETED ? STATUS_OBJECT_NAME_NOT_FOUND
            : Answer(shadow, value, info->KeyValueInformationClass, info->KeyValueInformation,
                     info->Length, info->ResultLength);
    ZwClose(shadow);
    return status;
}

/* One step through the merged values: the real ones (replaced or hidden by private ones),
   then those only the private key has. Calls stop when *index reaches zero. */
typedef struct { ULONG Count, MaxName, MaxData; } MERGED;

static NTSTATUS Walk(HANDLE real, HANDLE shadow, PKEY_VALUE_BASIC_INFORMATION entry,
                     ULONG *index, UNICODE_STRING *found, HANDLE *from, MERGED *totals)
{
    ULONG pass, i, got, type;
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < 65536; i++) {
            UNICODE_STRING value;
            HANDLE source = pass ? shadow : real;
            ULONG data = 0;
            NTSTATUS status = ZwEnumerateValueKey(source, i, KeyValueBasicInformation, entry,
                                                  NAME_INFO_BYTES, &got);
            if (status == STATUS_NO_MORE_ENTRIES) break;
            if (!NT_SUCCESS(status)) return status;
            if (entry->NameLength > 0xFFFE) continue;
            value.Buffer = entry->Name;
            value.Length = value.MaximumLength = (USHORT)entry->NameLength;
            if (pass == 0) {
                if (HasValue(shadow, &value, &type)) {
                    if (type == VALUE_DELETED) continue;
                    source = shadow;
                }
            } else if (entry->Type == VALUE_DELETED || HasValue(real, &value, NULL)) {
                continue;
            }
            if (totals) {
                KEY_VALUE_PARTIAL_INFORMATION part;
                status = ZwQueryValueKey(source, &value, KeyValuePartialInformation, &part, sizeof(part), &data);
                data = NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW ? part.DataLength : 0;
                totals->Count++;
                if (value.Length > totals->MaxName) totals->MaxName = value.Length;
                if (data > totals->MaxData) totals->MaxData = data;
            } else if ((*index)-- == 0) {
                *found = value;
                *from = source;
                return STATUS_SUCCESS;
            }
        }
    }
    return STATUS_NO_MORE_ENTRIES;
}

static NTSTATUS OnEnumerateValue(PREG_ENUMERATE_VALUE_KEY_INFORMATION info)
{
    HANDLE shadow, real, from = NULL;
    PKEY_VALUE_BASIC_INFORMATION entry;
    UNICODE_STRING found = { 0 };
    ULONG index = info->Index;
    NTSTATUS status = STATUS_SUCCESS;
    if (!OpenShadowOf(info->Object, &shadow)) return status;
    real = OpenReal(info->Object);
    entry = ExAllocatePool2(POOL_FLAG_PAGED, NAME_INFO_BYTES, GSW_TAG);
    if (real && entry) {
        status = Walk(real, shadow, entry, &index, &found, &from, NULL);
        if (NT_SUCCESS(status))
            status = Answer(from, &found, info->KeyValueInformationClass, info->KeyValueInformation,
                            info->Length, info->ResultLength);
    }
    if (entry) ExFreePoolWithTag(entry, GSW_TAG);
    if (real) ZwClose(real);
    ZwClose(shadow);
    return status;
}

/* TRUE if the real key has no subkey of this name */
static BOOLEAN PrivateOnly(HANDLE real, PUNICODE_STRING child)
{
    OBJECT_ATTRIBUTES oa;
    HANDLE key;
    NTSTATUS status;
    UNICODE_STRING classes = RTL_CONSTANT_STRING(L"_Classes");
    /* the store's own folder for the classes hive, not a key of the program's */
    if (RtlEqualUnicodeString(child, &classes, TRUE)) return FALSE;
    InitializeObjectAttributes(&oa, child, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, real, NULL);
    status = ZwOpenKey(&key, KEY_QUERY_VALUE, &oa);
    if (NT_SUCCESS(status)) ZwClose(key);
    return status == STATUS_OBJECT_NAME_NOT_FOUND;
}

/* Subkeys that exist only privately: finds the *index'th, or counts them all into totals. */
static NTSTATUS WalkKeys(HANDLE real, HANDLE shadow, PKEY_BASIC_INFORMATION entry,
                         ULONG *index, ULONG *found, MERGED *totals)
{
    ULONG i, got;
    for (i = 0; i < 65536; i++) {
        UNICODE_STRING child;
        NTSTATUS status = ZwEnumerateKey(shadow, i, KeyBasicInformation, entry, NAME_INFO_BYTES, &got);
        if (!NT_SUCCESS(status)) return status;
        if (entry->NameLength > 0xFFFE) continue;
        child.Buffer = entry->Name;
        child.Length = child.MaximumLength = (USHORT)entry->NameLength;
        if (!PrivateOnly(real, &child)) continue;
        if (totals) {
            totals->Count++;
            if (child.Length > totals->MaxName) totals->MaxName = child.Length;
        } else if ((*index)-- == 0) {
            *found = i;
            return STATUS_SUCCESS;
        }
    }
    return STATUS_NO_MORE_ENTRIES;
}

/* the real subkeys first, answered by the registry, then the private ones */
static NTSTATUS OnEnumerateKey(PREG_ENUMERATE_KEY_INFORMATION info)
{
    HANDLE shadow, real;
    KEY_CACHED_INFORMATION cached;
    PVOID buffer;
    ULONG got = 0, index, found = 0, size;
    NTSTATUS status = STATUS_SUCCESS;
    if (!OpenShadowOf(info->Object, &shadow)) return status;
    real = OpenReal(info->Object);
    buffer = ExAllocatePool2(POOL_FLAG_PAGED, NAME_INFO_BYTES, GSW_TAG);
    if (real && buffer &&
        NT_SUCCESS(ZwQueryKey(real, KeyCachedInformation, &cached, sizeof(cached), &got)) &&
        info->Index >= cached.SubKeys) {
        index = info->Index - cached.SubKeys;
        status = WalkKeys(real, shadow, buffer, &index, &found, NULL);
        if (NT_SUCCESS(status)) {
            size = info->Length > NAME_INFO_BYTES ? NAME_INFO_BYTES : info->Length;
            got = 0;
            status = ZwEnumerateKey(shadow, found, info->KeyInformationClass, buffer, size, &got);
            if (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW || status == STATUS_BUFFER_TOO_SMALL) {
                __try {
                    if (status != STATUS_BUFFER_TOO_SMALL && info->KeyInformation)
                        RtlCopyMemory(info->KeyInformation, buffer, got < size ? got : size);
                    *info->ResultLength = got;
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    status = GetExceptionCode();
                }
            }
            if (status == STATUS_SUCCESS) status = STATUS_CALLBACK_BYPASS;
        }
    }
    if (buffer) ExFreePoolWithTag(buffer, GSW_TAG);
    if (real) ZwClose(real);
    ZwClose(shadow);
    return status;
}

/* programs ask how many values and subkeys there are, and how large, before listing them */
static void OnQueriedKey(PREG_POST_OPERATION_INFORMATION post)
{
    PREG_QUERY_KEY_INFORMATION info = post->PreInformation;
    HANDLE shadow, real;
    PKEY_VALUE_BASIC_INFORMATION entry;
    MERGED totals = { 0 }, keys = { 0 };
    ULONG index = 0;
    ULONG *count, *name, *data, *subKeys, *keyName;

    if (post->Status != STATUS_SUCCESS || !info || !info->KeyInformation) return;
    if (info->KeyInformationClass == KeyFullInformation && info->Length >= sizeof(KEY_FULL_INFORMATION) - sizeof(WCHAR)) {
        PKEY_FULL_INFORMATION full = info->KeyInformation;
        count = &full->Values; name = &full->MaxValueNameLen; data = &full->MaxValueDataLen;
        subKeys = &full->SubKeys; keyName = &full->MaxNameLen;
    } else if (info->KeyInformationClass == KeyCachedInformation &&
               info->Length >= (ULONG)FIELD_OFFSET(KEY_CACHED_INFORMATION, NameLength)) {
        PKEY_CACHED_INFORMATION cached = info->KeyInformation;
        count = &cached->Values; name = &cached->MaxValueNameLen; data = &cached->MaxValueDataLen;
        subKeys = &cached->SubKeys; keyName = &cached->MaxNameLen;
    } else {
        return;
    }
    if (!OpenShadowOf(post->Object, &shadow)) return;
    real = OpenReal(post->Object);
    entry = ExAllocatePool2(POOL_FLAG_PAGED, NAME_INFO_BYTES, GSW_TAG);
    if (real && entry && Walk(real, shadow, entry, &index, NULL, NULL, &totals) == STATUS_NO_MORE_ENTRIES &&
        WalkKeys(real, shadow, (PKEY_BASIC_INFORMATION)entry, &index, NULL, &keys) == STATUS_NO_MORE_ENTRIES) {
        __try {
            *subKeys += keys.Count;
            if (keys.MaxName > *keyName) *keyName = keys.MaxName;
            *count = totals.Count;
            *name = totals.MaxName;
            *data = totals.MaxData;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
    if (entry) ExFreePoolWithTag(entry, GSW_TAG);
    if (real) ZwClose(real);
    ZwClose(shadow);
}

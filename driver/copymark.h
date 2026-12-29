/* Keep the untrusted mark on copies, included by files.c. Windows does not copy the mark, so:
   while a thread holds an untrusted file open, a file of the same type that it creates is
   marked too. That is how CopyFile, Explorer and "copy" work. */

#define COPY_SLOTS 64
#define COPY_EXT 12

typedef struct { HANDLE Thread; PFILE_OBJECT Source; WCHAR Ext[COPY_EXT]; } COPY_SOURCE;

static COPY_SOURCE gCopies[COPY_SLOTS];
static KSPIN_LOCK gCopyLock; /* all zero is a released lock */
static volatile LONG gCopyNext, gCopyCount;

/* the file type, lower case; FALSE for a named stream */
static BOOLEAN Extension(PCUNICODE_STRING name, WCHAR *out)
{
    USHORT n = name->Length / sizeof(WCHAR), i, dot = 0, j;
    for (i = 0; i < n; i++) {
        WCHAR c = name->Buffer[i];
        if (c == L':') return FALSE;
        if (c == L'\\') dot = 0;
        else if (c == L'.') dot = i + 1;
    }
    RtlZeroMemory(out, COPY_EXT * sizeof(WCHAR));
    if (dot && n - dot < COPY_EXT)
        for (i = dot, j = 0; i < n; i++, j++) out[j] = RtlDowncaseUnicodeChar(name->Buffer[i]);
    return TRUE;
}

static void CopyRemember(PFILE_OBJECT source)
{
    COPY_SOURCE entry;
    ULONG slot, i;
    KIRQL irql;
    if (!Extension(&source->FileName, entry.Ext)) return;
    entry.Thread = PsGetCurrentThreadId();
    entry.Source = source;
    KeAcquireSpinLock(&gCopyLock, &irql);
    for (i = 0; i < COPY_SLOTS && gCopies[i].Source; i++) ;
    slot = i < COPY_SLOTS ? i : (ULONG)InterlockedIncrement(&gCopyNext) % COPY_SLOTS;
    if (!gCopies[slot].Source) InterlockedIncrement(&gCopyCount);
    gCopies[slot] = entry;
    KeReleaseSpinLock(&gCopyLock, irql);
}

static void CopyForget(PFILE_OBJECT file)
{
    ULONG i;
    KIRQL irql;
    if (!gCopyCount) return;
    KeAcquireSpinLock(&gCopyLock, &irql);
    for (i = 0; i < COPY_SLOTS; i++)
        if (gCopies[i].Source == file) {
            gCopies[i].Source = NULL;
            InterlockedDecrement(&gCopyCount);
        }
    KeReleaseSpinLock(&gCopyLock, irql);
}

/* TRUE if this thread holds an untrusted file open; with ext, one of that type */
static BOOLEAN CopyPending(const WCHAR *ext)
{
    HANDLE thread = PsGetCurrentThreadId();
    BOOLEAN found = FALSE;
    ULONG i;
    KIRQL irql;
    if (!gCopyCount) return FALSE;
    KeAcquireSpinLock(&gCopyLock, &irql);
    for (i = 0; i < COPY_SLOTS && !found; i++)
        found = gCopies[i].Source && gCopies[i].Thread == thread &&
                (!ext || RtlEqualMemory(gCopies[i].Ext, ext, COPY_EXT * sizeof(WCHAR)));
    KeReleaseSpinLock(&gCopyLock, irql);
    return found;
}

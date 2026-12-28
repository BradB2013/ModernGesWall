#ifdef GSW_KERNEL
#include <fltKernel.h>
#define UPCASE(c) RtlUpcaseUnicodeChar(c)
#else
#include <wctype.h>
#define UPCASE(c) ((GSW_WCHAR)towupper(c))
#endif
#include "policy.h"

static int PrefixMatch(const GSW_RULE *r, const GSW_WCHAR *path, unsigned int length)
{
    unsigned int i;
    if (r->Length == 0 || r->Length > GSW_MAX_PATH || r->Length > length)
        return 0;
    for (i = 0; i < r->Length; i++)
        if (UPCASE(r->Path[i]) != UPCASE(path[i]))
            return 0;
    /* whole components only; ':' starts an alternate data stream */
    return length == r->Length || r->Path[r->Length - 1] == L'\\' ||
           path[r->Length] == L'\\' || path[r->Length] == L':';
}

GSW_CLASS GswClassify(const GSW_RULE *rules, unsigned int count, GSW_KIND kind,
                      const GSW_WCHAR *path, unsigned int length)
{
    unsigned int i, best = 0;
    GSW_CLASS cls = GSW_CLASS_DEFAULT;
    for (i = 0; i < count; i++) {
        const GSW_RULE *r = &rules[i];
        if (r->Kind != (unsigned int)kind || !PrefixMatch(r, path, length))
            continue;
        /* longer wins; on a tie the stricter (higher) class wins */
        if (r->Length > best || (r->Length == best && r->Class > (unsigned int)cls)) {
            best = r->Length;
            cls = (GSW_CLASS)r->Class;
        }
    }
    return cls;
}

int GswHasRuleBeneath(const GSW_RULE *rules, unsigned int count, GSW_KIND kind,
                      const GSW_WCHAR *path, unsigned int length)
{
    unsigned int i, j;
    for (i = 0; i < count; i++) {
        const GSW_RULE *r = &rules[i];
        if (r->Kind != (unsigned int)kind || r->Class == GSW_CLASS_WRITABLE ||
            r->Length > GSW_MAX_PATH || r->Length <= length || r->Path[length] != L'\\')
            continue;
        for (j = 0; j < length && UPCASE(r->Path[j]) == UPCASE(path[j]); j++) ;
        if (j == length)
            return 1;
    }
    return 0;
}

int GswAllowed(GSW_CLASS cls, int wantsWrite)
{
    if (cls == GSW_CLASS_SECRET)
        return 0;
    return !wantsWrite || cls == GSW_CLASS_WRITABLE;
}

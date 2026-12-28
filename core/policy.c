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

/* which of two equally long rules is stricter */
static int Rank(unsigned int cls)
{
    switch (cls) {
    case GSW_CLASS_SECRET: return 4;
    case GSW_CLASS_READONLY: return 3;
    case GSW_CLASS_REDIRECT: return 2;
    case GSW_CLASS_WRITABLE: return 1;
    default: return 0;
    }
}

static const GSW_RULE *Best(const GSW_RULE *rules, unsigned int count, GSW_KIND kind,
                            const GSW_WCHAR *path, unsigned int length, unsigned int app)
{
    const GSW_RULE *best = 0;
    unsigned int i;
    for (i = 0; i < count; i++) {
        const GSW_RULE *r = &rules[i];
        if (r->Kind != (unsigned int)kind || r->App != app || !PrefixMatch(r, path, length))
            continue;
        if (!best || r->Length > best->Length ||
            (r->Length == best->Length && Rank(r->Class) > Rank(best->Class)))
            best = r;
    }
    return best;
}

GSW_CLASS GswClassify(const GSW_RULE *rules, unsigned int count, GSW_KIND kind,
                      const GSW_WCHAR *path, unsigned int length, unsigned long long who)
{
    unsigned int app = (unsigned int)who;
    const GSW_RULE *r = app ? Best(rules, count, kind, path, length, app) : 0;
    const GSW_RULE *g = Best(rules, count, kind, path, length, 0);
    if ((who & GSW_SPAWNED) && r && r->Class != GSW_CLASS_SECRET &&
        !(r->Class == GSW_CLASS_READONLY && g &&
          (g->Class == GSW_CLASS_WRITABLE || g->Class == GSW_CLASS_REDIRECT)))
        r = 0;
    /* a broad application rule must not open up a more specific "deny" for everyone */
    if (!r || (g && g->Class == GSW_CLASS_SECRET && r->Length < g->Length))
        r = g;
    return r ? (GSW_CLASS)r->Class : GSW_CLASS_DEFAULT;
}

const GSW_RULE *GswFindProgram(const GSW_RULE *rules, unsigned int count,
                               const GSW_WCHAR *path, unsigned int length)
{
    const GSW_RULE *found = 0;
    unsigned int i;
    for (i = 0; i < count; i++) {
        const GSW_RULE *r = &rules[i];
        if (r->Kind != GSW_KIND_PROGRAM || r->Length != length || !PrefixMatch(r, path, length))
            continue;
        if (!found || r->App)
            found = r;
    }
    return found;
}

int GswHashWantsSize(const GSW_RULE *rules, unsigned int count, unsigned int size)
{
    unsigned int i;
    for (i = 0; i < count; i++)
        if (rules[i].Kind == GSW_KIND_HASH && rules[i].App == size)
            return 1;
    return 0;
}

GSW_CLASS GswHashClass(const GSW_RULE *rules, unsigned int count, unsigned int size,
                       const GSW_WCHAR *hex, unsigned int length)
{
    GSW_CLASS found = GSW_CLASS_DEFAULT;
    unsigned int i, j;
    for (i = 0; i < count; i++) {
        const GSW_RULE *r = &rules[i];
        if (r->Kind != GSW_KIND_HASH || r->App != size || r->Length != length || length > GSW_MAX_PATH)
            continue;
        for (j = 0; j < length && UPCASE(r->Path[j]) == UPCASE(hex[j]); j++) ;
        if (j != length)
            continue;
        if (r->Class == GSW_CLASS_ISOLATE)
            return GSW_CLASS_ISOLATE;
        found = (GSW_CLASS)r->Class;
    }
    return found;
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

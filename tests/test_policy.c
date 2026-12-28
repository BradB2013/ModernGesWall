#include <stdio.h>
#include <string.h>
#include "../core/policy.h"

static unsigned int W(GSW_WCHAR *d, const char *s)
{ unsigned int n = 0; while (s[n]) { d[n] = (unsigned char)s[n]; n++; } return n; }

static GSW_RULE R[16]; static unsigned int N; static int fails;
static void Add(GSW_KIND k, GSW_CLASS c, const char *p)
{ R[N].Kind = k; R[N].Class = c; R[N].Length = W(R[N].Path, p); N++; }
static void Check(const char *p, int write, int expect)
{
    GSW_WCHAR w[GSW_MAX_PATH]; unsigned int n = W(w, p);
    int got = GswAllowed(GswClassify(R, N, GSW_KIND_FILE, w, n, 0), write);
    if (got != expect) { printf("FAIL %s write=%d got=%d\n", p, write, got); fails++; }
}

int main(void)
{
    Add(GSW_KIND_FILE, GSW_CLASS_WRITABLE, "\\v\\downloads");
    Add(GSW_KIND_FILE, GSW_CLASS_READONLY, "\\v\\downloads\\keep");
    Add(GSW_KIND_FILE, GSW_CLASS_SECRET, "\\v\\docs");
    Add(GSW_KIND_FILE, GSW_CLASS_WRITABLE, "\\v\\tie");
    Add(GSW_KIND_FILE, GSW_CLASS_SECRET, "\\v\\tie");
    Check("\\v\\windows\\x.dll", 0, 1);
    Check("\\v\\windows\\x.dll", 1, 0);
    Check("\\V\\DOWNLOADS\\a.txt", 1, 1);
    Check("\\v\\downloads", 1, 1);
    Check("\\v\\downloads-evil\\a", 1, 0);
    Check("\\v\\downloads\\keep\\a", 1, 0);
    Check("\\v\\docs\\tax.pdf", 0, 0);
    Check("\\v\\docs:stream", 0, 0);
    Check("\\v\\tie\\a", 0, 0);
    {
        GSW_WCHAR w[GSW_MAX_PATH]; unsigned int n = W(w, "\\v\\downloads");
        if (!GswHasRuleBeneath(R, N, GSW_KIND_FILE, w, n)) { puts("FAIL beneath"); fails++; }
        n = W(w, "\\v\\down");
        if (GswHasRuleBeneath(R, N, GSW_KIND_FILE, w, n)) { puts("FAIL partial beneath"); fails++; }
    }
    {
        GSW_WCHAR w[GSW_MAX_PATH]; unsigned int n;
        Add(GSW_KIND_FILE, GSW_CLASS_WRITABLE, "\\v\\docs\\app"); R[N - 1].App = 1;
        n = W(w, "\\v\\docs\\app\\f");
        if (GswClassify(R, N, GSW_KIND_FILE, w, n, 1) != GSW_CLASS_WRITABLE) { puts("FAIL app rule"); fails++; }
        if (GswClassify(R, N, GSW_KIND_FILE, w, n, 2) != GSW_CLASS_SECRET) { puts("FAIL other app"); fails++; }
        if (GswClassify(R, N, GSW_KIND_FILE, w, n, 1 | GSW_SPAWNED) != GSW_CLASS_SECRET) { puts("FAIL spawned"); fails++; }
        Add(GSW_KIND_FILE, GSW_CLASS_REDIRECT, "\\v"); R[N - 1].App = 3;
        if (GswClassify(R, N, GSW_KIND_FILE, w, n, 3) != GSW_CLASS_SECRET) { puts("FAIL broad app rule"); fails++; }
    }
    {
        GSW_WCHAR w[GSW_MAX_PATH]; unsigned int n;
        Add(GSW_KIND_HASH, GSW_CLASS_NEVER, "abcdef"); R[N - 1].App = 100;
        n = W(w, "ABCDEF");
        if (!GswHashWantsSize(R, N, 100) || GswHashWantsSize(R, N, 101)) { puts("FAIL hash size"); fails++; }
        if (GswHashClass(R, N, 100, w, n) != GSW_CLASS_NEVER) { puts("FAIL hash match"); fails++; }
        if (GswHashClass(R, N, 101, w, n) != GSW_CLASS_DEFAULT) { puts("FAIL hash other size"); fails++; }
        Add(GSW_KIND_HASH, GSW_CLASS_ISOLATE, "abcdef"); R[N - 1].App = 100;
        if (GswHashClass(R, N, 100, w, n) != GSW_CLASS_ISOLATE) { puts("FAIL hash isolate wins"); fails++; }
        n = W(w, "abcde0");
        if (GswHashClass(R, N, 100, w, n) != GSW_CLASS_DEFAULT) { puts("FAIL hash mismatch"); fails++; }
    }
    printf("%s\n", fails ? "FAILED" : "all policy tests passed");
    return fails != 0;
}

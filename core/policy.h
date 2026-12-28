/* Portable policy decisions: no OS headers, so it can be tested anywhere. */
#ifndef GSW_POLICY_H
#define GSW_POLICY_H

#ifdef _MSC_VER
typedef wchar_t GSW_WCHAR;
#else
typedef unsigned short GSW_WCHAR;
#endif

#define GSW_MAX_PATH 260
/* "who" is an application id, plus this bit for a program the application launched
   from outside its own folder: it keeps the denials but none of the permissions */
#define GSW_SPAWNED (1ULL << 32)
/* flag in a program rule's Net: a browser; what it launches does not get its permissions */
#define GSW_PROGRAM_BROWSER 0x100u

typedef enum { GSW_KIND_FILE = 1, GSW_KIND_REG = 2, GSW_KIND_PROGRAM = 3,
    GSW_KIND_HASH = 4, /* Path: SHA-256 in hex; App: file size in bytes */
    GSW_KIND_PIPE = 5  /* named pipe; only "secret" rules mean anything */ } GSW_KIND;
typedef enum {
    GSW_CLASS_DEFAULT = 0,  /* isolated: read yes, write no  */
    GSW_CLASS_WRITABLE = 1, /* isolated: read and write      */
    GSW_CLASS_READONLY = 2, /* carve-out inside writable     */
    GSW_CLASS_SECRET = 3,   /* isolated: no access           */
    GSW_CLASS_ISOLATE = 4,  /* program that starts isolated  */
    GSW_CLASS_REDIRECT = 5, /* writes go to a private copy   */
    GSW_CLASS_NEVER = 6     /* program never isolated automatically */
} GSW_CLASS;

typedef struct {
    unsigned int Kind;
    unsigned int Class;
    unsigned int Length; /* characters in Path, no terminator */
    unsigned int App;    /* 0 = all programs, otherwise an application's id */
    unsigned int Net;    /* program rules: 0 = default, else GSW_NET_MODE + 1 */
    GSW_WCHAR Path[GSW_MAX_PATH];
} GSW_RULE;

/* Class of the longest rule of this kind that is a whole-component prefix of path.
   The application's own rules win over rules for all programs, except that a more
   specific "secret" rule for all programs still applies. */
GSW_CLASS GswClassify(const GSW_RULE *rules, unsigned int count, GSW_KIND kind,
                      const GSW_WCHAR *path, unsigned int length, unsigned long long who);
/* Program rule for this image, or null. An application entry wins over a plain isolate line. */
const GSW_RULE *GswFindProgram(const GSW_RULE *rules, unsigned int count,
                               const GSW_WCHAR *path, unsigned int length);
/* Non-zero if some hash rule is about a file of this size. */
int GswHashWantsSize(const GSW_RULE *rules, unsigned int count, unsigned int size);
/* Class of the hash rule for this exact file, or default. "Isolate" wins over "never". */
GSW_CLASS GswHashClass(const GSW_RULE *rules, unsigned int count, unsigned int size,
                       const GSW_WCHAR *hex, unsigned int length);
/* Non-zero if a restricting rule (not writable) lies strictly below path, so that
   renaming path would carry protected content away from its rule. */
int GswHasRuleBeneath(const GSW_RULE *rules, unsigned int count, GSW_KIND kind,
                      const GSW_WCHAR *path, unsigned int length);
/* Non-zero if an isolated subject may access an object of this class. */
int GswAllowed(GSW_CLASS cls, int wantsWrite);
#endif

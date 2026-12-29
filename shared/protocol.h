/* Shared between driver and control tool. */
#ifndef GSW_PROTOCOL_H
#define GSW_PROTOCOL_H
#include "../core/policy.h"

#define GSW_PORT_NAME L"\\GswPort"
#define GSW_MAX_RULES 512
#define GSW_LOG_ENTRIES 256

typedef enum { GSW_CMD_SET_POLICY = 1, GSW_CMD_ISOLATE = 2, GSW_CMD_GET_LOG = 3, GSW_CMD_GET_ISOLATED = 4, GSW_CMD_SET_LABEL = 5, GSW_CMD_DIAG = 6 } GSW_COMMAND;
/* troubleshooting: parts of isolation that are switched off until the policy is applied again */
#define GSW_DIAG_FILES 1
#define GSW_DIAG_REGISTRY 2
#define GSW_DIAG_NETWORK 4
#define GSW_DIAG_HANDLES 8
#define GSW_DIAG_LABELS 16
typedef enum { GSW_NET_ALL = 0, GSW_NET_INTERNET = 1, GSW_NET_NONE = 2 } GSW_NET_MODE;

typedef struct { unsigned int Command; } GSW_HEADER;

typedef enum { GSW_LEVEL_MANUAL = 0, GSW_LEVEL_LISTED = 1, GSW_LEVEL_ALL = 2 } GSW_LEVEL;
#define GSW_MAX_APPS 64

typedef struct {
    GSW_HEADER Header;
    unsigned int NetMode;
    unsigned int Level;
    unsigned int Redirect;           /* redirect instead of block where no rule applies */
    unsigned int TrustMicrosoft; /* verified Microsoft programs are not isolated */
    unsigned int Origins; /* downloads and removable or network programs count as untrusted */
    unsigned int Publishers;     /* files verified as from a listed publisher are not isolated */
    unsigned int Keys;           /* isolated programs may not watch the keyboard */
    unsigned int LowIntegrity;   /* isolated programs also run at Windows low integrity */
    unsigned int IsolateOnOpen;  /* a running program is isolated when it opens an untrusted document */
    unsigned int CopyMarks;      /* copies of untrusted files stay untrusted */
    unsigned int LibraryGuard;   /* trusted programs may not load untrusted libraries */
    unsigned int RootLength;         /* 0 = redirection unavailable */
    GSW_WCHAR Root[GSW_MAX_PATH];    /* store for redirected files */
    unsigned int Count;
    GSW_RULE Rules[1];
} GSW_POLICY_MSG;

typedef struct { GSW_HEADER Header; unsigned int Pid; } GSW_ISOLATE_MSG;
typedef struct { GSW_HEADER Header; unsigned int Off; } GSW_DIAG_MSG;
#define GSW_LABEL_PATH 1024
typedef struct { GSW_HEADER Header; unsigned int Untrusted; unsigned int Length; GSW_WCHAR Path[GSW_LABEL_PATH]; } GSW_LABEL_MSG;
#define GSW_MAX_ISOLATED 512
typedef struct { unsigned int Count; unsigned int Pids[GSW_MAX_ISOLATED]; } GSW_ISOLATED_REPLY;

#define GSW_MAX_IMAGE 64
typedef struct { unsigned int Pid; unsigned int Kind; GSW_WCHAR Image[GSW_MAX_IMAGE]; GSW_WCHAR Path[GSW_MAX_PATH]; } GSW_LOG_ENTRY;
typedef struct { unsigned int Total; GSW_LOG_ENTRY Entries[GSW_LOG_ENTRIES]; } GSW_LOG_REPLY;
#endif

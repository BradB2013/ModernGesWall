#pragma once
#include <fltKernel.h>
#include <ntstrsafe.h>
#include "../shared/protocol.h"

#define GSW_TAG 'wsGG'
#define GSW_DENY_FILE 1
#define GSW_DENY_REG  2
#define GSW_DENY_NET  3
#define GSW_DENY_PROC 4
/* not denials: a change went to a private copy instead */
#define GSW_REDIRECT_FILE   8
#define GSW_REDIRECT_REG    9
#define GSW_ISOLATED_OPEN   10 /* a running program was isolated for opening a document */
#define GSW_DENY_LIBRARY    11 /* a trusted program tried to load an untrusted library */
/* not denials: a program was let through because it is trusted */
#define GSW_ALLOW_MICROSOFT 5
#define GSW_ALLOW_PUBLISHER 6
#define GSW_ALLOW_RULE      7 /* named by the policy: its hash, or "app never" */

extern PFLT_FILTER gFilter;
extern volatile LONG gNetMode;

/* process table (safe up to DISPATCH_LEVEL) */
void ProcInit(void);
void ProcFree(void);
BOOLEAN ProcIsIsolated(HANDLE pid);
BOOLEAN ProcIsKnown(HANDLE pid);
NTSTATUS ProcSet(HANDLE pid, BOOLEAN isolated);
void ProcRemove(HANDLE pid);
void ProcSetName(HANDLE pid, PCUNICODE_STRING image);
void ProcListIsolated(GSW_ISOLATED_REPLY *reply);

/* policy (IRQL <= APC_LEVEL) */
GSW_CLASS PolicyClass(GSW_KIND kind, PCUNICODE_STRING path, ULONG64 who);
/* TRUE if app is a browser and image is not part of it */
BOOLEAN PolicyLeavesApp(ULONG app, PCUNICODE_STRING image);
/* what the policy says about starting this image */
void PolicyProgram(PCUNICODE_STRING image, ULONG *cls, ULONG *app, ULONG *net);
BOOLEAN PolicyRedirectAll(void);
BOOLEAN PolicyHashWantsSize(ULONG size);
GSW_CLASS PolicyHashClass(ULONG size, PCWSTR hex, unsigned int length);
/* copies the redirect store path (no trailing separator); FALSE if there is none */
BOOLEAN PolicyRedirectRoot(PUNICODE_STRING out);
extern volatile LONG gLevel;
ULONG64 ProcApp(HANDLE pid); /* id, plus GSW_SPAWNED */
ULONG ProcNet(HANDLE pid);
void ProcSetApp(HANDLE pid, ULONG64 who, ULONG net);
BOOLEAN PolicyHasRuleBeneath(GSW_KIND kind, PCUNICODE_STRING path);
BOOLEAN ProcessIsElevated(PEPROCESS process);
void LogDeny(unsigned int kind, HANDLE pid, PCUNICODE_STRING path);

NTSTATUS FilesRegister(PDRIVER_OBJECT driver);
/* label values; see FileSetLabel */
#define GSW_LABEL_UNTRUSTED 1 /* written by an isolated program */
#define GSW_LABEL_MICROSOFT 2 /* since verified as signed by Microsoft */
#define GSW_LABEL_BY_USER   3 /* marked untrusted by hand */
#define GSW_LABEL_PUBLISHER 4 /* since verified as signed by a publisher the policy trusts */
extern volatile LONG gTrustMicrosoft, gPublishers, gOrigins, gKeys, gDiag;
extern volatile LONG gLowIntegrity, gIsolateOnOpen, gCopyMarks, gLibraries;
/* processes we put at low integrity, and their children */
void ProcSetLowered(HANDLE pid);
BOOLEAN ProcIsLowered(HANDLE pid);
BOOLEAN AtLoweredLevel(void); /* the current process is one, and still at exactly that level */
/* puts an isolated program at low integrity, if that is switched on; image may be NULL */
void LowerIntegrity(PEPROCESS process, PCUNICODE_STRING image);
/* TRUE if this label marks a download whose signature currently counts as trust */
BOOLEAN LabelVerified(UCHAR label);
/* TRUE if the file came from the internet, removable media or the network */
BOOLEAN FileIsForeign(PFILE_OBJECT file, PCUNICODE_STRING name);
UCHAR FileLabel(PFILE_OBJECT file);
BOOLEAN FileIsLabeled(PFILE_OBJECT file); /* TRUE if it counts as untrusted */
NTSTATUS FileSetLabel(PUNICODE_STRING path, UCHAR value);
/* script tools and browsers: never trusted for their signature alone */
BOOLEAN IsHostImage(PCUNICODE_STRING image);
/* a program started to open a downloaded or untrusted document */
BOOLEAN IsDocumentExempt(PCUNICODE_STRING image);
BOOLEAN NamesUntrustedDocument(PCUNICODE_STRING commandLine);
/* a program let through for its signature is watched for untrusted libraries */
BOOLEAN ProcIsGuarded(HANDLE pid);
void ProcSetGuarded(HANDLE pid);
NTSTATUS RegistryRegister(PDRIVER_OBJECT driver);
void RegistryUnregister(void);
NTSTATUS ProcessRegister(void);
void ProcessUnregister(void);
NTSTATUS NetworkRegister(PDRIVER_OBJECT driver);
void NetworkUnregister(void);

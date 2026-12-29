/* WFP: block network for isolated processes (all, or private/LAN ranges only). */
#include "gsw.h"
#pragma warning(push)
#pragma warning(disable : 4201)
#define NDIS630 1
#include <ndis.h>
#include <fwpsk.h>
#pragma warning(pop)
#include <fwpmk.h>
#include <initguid.h>

DEFINE_GUID(SUBLAYER, 0x6b1f0d2a, 0x2c41, 0x4b7e, 0x9a, 0x51, 0x1d, 0x3c, 0x77, 0x90, 0x4e, 0x01);
DEFINE_GUID(CALLOUT4, 0x6b1f0d2a, 0x2c41, 0x4b7e, 0x9a, 0x51, 0x1d, 0x3c, 0x77, 0x90, 0x4e, 0x04);
DEFINE_GUID(CALLOUT6, 0x6b1f0d2a, 0x2c41, 0x4b7e, 0x9a, 0x51, 0x1d, 0x3c, 0x77, 0x90, 0x4e, 0x06);

static PDEVICE_OBJECT gDevice;
static HANDLE gEngine;
static UINT32 gId4, gId6;

static BOOLEAN Private4(UINT32 a) /* host byte order */
{
    return (a >> 24) == 10 || (a >> 20) == 0xAC1 || (a >> 16) == 0xC0A8 || (a >> 16) == 0xA9FE;
}

static BOOLEAN Private6(const UINT8 *a)
{
    static const UINT8 mapped[12] = { 0,0,0,0,0,0,0,0,0,0,0xff,0xff };
    if ((a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)) return TRUE;
    if (RtlEqualMemory(a, mapped, sizeof(mapped)))
        return Private4(((UINT32)a[12] << 24) | ((UINT32)a[13] << 16) | ((UINT32)a[14] << 8) | a[15]);
    return FALSE;
}

/* Text is built by hand: the library routines may not be called at this IRQL. */
static void Add(UNICODE_STRING *out, WCHAR c)
{
    if (out->Length + sizeof(WCHAR) <= out->MaximumLength) {
        out->Buffer[out->Length / sizeof(WCHAR)] = c;
        out->Length += sizeof(WCHAR);
    }
}

static void AddNumber(UNICODE_STRING *out, ULONG value, ULONG base)
{
    WCHAR digits[12];
    int n = 0;
    do { digits[n++] = L"0123456789abcdef"[value % base]; value /= base; } while (value);
    while (n) Add(out, digits[--n]);
}

/* "192.168.1.1:80 (TCP)" or "[fd00:0:0:0:0:0:0:1]:443 (UDP)" */
static void LogConnection(HANDLE pid, const FWPS_INCOMING_VALUES0 *values)
{
    WCHAR text[96];
    UNICODE_STRING out;
    BOOLEAN v4 = values->layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V4;
    UINT8 protocol = values->incomingValue[v4 ? FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL
                                             : FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL].value.uint8;
    UINT16 port = values->incomingValue[v4 ? FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT
                                           : FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16;
    ULONG i;
    out.Buffer = text;
    out.Length = 0;
    out.MaximumLength = sizeof(text);
    if (v4) {
        UINT32 a = values->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
        for (i = 0; i < 4; i++) {
            if (i) Add(&out, L'.');
            AddNumber(&out, (a >> (24 - 8 * i)) & 0xff, 10);
        }
    } else {
        const UINT8 *a = values->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16;
        Add(&out, L'[');
        for (i = 0; i < 8; i++) {
            if (i) Add(&out, L':');
            AddNumber(&out, ((ULONG)a[2 * i] << 8) | a[2 * i + 1], 16);
        }
        Add(&out, L']');
    }
    Add(&out, L':');
    AddNumber(&out, port, 10);
    Add(&out, L' ');
    Add(&out, L'(');
    if (protocol == 6) { Add(&out, L'T'); Add(&out, L'C'); Add(&out, L'P'); }
    else if (protocol == 17) { Add(&out, L'U'); Add(&out, L'D'); Add(&out, L'P'); }
    else AddNumber(&out, protocol, 10);
    Add(&out, L')');
    LogDeny(GSW_DENY_NET, pid, &out);
}

static void NTAPI Classify(const FWPS_INCOMING_VALUES0 *values, const FWPS_INCOMING_METADATA_VALUES0 *meta,
    void *layerData, const void *context, const FWPS_FILTER1 *filter, UINT64 flow, FWPS_CLASSIFY_OUT0 *out)
{
    HANDLE pid;
    LONG mode = gNetMode;
    BOOLEAN block;
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flow);

    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE)) return;
    out->actionType = FWP_ACTION_CONTINUE;
    if (!FWPS_IS_METADATA_FIELD_PRESENT(meta, FWPS_METADATA_FIELD_PROCESS_ID))
        return;
    pid = (HANDLE)(ULONG_PTR)meta->processId;
    if ((gDiag & GSW_DIAG_NETWORK) || !ProcIsIsolated(pid)) return;
    if (ProcNet(pid)) mode = (LONG)ProcNet(pid) - 1; /* application's own setting */
    if (mode == GSW_NET_ALL) return;

    /* "internet only" still needs name lookups, and the DNS server is usually the router */
    if (mode == GSW_NET_INTERNET &&
        values->incomingValue[values->layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V4
            ? FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT
            : FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16 == 53)
        return;

    if (mode == GSW_NET_NONE)
        block = TRUE;
    else if (values->layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V4)
        block = Private4(values->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32);
    else
        block = Private6(values->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16);

    if (block) {
        out->actionType = FWP_ACTION_BLOCK;
        out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        LogConnection(pid, values);
    }
}

static NTSTATUS NTAPI Notify(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *key, FWPS_FILTER1 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static NTSTATUS AddLayer(const GUID *calloutKey, const GUID *layer, UINT32 *id)
{
    FWPS_CALLOUT1 s = { 0 };
    FWPM_CALLOUT0 m = { 0 };
    FWPM_FILTER0 f = { 0 };
    NTSTATUS status;

    s.calloutKey = *calloutKey;
    s.classifyFn = Classify;
    s.notifyFn = Notify;
    status = FwpsCalloutRegister1(gDevice, &s, id);
    if (!NT_SUCCESS(status)) return status;

    m.calloutKey = *calloutKey;
    m.displayData.name = L"GSW isolation";
    m.applicableLayer = *layer;
    status = FwpmCalloutAdd0(gEngine, &m, NULL, NULL);
    if (!NT_SUCCESS(status)) return status;

    f.displayData.name = L"GSW isolation";
    f.layerKey = *layer;
    f.subLayerKey = SUBLAYER;
    f.weight.type = FWP_EMPTY;
    f.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
    f.action.calloutKey = *calloutKey;
    return FwpmFilterAdd0(gEngine, &f, NULL, NULL);
}

NTSTATUS NetworkRegister(PDRIVER_OBJECT driver)
{
    FWPM_SESSION0 session = { 0 };
    FWPM_SUBLAYER0 sub = { 0 };
    NTSTATUS status;

    status = IoCreateDevice(driver, 0, NULL, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &gDevice);
    if (!NT_SUCCESS(status)) return status;

    session.flags = FWPM_SESSION_FLAG_DYNAMIC; /* objects vanish with the session */
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &gEngine);
    if (!NT_SUCCESS(status)) return status;

    sub.subLayerKey = SUBLAYER;
    sub.displayData.name = L"GSW isolation";
    sub.weight = 0x8000;
    status = FwpmSubLayerAdd0(gEngine, &sub, NULL);
    if (NT_SUCCESS(status)) status = AddLayer(&CALLOUT4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &gId4);
    if (NT_SUCCESS(status)) status = AddLayer(&CALLOUT6, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, &gId6);
    return status;
}

void NetworkUnregister(void)
{
    if (gEngine) { FwpmEngineClose0(gEngine); gEngine = NULL; }
    if (gId4) { FwpsCalloutUnregisterById0(gId4); gId4 = 0; }
    if (gId6) { FwpsCalloutUnregisterById0(gId6); gId6 = 0; }
    if (gDevice) { IoDeleteDevice(gDevice); gDevice = NULL; }
}

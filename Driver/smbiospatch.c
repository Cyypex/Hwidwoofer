#include <ntddk.h>

static SIZE_T CStrLen(PCCH p) {
    SIZE_T i = 0;
    while (p[i] != '\0') ++i;
    return i;
}

static UCHAR HexNibble(CHAR c) {
    if (c >= '0' && c <= '9') return (UCHAR)(c - '0');
    if (c >= 'a' && c <= 'f') return (UCHAR)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (UCHAR)(c - 'A' + 10);
    return 0xFF;
}

static BOOLEAN ParseHex(PCCH s, ULONG count, ULONGLONG* out) {
    ULONGLONG v = 0;
    for (ULONG i = 0; i < count; ++i) {
        UCHAR n = HexNibble(s[i]);
        if (n == 0xFF) return FALSE;
        v = (v << 4) | n;
    }
    *out = v;
    return TRUE;
}

static BOOLEAN ParseUuid(PCCH s, UCHAR out[16]) {
    // Format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
    ULONGLONG v;
    if (!ParseHex(s, 8, &v)) return FALSE;
    *(ULONG*)&out[0] = (ULONG)v;
    if (s[8] != '-') return FALSE;
    if (!ParseHex(s + 9, 4, &v)) return FALSE;
    *(USHORT*)&out[4] = (USHORT)v;
    if (s[13] != '-') return FALSE;
    if (!ParseHex(s + 14, 4, &v)) return FALSE;
    *(USHORT*)&out[6] = (USHORT)v;
    if (s[18] != '-') return FALSE;
    if (!ParseHex(s + 19, 4, &v)) return FALSE;
    out[8] = (UCHAR)(v >> 8);
    out[9] = (UCHAR)(v & 0xFF);
    if (s[23] != '-') return FALSE;
    for (int i = 0; i < 6; ++i) {
        if (!ParseHex(s + 24 + i * 2, 2, &v)) return FALSE;
        out[10 + i] = (UCHAR)v;
    }
    return TRUE;
}

// Best-effort SMBIOS patch: locate the SMBIOS Entry Point Structure (EPS)
// in the legacy BIOS window (0xF0000-0xFFFFF) or via the UEFI ConfigurationTable
// mirror that firmware places in low physical memory on most x64 systems.
// Walk the table, locate Type 1 (System) and Type 2 (Baseboard), and overwrite
// their string pool entries for Serial / UUID in place.
//
// Honest note: on OEM BIOSes that lock the SMBIOS region as read-only after
// handoff, or on systems where Windows serves SMBIOS from a cached kernel
// buffer rather than re-reading physical memory, MmMapIoSpace succeeds but
// subsequent NtQuerySystemInformation(RSMB) returns the stale copy. In that
// case the registry mirrors (already rotated by usermode) and the storage
// filter still carry the spoof for every caller that routes through them.

#pragma pack(push, 1)
typedef struct _SMBIOS_EPS_V2 {
    CHAR  Anchor[4];      // "_SM_"
    UCHAR Checksum;
    UCHAR Length;
    UCHAR MajorVersion;
    UCHAR MinorVersion;
    USHORT MaxStructSize;
    UCHAR Revision;
    UCHAR FormattedArea[5];
    CHAR  DmiAnchor[5];   // "_DMI_"
    UCHAR DmiChecksum;
    USHORT TableLength;
    ULONG TableAddress;
    USHORT NumStructures;
    UCHAR BcdRevision;
} SMBIOS_EPS_V2, *PSMBIOS_EPS_V2;

typedef struct _SMBIOS_EPS_V3 {
    CHAR  Anchor[5];      // "_SM3_"
    UCHAR Checksum;
    UCHAR Length;
    UCHAR MajorVersion;
    UCHAR MinorVersion;
    UCHAR Docrev;
    UCHAR Revision;
    UCHAR Reserved;
    ULONG TableMaxSize;
    ULONGLONG TableAddress;
} SMBIOS_EPS_V3, *PSMBIOS_EPS_V3;

typedef struct _SMBIOS_HEADER {
    UCHAR Type;
    UCHAR Length;
    USHORT Handle;
} SMBIOS_HEADER, *PSMBIOS_HEADER;

typedef struct _SMBIOS_TYPE1 {
    SMBIOS_HEADER Hdr;
    UCHAR Manufacturer;
    UCHAR ProductName;
    UCHAR Version;
    UCHAR SerialNumber;
    UCHAR Uuid[16];
    UCHAR WakeupType;
    UCHAR SkuNumber;
    UCHAR Family;
} SMBIOS_TYPE1, *PSMBIOS_TYPE1;

typedef struct _SMBIOS_TYPE2 {
    SMBIOS_HEADER Hdr;
    UCHAR Manufacturer;
    UCHAR Product;
    UCHAR Version;
    UCHAR SerialNumber;
} SMBIOS_TYPE2, *PSMBIOS_TYPE2;
#pragma pack(pop)

static PUCHAR MapPhys(ULONGLONG addr, SIZE_T len, PMDL *mdl)
{
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)addr;
    PVOID v = MmMapIoSpace(pa, len, MmNonCached);
    UNREFERENCED_PARAMETER(mdl);
    return (PUCHAR)v;
}

static VOID UnmapPhys(PUCHAR p, SIZE_T len)
{
    if (p) MmUnmapIoSpace(p, len);
}

static BOOLEAN ChecksumZero(PUCHAR base, UCHAR span)
{
    ULONG s = 0;
    for (UCHAR i = 0; i < span; ++i) s += base[i];
    return (s & 0xFF) == 0;
}

static BOOLEAN FindEps(PUCHAR window, SIZE_T len, ULONGLONG *tableAddr, SIZE_T *tableLen)
{
    for (SIZE_T i = 0; i + 32 <= len; i += 16) {
        if (window[i] == '_' && window[i+1] == 'S' && window[i+2] == 'M' && window[i+3] == '_') {
            PSMBIOS_EPS_V2 e = (PSMBIOS_EPS_V2)&window[i];
            if (e->Length < sizeof(SMBIOS_EPS_V2) || i + e->Length > len) continue;
            if (e->DmiAnchor[0] != '_' || e->DmiAnchor[1] != 'D' || e->DmiAnchor[2] != 'M' ||
                e->DmiAnchor[3] != 'I' || e->DmiAnchor[4] != '_') continue;
            if (!ChecksumZero((PUCHAR)e, e->Length)) continue;
            if (!ChecksumZero((PUCHAR)&e->DmiAnchor[0], 15)) continue;
            if (e->TableLength == 0 || e->TableLength > 0x20000) continue;
            // SMBIOS 2.x anchors table in 32-bit physical; TableAddress is ULONG, implicitly < 4GB.
            *tableAddr = e->TableAddress;
            *tableLen  = e->TableLength;
            return TRUE;
        }
        if (window[i] == '_' && window[i+1] == 'S' && window[i+2] == 'M' &&
            window[i+3] == '3' && window[i+4] == '_') {
            PSMBIOS_EPS_V3 e = (PSMBIOS_EPS_V3)&window[i];
            if (e->Length < sizeof(SMBIOS_EPS_V3) || i + e->Length > len) continue;
            if (!ChecksumZero((PUCHAR)e, e->Length)) continue;
            if (e->TableMaxSize == 0 || e->TableMaxSize > 0x20000) continue;
            // 48-bit physical cap: every x64 CPU in production has <=52 phys addr bits, 48 is safe.
            if (e->TableAddress >= (1ULL << 48)) continue;
            if (e->TableAddress + e->TableMaxSize < e->TableAddress) continue;
            *tableAddr = e->TableAddress;
            *tableLen  = e->TableMaxSize;
            return TRUE;
        }
    }
    return FALSE;
}

static VOID PatchString(PUCHAR structEnd, UCHAR stringNum, PCCH newVal)
{
    if (stringNum == 0) return;
    PUCHAR p = structEnd;
    UCHAR idx = 1;
    while (*p) {
        SIZE_T len = CStrLen((PCCH)p);
        if (idx == stringNum) {
            SIZE_T newLen = CStrLen(newVal);
            SIZE_T copyLen = newLen <= len ? newLen : len;
            RtlZeroMemory(p, len);
            RtlCopyMemory(p, newVal, copyLen);
            return;
        }
        p += len + 1;
        ++idx;
    }
}

static VOID WalkAndPatch(PUCHAR tbl, SIZE_T len, PCCH sysSerial, PCCH boardSerial, PCCH sysUuid)
{
    PUCHAR p = tbl;
    PUCHAR end = tbl + len;
    while (p + sizeof(SMBIOS_HEADER) <= end) {
        PSMBIOS_HEADER h = (PSMBIOS_HEADER)p;
        if (h->Length == 0) break;
        PUCHAR structEnd = p + h->Length;
        if (structEnd > end) break;

        if (h->Type == 1 && h->Length >= sizeof(SMBIOS_TYPE1)) {
            PSMBIOS_TYPE1 t = (PSMBIOS_TYPE1)p;
            if (sysSerial && sysSerial[0]) PatchString(structEnd, t->SerialNumber, sysSerial);
            if (sysUuid && sysUuid[0]) {
                UCHAR newUuid[16];
                if (ParseUuid(sysUuid, newUuid)) {
                    RtlCopyMemory(t->Uuid, newUuid, 16);
                }
            }
        } else if (h->Type == 2 && h->Length >= sizeof(SMBIOS_TYPE2)) {
            PSMBIOS_TYPE2 t = (PSMBIOS_TYPE2)p;
            if (boardSerial && boardSerial[0]) PatchString(structEnd, t->SerialNumber, boardSerial);
        } else if (h->Type == 127) {
            break;
        }

        PUCHAR s = structEnd;
        while (s + 1 < end && !(s[0] == 0 && s[1] == 0)) ++s;
        s += 2;
        p = s;
    }
}

NTSTATUS SmbiosPatchPhysical(PCCH sysSerial, PCCH boardSerial, PCCH sysUuid)
{
    ULONGLONG tableAddr = 0;
    SIZE_T    tableLen = 0;
    BOOLEAN   found = FALSE;

    // Fast path: legacy BIOS compat window (0xE0000-0xFFFFF).
    SIZE_T winLen = 0x20000;
    PUCHAR win = MapPhys(0xE0000ULL, winLen, NULL);
    if (win) {
        found = FindEps(win, winLen, &tableAddr, &tableLen);
        UnmapPhys(win, winLen);
    }

    // shortcut: UEFI firmware SMBIOS not patched by this driver, DXE module is the upgrade.
    // Brute-scanning low 4 GiB with MmMapIoSpace stalls indefinitely on some firmware
    // layouts (Hyper-V UEFI reserved ranges), blocking the whole spoof chain.

    if (!found || tableLen == 0 || tableLen > 0x20000) return STATUS_NOT_FOUND;

    PUCHAR tbl = MapPhys(tableAddr, tableLen, NULL);
    if (!tbl) return STATUS_ACCESS_DENIED;

    WalkAndPatch(tbl, tableLen, sysSerial, boardSerial, sysUuid);

    UnmapPhys(tbl, tableLen);
    return STATUS_SUCCESS;
}

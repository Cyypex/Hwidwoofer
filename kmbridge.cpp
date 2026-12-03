#include "kmbridge.h"
#include "Driver/appstorflt/ioctl.h"

static HANDLE OpenDrv() {
    return CreateFileW(APPSTORFLT_USERPATH, GENERIC_READ | GENERIC_WRITE,
        0, nullptr, OPEN_EXISTING, 0, nullptr);
}

KmStatus KmProbe() {
    KmStatus s{};
    HANDLE h = OpenDrv();
    if (h == INVALID_HANDLE_VALUE) return s;
    APPSTORFLT_STATUS st{}; DWORD got = 0;
    if (DeviceIoControl(h, IOCTL_APPSTORFLT_STATUS, nullptr, 0, &st, sizeof(st), &got, nullptr) &&
        got >= sizeof(st)) {
        s.present = st.Loaded != 0;
        s.storageFilterAttached = st.StorageFilterAttached != 0;
        s.smbiosPatched = st.SmbiosPatched != 0;
        s.diskIntercepts = st.DiskIntercepts;
        s.currentDiskSerial = st.CurrentDiskSerial;
        s.currentSystemSerial = st.CurrentSystemSerial;
    }
    CloseHandle(h);
    return s;
}

DWORD KmPushDiskSerial(const std::string& serial) {
    HANDLE h = OpenDrv();
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    APPSTORFLT_DISK_SERIAL p{};
    strncpy_s(p.Serial, serial.c_str(), sizeof(p.Serial) - 1);
    DWORD got = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_APPSTORFLT_SET_DISK_SERIAL, &p, sizeof(p), nullptr, 0, &got, nullptr);
    DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    return err;
}

DWORD KmPushSmbios(const std::string& sysSerial, const std::string& boardSerial, const std::string& uuid) {
    HANDLE h = OpenDrv();
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    APPSTORFLT_SMBIOS_SERIALS p{};
    strncpy_s(p.SystemSerial,    sysSerial.c_str(),   sizeof(p.SystemSerial)    - 1);
    strncpy_s(p.BaseboardSerial, boardSerial.c_str(), sizeof(p.BaseboardSerial) - 1);
    strncpy_s(p.SystemUuid,      uuid.c_str(),        sizeof(p.SystemUuid)      - 1);
    DWORD got = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_APPSTORFLT_SET_SMBIOS_SERIALS, &p, sizeof(p), nullptr, 0, &got, nullptr);
    DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    return err;
}

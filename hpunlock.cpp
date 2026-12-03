#include "hpunlock.h"
#include <windows.h>
#include <comdef.h>
#include <Wbemidl.h>
#include <fstream>
#include <ctime>

#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

const wchar_t* HpReturnCodeText(int code) {
    switch (code) {
    case 0:     return L"Success";
    case 1:     return L"Not Supported";
    case 2:     return L"Unspecified Error";
    case 3:     return L"Timeout";
    case 4:     return L"Failed";
    case 5:     return L"Invalid Parameter";
    case 6:     return L"Access Denied (wrong password or locked)";
    case 32768: return L"BIOS Authentication Error";
    case 32769: return L"Setting Protected";
    default:    return L"Unknown";
    }
}

std::wstring HpWrapPassword(const std::wstring& raw) {
    if (raw.empty()) return L"";
    return L"<utf-16/>" + raw + L"<utf-16/>";
}

struct HpWmi {
    IWbemLocator* loc = nullptr;
    IWbemServices* svc = nullptr;
    bool initCom = false;
    bool ok = false;

    HpWmi() {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        initCom = SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE;
        CoInitializeSecurity(nullptr, -1, nullptr, nullptr,
            RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
            nullptr, EOAC_NONE, nullptr);
        if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
            IID_IWbemLocator, (void**)&loc))) return;
        BSTR ns = SysAllocString(L"ROOT\\HP\\InstrumentedBIOS");
        hr = loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
        SysFreeString(ns);
        if (FAILED(hr)) return;
        CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
            RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        ok = true;
    }
    ~HpWmi() {
        if (svc) svc->Release();
        if (loc) loc->Release();
        if (initCom) CoUninitialize();
    }
};

static std::wstring GetProp(IWbemClassObject* obj, const wchar_t* name) {
    VARIANT v; VariantInit(&v);
    std::wstring out;
    if (SUCCEEDED(obj->Get(name, 0, &v, nullptr, nullptr))) {
        if (v.vt == VT_BSTR && v.bstrVal) out = v.bstrVal;
        else if ((v.vt & VT_ARRAY) && v.parray) {
            SAFEARRAY* sa = v.parray;
            LONG lb = 0, ub = -1;
            SafeArrayGetLBound(sa, 1, &lb);
            SafeArrayGetUBound(sa, 1, &ub);
            for (LONG i = lb; i <= ub; ++i) {
                VARIANT iv; VariantInit(&iv);
                if (SUCCEEDED(SafeArrayGetElement(sa, &i, &iv)) && iv.vt == VT_BSTR && iv.bstrVal) {
                    if (!out.empty()) out += L"|";
                    out += iv.bstrVal;
                }
                VariantClear(&iv);
            }
        }
    }
    VariantClear(&v);
    return out;
}

HpProbeResult HpProbe() {
    HpProbeResult r;
    HpWmi w;
    r.hpWmiPresent = w.ok;
    if (!w.ok) {
        r.diagnostic = L"ROOT\\HP\\InstrumentedBIOS not available. "
                       L"This machine is either not HP commercial, HP Management Core is not installed, "
                       L"or the WMI provider is disabled.";
        return r;
    }

    IEnumWbemClassObject* en = nullptr;
    BSTR lang = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT * FROM HPBIOS_BIOSSetting WHERE Name='System Family'");
    HRESULT hr = w.svc->ExecQuery(lang, q,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
    SysFreeString(lang); SysFreeString(q);
    if (SUCCEEDED(hr) && en) {
        IWbemClassObject* obj = nullptr; ULONG got = 0;
        if (en->Next(WBEM_INFINITE, 1, &obj, &got) == S_OK && got) {
            r.systemFamily = GetProp(obj, L"Value");
            obj->Release();
        }
        en->Release();
    }

    r.managementCore = true;
    r.diagnostic = L"HP InstrumentedBIOS provider online.";
    return r;
}

std::vector<HpSetting> HpReadSettings(std::wstring* err) {
    std::vector<HpSetting> out;
    HpWmi w;
    if (!w.ok) { if (err) *err = L"WMI connect failed"; return out; }

    IEnumWbemClassObject* en = nullptr;
    BSTR lang = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT * FROM HPBIOS_BIOSSetting");
    HRESULT hr = w.svc->ExecQuery(lang, q,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
    SysFreeString(lang); SysFreeString(q);
    if (FAILED(hr) || !en) { if (err) *err = L"query failed"; return out; }

    IWbemClassObject* obj = nullptr; ULONG got = 0;
    while (en->Next(WBEM_INFINITE, 1, &obj, &got) == S_OK && got) {
        HpSetting s;
        s.name = GetProp(obj, L"Name");
        s.current = GetProp(obj, L"Value");
        auto pv = GetProp(obj, L"PossibleValues");
        if (!pv.empty()) {
            size_t p = 0, q2;
            while ((q2 = pv.find(L'|', p)) != std::wstring::npos) {
                s.values.push_back(pv.substr(p, q2 - p));
                p = q2 + 1;
            }
            if (p < pv.size()) s.values.push_back(pv.substr(p));
        }
        auto ro = GetProp(obj, L"IsReadOnly");
        s.readOnly = (ro == L"True" || ro == L"1");
        if (!s.name.empty()) out.push_back(s);
        obj->Release();
    }
    en->Release();
    return out;
}

bool HpBackupSettings(const std::wstring& path, std::wstring* err) {
    auto list = HpReadSettings(err);
    if (list.empty()) return false;

    std::wofstream f(path);
    if (!f) { if (err) *err = L"cannot open backup file"; return false; }

    auto esc = [](const std::wstring& s) {
        std::wstring o;
        for (auto c : s) {
            if (c == L'\\' || c == L'"') { o += L'\\'; o += c; }
            else if (c == L'\n') o += L"\\n";
            else o += c;
        }
        return o;
    };

    f << L"{\n  \"provider\": \"HP InstrumentedBIOS\",\n  \"settings\": [\n";
    bool first = true;
    for (auto& s : list) {
        if (!first) f << L",\n";
        first = false;
        f << L"    { \"name\": \"" << esc(s.name)
          << L"\", \"value\": \"" << esc(s.current) << L"\" }";
    }
    f << L"\n  ]\n}\n";
    return true;
}

int HpWriteSetting(const std::wstring& name, const std::wstring& value, const std::wstring& password, std::wstring* err) {
    HpWmi w;
    if (!w.ok) { if (err) *err = L"WMI connect failed"; return -1; }

    IWbemClassObject* clsIf = nullptr;
    BSTR cls = SysAllocString(L"HPBIOS_BIOSSettingInterface");
    HRESULT hr = w.svc->GetObject(cls, 0, nullptr, &clsIf, nullptr);
    SysFreeString(cls);
    if (FAILED(hr) || !clsIf) { if (err) *err = L"GetObject failed"; return -2; }

    IWbemClassObject* in = nullptr;
    clsIf->GetMethod(L"SetBIOSSetting", 0, &in, nullptr);
    if (!in) {
        clsIf->Release();
        if (err) *err = L"SetBIOSSetting method not exposed by provider";
        return -2;
    }
    IWbemClassObject* params = nullptr;
    in->SpawnInstance(0, &params);
    in->Release();

    auto setStr = [&](const wchar_t* k, const std::wstring& v) {
        VARIANT x; VariantInit(&x);
        x.vt = VT_BSTR;
        x.bstrVal = SysAllocString(v.c_str());
        params->Put(k, 0, &x, 0);
        VariantClear(&x);
    };
    setStr(L"Name", name);
    setStr(L"Value", value);
    setStr(L"Password", password);

    IWbemClassObject* outp = nullptr;
    BSTR path = SysAllocString(L"HPBIOS_BIOSSettingInterface");
    BSTR method = SysAllocString(L"SetBIOSSetting");
    hr = w.svc->ExecMethod(path, method, 0, nullptr, params, &outp, nullptr);
    SysFreeString(path); SysFreeString(method);
    params->Release(); clsIf->Release();

    if (FAILED(hr) || !outp) { if (err) *err = L"ExecMethod failed"; return -3; }

    VARIANT rv; VariantInit(&rv);
    int rc = -4;
    if (SUCCEEDED(outp->Get(L"Return", 0, &rv, nullptr, nullptr))) {
        if (rv.vt == VT_I4) rc = rv.lVal;
        else if (rv.vt == VT_UI4) rc = (int)rv.ulVal;
    }
    VariantClear(&rv);
    outp->Release();
    return rc;
}

static std::wstring StampedBackupPath() {
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring p = exe;
    auto slash = p.find_last_of(L'\\');
    std::wstring dir = (slash == std::wstring::npos) ? L"" : p.substr(0, slash) + L"\\backups";
    CreateDirectoryW(dir.c_str(), nullptr);
    time_t t = time(nullptr); tm lt; localtime_s(&lt, &t);
    wchar_t buf[64];
    swprintf_s(buf, L"\\hp-bios-%04d%02d%02d-%02d%02d%02d.json",
        lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday,
        lt.tm_hour, lt.tm_min, lt.tm_sec);
    return dir + buf;
}

static bool TryWrite(const std::wstring& name, const std::wstring& value, const std::wstring& rawPass, LogFn log) {
    std::wstring err;
    auto tryIt = [&](const std::wstring& pw) {
        int rc = HpWriteSetting(name, value, pw, &err);
        return rc;
    };
    int rc = tryIt(L"");
    if (rc == 0) {
        log(L"[+] " + name + L" -> " + value + L"  (no password required)");
        return true;
    }
    if (!rawPass.empty()) {
        rc = tryIt(HpWrapPassword(rawPass));
        if (rc == 0) {
            log(L"[+] " + name + L" -> " + value + L"  (authenticated)");
            return true;
        }
    }
    log(L"[-] " + name + L" write failed: rc=" + std::to_wstring(rc) + L" (" + HpReturnCodeText(rc) + L")");
    if (!err.empty()) log(L"    " + err);
    return false;
}

static void DoBackupOnce(LogFn log) {
    static bool done = false;
    if (done) return;
    std::wstring path = StampedBackupPath();
    std::wstring err;
    if (HpBackupSettings(path, &err)) {
        log(L"[+] Settings backup -> " + path);
        done = true;
    } else {
        log(L"[-] Backup failed: " + err);
    }
}

void HpDisableTpm(const std::wstring& password, LogFn log) {
    log(L"=== HP: DISABLE TPM / PTT ===");
    auto probe = HpProbe();
    if (!probe.hpWmiPresent) { log(L"[-] " + probe.diagnostic); return; }
    DoBackupOnce(log);

    // Each candidate pair is a known HP setting name + value that disables TPM.
    struct Pair { const wchar_t* name; const wchar_t* value; };
    Pair attempts[] = {
        { L"TPM Device",     L"Hidden" },
        { L"TPM State",      L"Disable" },
        { L"TPM Activation Policy", L"No prompts" },
        { L"Intel Platform Trust Technology", L"Disable" },
        { L"Intel Platform Trust Technology (PTT)", L"Disable" },
        { L"fTPM",           L"Disable" },
        { L"Embedded Security Device Availability", L"Hidden" },
    };
    int ok = 0;
    for (auto& p : attempts) {
        if (TryWrite(p.name, p.value, password, log)) ++ok;
    }
    log(ok ? L"[+] fTPM/PTT disabled where exposed. Reboot and verify in Vanguard page."
          : L"[-] No TPM-related setting accepted. Check password or firmware exposes none of them.");
}

void HpRewriteFirmwareHwid(const std::wstring& serial, const std::wstring& uuid, const std::wstring& sku, const std::wstring& assetTag, const std::wstring& password, LogFn log) {
    log(L"=== HP: FIRMWARE HWID REWRITE ===");
    auto probe = HpProbe();
    if (!probe.hpWmiPresent) { log(L"[-] " + probe.diagnostic); return; }
    DoBackupOnce(log);

    if (!serial.empty())   TryWrite(L"Serial Number",   serial,   password, log);
    if (!sku.empty())      TryWrite(L"SKU Number",      sku,      password, log);
    if (!uuid.empty())     TryWrite(L"UUID",            uuid,     password, log);
    if (!assetTag.empty()) TryWrite(L"Asset Tracking Number", assetTag, password, log);
    if (!assetTag.empty()) TryWrite(L"Asset Tag",       assetTag, password, log);
    if (!serial.empty())   TryWrite(L"Ownership Tag",   serial,   password, log);

    log(L"[~] Changes land on next boot. Firmware re-reads SMBIOS from the SPI, so RSMB changes too.");
}

void HpClearAdminPassword(const std::wstring& currentPassword, LogFn log) {
    log(L"=== HP: CLEAR BIOS ADMIN PASSWORD ===");
    auto probe = HpProbe();
    if (!probe.hpWmiPresent) { log(L"[-] " + probe.diagnostic); return; }
    DoBackupOnce(log);

    std::wstring wrapped = HpWrapPassword(currentPassword);
    // HP docs: the new value for a password-type setting is written to the Value field.
    std::wstring err;
    int rc = HpWriteSetting(L"Setup Password", L"", wrapped, &err);
    if (rc == 0) {
        log(L"[+] Setup Password cleared.");
        return;
    }
    log(L"[-] Setup Password clear failed: rc=" + std::to_wstring(rc) + L" (" + HpReturnCodeText(rc) + L")");
    rc = HpWriteSetting(L"Power-On Password", L"", wrapped, &err);
    if (rc == 0) log(L"[+] Power-On Password cleared.");
    else log(L"[-] Power-On Password clear failed: rc=" + std::to_wstring(rc) + L" (" + HpReturnCodeText(rc) + L")");
}

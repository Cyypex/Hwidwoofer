#pragma once
#include "utils.h"
#include <string>
#include <vector>
#include <map>

struct HpProbeResult {
    bool hpWmiPresent = false;
    bool managementCore = false;
    std::wstring systemFamily;
    std::wstring systemSku;
    std::wstring bios;
    std::wstring diagnostic;
};

struct HpSetting {
    std::wstring name;
    std::wstring current;
    std::vector<std::wstring> values;
    bool readOnly = false;
};

HpProbeResult HpProbe();
std::vector<HpSetting> HpReadSettings(std::wstring* err = nullptr);
bool HpBackupSettings(const std::wstring& path, std::wstring* err = nullptr);
int  HpWriteSetting(const std::wstring& name, const std::wstring& value, const std::wstring& password, std::wstring* err = nullptr);
void HpDisableTpm(const std::wstring& password, LogFn log);
void HpRewriteFirmwareHwid(const std::wstring& serial, const std::wstring& uuid, const std::wstring& sku, const std::wstring& assetTag, const std::wstring& password, LogFn log);
void HpClearAdminPassword(const std::wstring& currentPassword, LogFn log);

std::wstring HpWrapPassword(const std::wstring& raw);
const wchar_t* HpReturnCodeText(int code);

#include "VirtualCamMediaSource.h"
#include <knownfolders.h>
#include <sddl.h>
#include <shlobj.h>
#include <cstring>
#include <vector>

static const wchar_t* kClsidSubKey = L"CLSID\\{7D814F10-5B6A-4E81-9F1E-32A90C7A2002}";
static const wchar_t* kInprocSubKey = L"CLSID\\{7D814F10-5B6A-4E81-9F1E-32A90C7A2002}\\InprocServer32";

bool ReadDeviceInterfaceStringProperty(
    const wchar_t* symbolicLink,
    const DEVPROPKEY& key,
    std::wstring& outValue) {
    if (!symbolicLink || !*symbolicLink) return false;
    DEVPROPTYPE propType = DEVPROP_TYPE_EMPTY;
    ULONG byteSize = 0;
    CONFIGRET cr = CM_Get_Device_Interface_PropertyW(
        symbolicLink, &key, &propType, nullptr, &byteSize, 0);
    if (cr != CR_BUFFER_SMALL || propType != DEVPROP_TYPE_STRING || byteSize < sizeof(wchar_t)) {
        return false;
    }
    std::vector<wchar_t> buf(byteSize / sizeof(wchar_t) + 1, L'\0');
    cr = CM_Get_Device_Interface_PropertyW(
        symbolicLink, &key, &propType, reinterpret_cast<PBYTE>(buf.data()), &byteSize, 0);
    if (cr != CR_SUCCESS) return false;
    outValue.assign(buf.data());
    return !outValue.empty();
}

static bool IsSafeInteractiveUserSid(const std::wstring& sidStr) {
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(sidStr.c_str(), &sid)) return false;
    BOOL isSystem = IsWellKnownSid(sid, WinLocalSystemSid) ||
                    IsWellKnownSid(sid, WinLocalServiceSid) ||
                    IsWellKnownSid(sid, WinNetworkServiceSid) ||
                    IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
    LocalFree(sid);
    return !isSystem;
}

static void InitializeRingHeader(void* view, uint32_t width, uint32_t height) {
    if (!view || width == 0 || height == 0) return;
    auto* hdr = reinterpret_cast<CovalVCamRingHeader*>(view);
    std::memset(hdr, 0, sizeof(CovalVCamRingHeader));
    hdr->magic = kCovalVCamMagic;
    hdr->version = kCovalVCamVersion;
    hdr->width = width;
    hdr->height = height;
    hdr->slotCount = kCovalVCamSlotCount;
    hdr->slotStrideBytes = (width * height * 3u) / 2u;
    hdr->flags = kCovalVCamFlagActive;
}

HANDLE CreateSession0SharedRing(
    const std::wstring& nonce,
    const std::wstring& userSid,
    uint32_t width,
    uint32_t height) {
    if (!IsSafeInteractiveUserSid(userSid)) return nullptr;
    const DWORD sizeBytes = static_cast<DWORD>(
        sizeof(CovalVCamRingHeader) + kCovalVCamSlotCount * ((width * height * 3u) / 2u));
    std::wstring sddl = L"D:P(A;;GA;;;LS)(A;;GRGW;;;" + userSid + L")";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
        return nullptr;
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    std::wstring mapName = L"Global\\CovalVCam_" + nonce;
    SetLastError(ERROR_SUCCESS);
    HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeBytes, mapName.c_str());
    DWORD err = GetLastError();
    LocalFree(sd);
    if (!hMap || err == ERROR_ALREADY_EXISTS) {
        if (hMap) CloseHandle(hMap);
        return nullptr;
    }
    void* view = MapViewOfFile(hMap, FILE_MAP_WRITE, 0, 0, sizeBytes);
    if (view) {
        InitializeRingHeader(view, width, height);
        UnmapViewOfFile(view);
    }
    return hMap;
}

bool SignalAnonymousReadyPipe(const std::wstring& nonce) {
    std::wstring pipeName = L"\\\\.\\pipe\\CovalVCam_" + nonce;
    HANDLE hPipe = CreateFileW(
        pipeName.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
    if (hPipe == INVALID_HANDLE_VALUE) return false;
    BYTE readyByte = 0x01;
    DWORD written = 0;
    BOOL ok = WriteFile(hPipe, &readyByte, 1, &written, nullptr);
    CloseHandle(hPipe);
    return ok && written == 1;
}

static bool ResolveNormalizedFinalPath(const std::wstring& inputPath, bool isDirectory, std::wstring& outPath) {
    DWORD attrs = GetFileAttributesW(inputPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    DWORD flags = isDirectory ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL;
    HANDLE h = CreateFileW(
        inputPath.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        flags,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD needed = GetFinalPathNameByHandleW(h, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (needed == 0) {
        CloseHandle(h);
        return false;
    }
    std::vector<wchar_t> buf(needed + 1, L'\0');
    DWORD written = GetFinalPathNameByHandleW(h, buf.data(), needed, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (written == 0 || written >= buf.size()) return false;
    outPath.assign(buf.data(), written);
    return true;
}

static std::wstring StripExtendedDosPrefix(const std::wstring& path) {
    if (path.size() >= 6 &&
        path.compare(0, 4, L"\\\\?\\") == 0 &&
        path.compare(0, 8, L"\\\\?\\UNC\\") != 0 &&
        path[5] == L':') {
        return path.substr(4);
    }
    return path;
}

static bool IsTrustedProgramFilesCovalDll(const std::wstring& modulePath, std::wstring& outCanonicalPath) {
    std::wstring finalDll;
    if (!ResolveNormalizedFinalPath(modulePath, false, finalDll)) return false;

    PWSTR pfRaw = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, nullptr, &pfRaw)) || !pfRaw) {
        return false;
    }
    std::wstring expectedCovalDir(pfRaw);
    CoTaskMemFree(pfRaw);
    while (!expectedCovalDir.empty() && expectedCovalDir.back() == L'\\') {
        expectedCovalDir.pop_back();
    }
    expectedCovalDir += L"\\Coval";

    std::wstring finalCovalDir;
    if (!ResolveNormalizedFinalPath(expectedCovalDir, true, finalCovalDir)) return false;
    while (!finalCovalDir.empty() && finalCovalDir.back() == L'\\') {
        finalCovalDir.pop_back();
    }
    std::wstring prefix = finalCovalDir + L"\\";
    if (finalDll.size() <= prefix.size()) return false;
    if (_wcsnicmp(finalDll.c_str(), prefix.c_str(), prefix.size()) != 0) return false;

    outCanonicalPath = StripExtendedDosPrefix(finalDll);
    return !outCanonicalPath.empty();
}

HRESULT RegisterVirtualCamComServer(HMODULE hModule) {
    if (!hModule) return E_INVALIDARG;
    std::vector<wchar_t> path(MAX_PATH, L'\0');
    DWORD len = GetModuleFileNameW(hModule, path.data(), static_cast<DWORD>(path.size()));
    while (len == path.size() && path.size() < 32768) {
        path.resize(path.size() * 2, L'\0');
        len = GetModuleFileNameW(hModule, path.data(), static_cast<DWORD>(path.size()));
    }
    if (len == 0 || len >= path.size()) return HRESULT_FROM_WIN32(GetLastError());

    std::wstring canonicalDllPath;
    if (!IsTrustedProgramFilesCovalDll(std::wstring(path.data(), len), canonicalDllPath)) {
        return E_ACCESSDENIED;
    }

    HKEY hKey = nullptr;
    LONG rc = RegCreateKeyExW(HKEY_CLASSES_ROOT, kClsidSubKey, 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr);
    if (rc != ERROR_SUCCESS) return HRESULT_FROM_WIN32(rc);
    const wchar_t* desc = L"Coval Virtual Camera Source";
    rc = RegSetValueExW(hKey, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(desc), static_cast<DWORD>((wcslen(desc) + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS) {
        RegDeleteKeyW(HKEY_CLASSES_ROOT, kClsidSubKey);
        return HRESULT_FROM_WIN32(rc);
    }

    hKey = nullptr;
    rc = RegCreateKeyExW(HKEY_CLASSES_ROOT, kInprocSubKey, 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr);
    if (rc != ERROR_SUCCESS) {
        RegDeleteKeyW(HKEY_CLASSES_ROOT, kClsidSubKey);
        return HRESULT_FROM_WIN32(rc);
    }
    rc = RegSetValueExW(
        hKey,
        nullptr,
        0,
        REG_SZ,
        reinterpret_cast<const BYTE*>(canonicalDllPath.c_str()),
        static_cast<DWORD>((canonicalDllPath.size() + 1) * sizeof(wchar_t)));
    if (rc == ERROR_SUCCESS) {
        const wchar_t* model = L"Both";
        rc = RegSetValueExW(hKey, L"ThreadingModel", 0, REG_SZ, reinterpret_cast<const BYTE*>(model), static_cast<DWORD>((wcslen(model) + 1) * sizeof(wchar_t)));
    }
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS) {
        RegDeleteKeyW(HKEY_CLASSES_ROOT, kInprocSubKey);
        RegDeleteKeyW(HKEY_CLASSES_ROOT, kClsidSubKey);
        return HRESULT_FROM_WIN32(rc);
    }
    return S_OK;
}

HRESULT UnregisterVirtualCamComServer() {
    LONG rc1 = RegDeleteKeyW(HKEY_CLASSES_ROOT, kInprocSubKey);
    LONG rc2 = RegDeleteKeyW(HKEY_CLASSES_ROOT, kClsidSubKey);
    if (rc1 != ERROR_SUCCESS && rc1 != ERROR_FILE_NOT_FOUND) return HRESULT_FROM_WIN32(rc1);
    if (rc2 != ERROR_SUCCESS && rc2 != ERROR_FILE_NOT_FOUND) return HRESULT_FROM_WIN32(rc2);
    return S_OK;
}

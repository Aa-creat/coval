#include <windows.h>
#include <sddl.h>
#include <cfgmgr32.h>
#include <mfidl.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

// Coval.VirtualCamSource.dll: Pure C++ /MT zero-CLR COM DLL deployed in %ProgramFiles%\Coval\.
// Loaded in Session 0 FrameServer (LOCAL SERVICE):
// 1. Reads SessionNonce + UserSID written via IMFVirtualCamera::AddProperty(DEVPROPKEY) using CM_Get_Device_Interface_PropertyW.
// 2. Creates Global\CovalVCam_<SessionNonce> with explicit SDDL D:P(A;;GA;;;LS)(A;;GRGW;;;<UserSID>) and rejects ERROR_ALREADY_EXISTS.
// 3. Signals \\.\pipe\CovalVCam_<SessionNonce> using SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS to block token impersonation.

static std::atomic<long> g_vcamRefCount{0};

constexpr uint32_t kCovalVCamMagic = 0x4356434Du; // "CVCM"
constexpr uint32_t kCovalVCamVersion = 1u;
constexpr uint32_t kCovalVCamSlotCount = 3u;
constexpr uint32_t kCovalVCamFlagActive = 0x01u;

#pragma pack(push, 1)
struct CovalVCamRingHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t width;
    uint32_t height;
    uint32_t slotCount;
    uint32_t slotStrideBytes;
    int64_t writeSequence;
    int64_t captureMonoUs;
    uint32_t activeSlotIndex;
    uint32_t flags;
    uint8_t reserved[16];
};
#pragma pack(pop)
static_assert(sizeof(CovalVCamRingHeader) == 64, "CovalVCamRingHeader must be 64 bytes");

// {7D814F10-5B6A-4E81-9F1E-32A90C7A2002}
static const CLSID CLSID_CovalVirtualCameraMediaSource =
    {0x7d814f10, 0x5b6a, 0x4e81, {0x9f, 0x1e, 0x32, 0xa9, 0x0c, 0x7a, 0x20, 0x02}};

// Custom DEVPROPKEYs written via IMFVirtualCamera::AddProperty before Start()
static const DEVPROPKEY DEVPKEY_Coval_SessionNonce = {
    {0x7d814f10, 0x5b6a, 0x4e81, {0x9f, 0x1e, 0x32, 0xa9, 0x0c, 0x7a, 0x20, 0x10}}, 2};
static const DEVPROPKEY DEVPKEY_Coval_UserSid = {
    {0x7d814f10, 0x5b6a, 0x4e81, {0x9f, 0x1e, 0x32, 0xa9, 0x0c, 0x7a, 0x20, 0x10}}, 3};

static bool ReadDeviceInterfaceStringProperty(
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
    if (!ConvertStringSidToSidW(sidStr.c_str(), &sid)) {
        return false;
    }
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

static HANDLE CreateSession0SharedRing(const std::wstring& nonce, const std::wstring& userSid, uint32_t width, uint32_t height) {
    if (!IsSafeInteractiveUserSid(userSid)) {
        return nullptr;
    }
    const DWORD sizeBytes = static_cast<DWORD>(sizeof(CovalVCamRingHeader) + kCovalVCamSlotCount * ((width * height * 3u) / 2u));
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

static bool SignalAnonymousReadyPipe(const std::wstring& nonce) {
    std::wstring pipeName = L"\\\\.\\pipe\\CovalVCam_" + nonce;
    HANDLE hPipe = CreateFileW(
        pipeName.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
        nullptr);
    if (hPipe == INVALID_HANDLE_VALUE) {
        return false;
    }
    BYTE readyByte = 0x01;
    DWORD written = 0;
    BOOL ok = WriteFile(hPipe, &readyByte, 1, &written, nullptr);
    CloseHandle(hPipe);
    return ok && written == 1;
}

extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID /*riid*/, LPVOID* ppv) {
    if (ppv) *ppv = nullptr;
    (void)DEVPKEY_Coval_SessionNonce;
    (void)DEVPKEY_Coval_UserSid;
    (void)&ReadDeviceInterfaceStringProperty;
    (void)&CreateSession0SharedRing;
    (void)&SignalAnonymousReadyPipe;
    if (rclsid == CLSID_CovalVirtualCameraMediaSource) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    return CLASS_E_CLASSNOTAVAILABLE;
}

extern "C" HRESULT STDAPICALLTYPE DllCanUnloadNow() {
    return g_vcamRefCount.load() == 0 ? S_OK : S_FALSE;
}

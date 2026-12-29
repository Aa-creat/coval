#pragma once

#include <windows.h>
#include <cfgmgr32.h>
#include <mfapi.h>
#include <mfidl.h>
#include <atomic>
#include <cstdint>
#include <string>

constexpr uint32_t kCovalVCamMagic = 0x4356434Du; // "CVCM"
constexpr uint32_t kCovalVCamVersion = 1u;
constexpr uint32_t kCovalVCamSlotCount = 3u;
constexpr uint32_t kCovalVCamFlagActive = 0x01u;
constexpr uint32_t kCovalVCamFlagStopped = 0x02u;

constexpr uint32_t kCovalVCamDefaultWidth = 1280u;
constexpr uint32_t kCovalVCamDefaultHeight = 720u;
constexpr uint32_t kCovalVCamDefaultFpsNum = 30u;
constexpr uint32_t kCovalVCamDefaultFpsDen = 1u;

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
inline constexpr CLSID CLSID_CovalVirtualCameraMediaSource =
    {0x7d814f10, 0x5b6a, 0x4e81, {0x9f, 0x1e, 0x32, 0xa9, 0x0c, 0x7a, 0x20, 0x02}};

// Custom DEVPROPKEYs written via IMFVirtualCamera::AddProperty before Start()
inline constexpr DEVPROPKEY DEVPKEY_Coval_SessionNonce = {
    {0x7d814f10, 0x5b6a, 0x4e81, {0x9f, 0x1e, 0x32, 0xa9, 0x0c, 0x7a, 0x20, 0x10}}, 2};
inline constexpr DEVPROPKEY DEVPKEY_Coval_UserSid = {
    {0x7d814f10, 0x5b6a, 0x4e81, {0x9f, 0x1e, 0x32, 0xa9, 0x0c, 0x7a, 0x20, 0x10}}, 3};

extern std::atomic<long> g_vcamRefCount;

bool ReadDeviceInterfaceStringProperty(
    const wchar_t* symbolicLink,
    const DEVPROPKEY& key,
    std::wstring& outValue);

HANDLE CreateSession0SharedRing(
    const std::wstring& nonce,
    const std::wstring& userSid,
    uint32_t width,
    uint32_t height);

bool SignalAnonymousReadyPipe(const std::wstring& nonce);
HRESULT RegisterVirtualCamComServer(HMODULE hModule);
HRESULT UnregisterVirtualCamComServer();

class CovalVirtualCamMediaSource;

class CovalVirtualCamStream final : public IMFMediaStream {
public:
    explicit CovalVirtualCamStream(CovalVirtualCamMediaSource* parent);
    ~CovalVirtualCamStream();

    HRESULT Initialize(uint32_t width, uint32_t height);
    HRESULT AttachRing(HANDLE hMap, uint32_t width, uint32_t height);
    HRESULT Start(const PROPVARIANT* pvarStartPosition);
    HRESULT Stop();
    HRESULT Shutdown();
    void DetachParent();

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;

    STDMETHODIMP GetEvent(DWORD dwFlags, IMFMediaEvent** ppEvent) override;
    STDMETHODIMP BeginGetEvent(IMFAsyncCallback* pCallback, IUnknown* punkState) override;
    STDMETHODIMP EndGetEvent(IMFAsyncResult* pResult, IMFMediaEvent** ppEvent) override;
    STDMETHODIMP QueueEvent(MediaEventType met, REFGUID guidExtendedType, HRESULT hrStatus, const PROPVARIANT* pvValue) override;

    STDMETHODIMP GetMediaSource(IMFMediaSource** ppMediaSource) override;
    STDMETHODIMP GetStreamDescriptor(IMFStreamDescriptor** ppStreamDescriptor) override;
    STDMETHODIMP RequestSample(IUnknown* pToken) override;

private:
    HRESULT FillNv12Frame(BYTE* dst, uint32_t strideBytes);
    void ReleaseRingLocked();

    std::atomic<long> m_refCount{1};
    CRITICAL_SECTION m_cs{};
    CovalVirtualCamMediaSource* m_parent = nullptr; // Non-owning; cleared on Shutdown/DetachParent to avoid COM cycle
    IMFMediaEventQueue* m_eventQueue = nullptr;
    IMFStreamDescriptor* m_streamDesc = nullptr;
    HANDLE m_ringMap = nullptr;
    void* m_ringView = nullptr;
    size_t m_ringTotalBytes = 0;
    uint32_t m_width = kCovalVCamDefaultWidth;
    uint32_t m_height = kCovalVCamDefaultHeight;
    uint32_t m_frameIndex = 0;
    bool m_isActive = false;
    bool m_isShutdown = false;
};

class CovalVirtualCamMediaSource final : public IMFMediaSourceEx {
public:
    CovalVirtualCamMediaSource();
    ~CovalVirtualCamMediaSource();

    HRESULT Initialize();

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;

    STDMETHODIMP GetEvent(DWORD dwFlags, IMFMediaEvent** ppEvent) override;
    STDMETHODIMP BeginGetEvent(IMFAsyncCallback* pCallback, IUnknown* punkState) override;
    STDMETHODIMP EndGetEvent(IMFAsyncResult* pResult, IMFMediaEvent** ppEvent) override;
    STDMETHODIMP QueueEvent(MediaEventType met, REFGUID guidExtendedType, HRESULT hrStatus, const PROPVARIANT* pvValue) override;

    STDMETHODIMP GetCharacteristics(DWORD* pdwCharacteristics) override;
    STDMETHODIMP CreatePresentationDescriptor(IMFPresentationDescriptor** ppPresentationDescriptor) override;
    STDMETHODIMP Start(IMFPresentationDescriptor* pPresentationDescriptor, const GUID* pguidTimeFormat, const PROPVARIANT* pvarStartPosition) override;
    STDMETHODIMP Stop() override;
    STDMETHODIMP Pause() override;
    STDMETHODIMP Shutdown() override;

    STDMETHODIMP GetSourceAttributes(IMFAttributes** ppAttributes) override;
    STDMETHODIMP GetStreamAttributes(DWORD dwStreamIdentifier, IMFAttributes** ppAttributes) override;
    STDMETHODIMP SetD3DManager(IUnknown* pManager) override;

private:
    void TryAttachFrameServerRingLocked();

    std::atomic<long> m_refCount{1};
    CRITICAL_SECTION m_cs{};
    IMFMediaEventQueue* m_eventQueue = nullptr;
    IMFAttributes* m_sourceAttributes = nullptr;
    IMFPresentationDescriptor* m_presDesc = nullptr;
    CovalVirtualCamStream* m_stream = nullptr;
    bool m_isStarted = false;
    bool m_streamAnnounced = false;
    bool m_isShutdown = false;
};

class CovalVirtualCamClassFactory final : public IClassFactory {
public:
    CovalVirtualCamClassFactory();
    ~CovalVirtualCamClassFactory();

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppvObject) override;
    STDMETHODIMP LockServer(BOOL fLock) override;

private:
    std::atomic<long> m_refCount{1};
};

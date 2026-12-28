#include "VirtualCamMediaSource.h"
#include <mferror.h>
#include <cstring>

// Coval.VirtualCamSource.dll: Pure C++20 /MT zero-CLR Media Foundation COM DLL.
// Security-hardened Session 0 ring/pipe & COM registry helpers live in VirtualCamRingHelpers.cpp.

std::atomic<long> g_vcamRefCount{0};
static HMODULE g_hModule = nullptr;

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hModule = hModule;
        DisableThreadLibraryCalls(hModule);
    }
    return TRUE;
}

static HRESULT CreateNv12MediaType(uint32_t width, uint32_t height, IMFMediaType** ppType) {
    IMFMediaType* mt = nullptr;
    HRESULT hr = MFCreateMediaType(&mt);
    if (FAILED(hr)) return hr;
    const uint32_t strideBytes = (width * height * 3u) / 2u;
    if (SUCCEEDED(hr)) hr = mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    if (SUCCEEDED(hr)) hr = mt->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
    if (SUCCEEDED(hr)) hr = mt->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    if (SUCCEEDED(hr)) hr = mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, TRUE);
    if (SUCCEEDED(hr)) hr = mt->SetUINT32(MF_MT_SAMPLE_SIZE, strideBytes);
    if (SUCCEEDED(hr)) hr = mt->SetUINT32(MF_MT_DEFAULT_STRIDE, width);
    if (SUCCEEDED(hr)) hr = MFSetAttributeSize(mt, MF_MT_FRAME_SIZE, width, height);
    if (SUCCEEDED(hr)) hr = MFSetAttributeRatio(mt, MF_MT_FRAME_RATE, kCovalVCamDefaultFpsNum, kCovalVCamDefaultFpsDen);
    if (SUCCEEDED(hr)) hr = MFSetAttributeRatio(mt, MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
    if (SUCCEEDED(hr)) { *ppType = mt; } else { mt->Release(); }
    return hr;
}

// --- CovalVirtualCamStream ---
CovalVirtualCamStream::CovalVirtualCamStream(CovalVirtualCamMediaSource* parent) : m_parent(parent) {
    InitializeCriticalSection(&m_cs);
    g_vcamRefCount.fetch_add(1);
}

CovalVirtualCamStream::~CovalVirtualCamStream() {
    EnterCriticalSection(&m_cs);
    ReleaseRingLocked();
    m_parent = nullptr;
    if (m_streamDesc) { m_streamDesc->Release(); m_streamDesc = nullptr; }
    if (m_eventQueue) { m_eventQueue->Release(); m_eventQueue = nullptr; }
    LeaveCriticalSection(&m_cs);
    DeleteCriticalSection(&m_cs);
    g_vcamRefCount.fetch_sub(1);
}

void CovalVirtualCamStream::DetachParent() {
    EnterCriticalSection(&m_cs);
    m_parent = nullptr;
    LeaveCriticalSection(&m_cs);
}

void CovalVirtualCamStream::ReleaseRingLocked() {
    if (m_ringView) { UnmapViewOfFile(m_ringView); m_ringView = nullptr; }
    if (m_ringMap) { CloseHandle(m_ringMap); m_ringMap = nullptr; }
    m_ringTotalBytes = 0;
}

HRESULT CovalVirtualCamStream::Initialize(uint32_t width, uint32_t height) {
    m_width = width;
    m_height = height;
    HRESULT hr = MFCreateEventQueue(&m_eventQueue);
    if (FAILED(hr)) return hr;
    IMFMediaType* mt = nullptr;
    hr = CreateNv12MediaType(width, height, &mt);
    if (FAILED(hr)) return hr;
    IMFMediaType* types[1] = {mt};
    hr = MFCreateStreamDescriptor(0, 1, types, &m_streamDesc);
    if (SUCCEEDED(hr)) {
        IMFMediaTypeHandler* handler = nullptr;
        if (SUCCEEDED(m_streamDesc->GetMediaTypeHandler(&handler))) {
            handler->SetCurrentMediaType(mt);
            handler->Release();
        }
    }
    mt->Release();
    return hr;
}

HRESULT CovalVirtualCamStream::AttachRing(HANDLE hMap, uint32_t width, uint32_t height) {
    if (!hMap) return E_INVALIDARG;
    const size_t slotBytes = (static_cast<size_t>(width) * height * 3u) / 2u;
    const size_t total = sizeof(CovalVCamRingHeader) + static_cast<size_t>(kCovalVCamSlotCount) * slotBytes;
    void* view = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, total);
    if (!view) return HRESULT_FROM_WIN32(GetLastError());
    EnterCriticalSection(&m_cs);
    ReleaseRingLocked();
    m_ringMap = hMap;
    m_ringView = view;
    m_ringTotalBytes = total;
    m_width = width;
    m_height = height;
    LeaveCriticalSection(&m_cs);
    return S_OK;
}

HRESULT CovalVirtualCamStream::Start(const PROPVARIANT* pvarStartPosition) {
    EnterCriticalSection(&m_cs);
    if (m_isShutdown) { LeaveCriticalSection(&m_cs); return MF_E_SHUTDOWN; }
    m_isActive = true;
    HRESULT hr = m_eventQueue->QueueEventParamVar(MEStreamStarted, GUID_NULL, S_OK, pvarStartPosition);
    LeaveCriticalSection(&m_cs);
    return hr;
}

HRESULT CovalVirtualCamStream::Stop() {
    EnterCriticalSection(&m_cs);
    if (m_isShutdown) { LeaveCriticalSection(&m_cs); return MF_E_SHUTDOWN; }
    m_isActive = false;
    HRESULT hr = m_eventQueue->QueueEventParamVar(MEStreamStopped, GUID_NULL, S_OK, nullptr);
    LeaveCriticalSection(&m_cs);
    return hr;
}

HRESULT CovalVirtualCamStream::Shutdown() {
    EnterCriticalSection(&m_cs);
    m_isShutdown = true;
    m_isActive = false;
    m_parent = nullptr;
    ReleaseRingLocked();
    if (m_eventQueue) m_eventQueue->Shutdown();
    LeaveCriticalSection(&m_cs);
    return S_OK;
}

STDMETHODIMP CovalVirtualCamStream::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == IID_IUnknown || riid == IID_IMFMediaEventGenerator || riid == IID_IMFMediaStream) {
        *ppv = static_cast<IMFMediaStream*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

STDMETHODIMP_(ULONG) CovalVirtualCamStream::AddRef() { return m_refCount.fetch_add(1) + 1; }
STDMETHODIMP_(ULONG) CovalVirtualCamStream::Release() {
    long r = m_refCount.fetch_sub(1) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP CovalVirtualCamStream::GetEvent(DWORD f, IMFMediaEvent** e) { return m_eventQueue ? m_eventQueue->GetEvent(f, e) : MF_E_SHUTDOWN; }
STDMETHODIMP CovalVirtualCamStream::BeginGetEvent(IMFAsyncCallback* c, IUnknown* s) { return m_eventQueue ? m_eventQueue->BeginGetEvent(c, s) : MF_E_SHUTDOWN; }
STDMETHODIMP CovalVirtualCamStream::EndGetEvent(IMFAsyncResult* r, IMFMediaEvent** e) { return m_eventQueue ? m_eventQueue->EndGetEvent(r, e) : MF_E_SHUTDOWN; }
STDMETHODIMP CovalVirtualCamStream::QueueEvent(MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT* v) { return m_eventQueue ? m_eventQueue->QueueEventParamVar(m, g, hr, v) : MF_E_SHUTDOWN; }

STDMETHODIMP CovalVirtualCamStream::GetMediaSource(IMFMediaSource** ppMediaSource) {
    if (!ppMediaSource) return E_POINTER;
    *ppMediaSource = nullptr;
    EnterCriticalSection(&m_cs);
    if (m_isShutdown || !m_parent) { LeaveCriticalSection(&m_cs); return MF_E_SHUTDOWN; }
    *ppMediaSource = static_cast<IMFMediaSource*>(m_parent);
    (*ppMediaSource)->AddRef();
    LeaveCriticalSection(&m_cs);
    return S_OK;
}

STDMETHODIMP CovalVirtualCamStream::GetStreamDescriptor(IMFStreamDescriptor** ppStreamDescriptor) {
    if (!ppStreamDescriptor) return E_POINTER;
    if (!m_streamDesc) return MF_E_SHUTDOWN;
    *ppStreamDescriptor = m_streamDesc;
    (*ppStreamDescriptor)->AddRef();
    return S_OK;
}

HRESULT CovalVirtualCamStream::FillNv12Frame(BYTE* dst, uint32_t strideBytes) {
    if (m_ringView && m_ringTotalBytes >= sizeof(CovalVCamRingHeader)) {
        const auto* sharedHdr = reinterpret_cast<const volatile CovalVCamRingHeader*>(m_ringView);
        for (int attempt = 0; attempt < 2; ++attempt) {
            const int64_t seqBefore = sharedHdr->writeSequence;
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint32_t magic = sharedHdr->magic;
            const uint32_t version = sharedHdr->version;
            const uint32_t slotCount = sharedHdr->slotCount;
            const uint32_t slotStride = sharedHdr->slotStrideBytes;
            const uint32_t activeSlot = sharedHdr->activeSlotIndex;
            const uint32_t flags = sharedHdr->flags;
            if (magic != kCovalVCamMagic || version != kCovalVCamVersion ||
                slotCount != kCovalVCamSlotCount || activeSlot >= kCovalVCamSlotCount ||
                slotStride != strideBytes || (flags & kCovalVCamFlagStopped) != 0 || seqBefore <= 0) {
                break;
            }
            const size_t offset = sizeof(CovalVCamRingHeader) + static_cast<size_t>(activeSlot) * static_cast<size_t>(strideBytes);
            if (offset > m_ringTotalBytes || static_cast<size_t>(strideBytes) > m_ringTotalBytes - offset) {
                break;
            }
            const auto* src = reinterpret_cast<const BYTE*>(m_ringView) + offset;
            std::memcpy(dst, src, strideBytes);
            std::atomic_thread_fence(std::memory_order_acquire);
            if (sharedHdr->writeSequence == seqBefore) {
                return S_OK;
            }
        }
    }
    const uint32_t yBytes = m_width * m_height;
    std::memset(dst, 16, yBytes);
    std::memset(dst + yBytes, 128, strideBytes - yBytes);
    return S_OK;
}

STDMETHODIMP CovalVirtualCamStream::RequestSample(IUnknown* pToken) {
    EnterCriticalSection(&m_cs);
    if (m_isShutdown) { LeaveCriticalSection(&m_cs); return MF_E_SHUTDOWN; }
    if (!m_isActive) { LeaveCriticalSection(&m_cs); return MF_E_INVALIDREQUEST; }

    const uint32_t strideBytes = (m_width * m_height * 3u) / 2u;
    IMFMediaBuffer* buf = nullptr;
    IMFSample* sample = nullptr;
    HRESULT hr = MFCreateMemoryBuffer(strideBytes, &buf);
    if (SUCCEEDED(hr)) {
        BYTE* ptr = nullptr;
        if (SUCCEEDED(hr = buf->Lock(&ptr, nullptr, nullptr))) {
            FillNv12Frame(ptr, strideBytes);
            buf->Unlock();
            buf->SetCurrentLength(strideBytes);
        }
    }
    if (SUCCEEDED(hr)) hr = MFCreateSample(&sample);
    if (SUCCEEDED(hr)) {
        sample->AddBuffer(buf);
        const LONGLONG dur = 10'000'000LL * kCovalVCamDefaultFpsDen / kCovalVCamDefaultFpsNum;
        sample->SetSampleTime(dur * m_frameIndex++);
        sample->SetSampleDuration(dur);
        if (pToken) sample->SetUnknown(MFSampleExtension_Token, pToken);
        hr = m_eventQueue->QueueEventParamUnk(MEMediaSample, GUID_NULL, S_OK, sample);
    }
    if (sample) sample->Release();
    if (buf) buf->Release();
    LeaveCriticalSection(&m_cs);
    return hr;
}

// --- CovalVirtualCamMediaSource ---
CovalVirtualCamMediaSource::CovalVirtualCamMediaSource() {
    InitializeCriticalSection(&m_cs);
    g_vcamRefCount.fetch_add(1);
}

CovalVirtualCamMediaSource::~CovalVirtualCamMediaSource() {
    Shutdown();
    if (m_stream) { m_stream->DetachParent(); m_stream->Release(); m_stream = nullptr; }
    if (m_presDesc) { m_presDesc->Release(); m_presDesc = nullptr; }
    if (m_sourceAttributes) { m_sourceAttributes->Release(); m_sourceAttributes = nullptr; }
    if (m_eventQueue) { m_eventQueue->Release(); m_eventQueue = nullptr; }
    DeleteCriticalSection(&m_cs);
    g_vcamRefCount.fetch_sub(1);
}

HRESULT CovalVirtualCamMediaSource::Initialize() {
    HRESULT hr = MFCreateEventQueue(&m_eventQueue);
    if (SUCCEEDED(hr)) hr = MFCreateAttributes(&m_sourceAttributes, 4);
    if (FAILED(hr)) return hr;
    m_stream = new CovalVirtualCamStream(this);
    hr = m_stream->Initialize(kCovalVCamDefaultWidth, kCovalVCamDefaultHeight);
    if (FAILED(hr)) return hr;
    IMFStreamDescriptor* sd = nullptr;
    hr = m_stream->GetStreamDescriptor(&sd);
    if (FAILED(hr)) return hr;
    hr = MFCreatePresentationDescriptor(1, &sd, &m_presDesc);
    if (SUCCEEDED(hr)) m_presDesc->SelectStream(0);
    sd->Release();
    return hr;
}

void CovalVirtualCamMediaSource::TryAttachFrameServerRingLocked() {
    if (!m_sourceAttributes || !m_stream) return;
    wchar_t* symLink = nullptr;
    UINT32 len = 0;
    if (FAILED(m_sourceAttributes->GetAllocatedString(MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINK, &symLink, &len))) {
        return;
    }
    std::wstring nonce, userSid;
    if (ReadDeviceInterfaceStringProperty(symLink, DEVPKEY_Coval_SessionNonce, nonce) &&
        ReadDeviceInterfaceStringProperty(symLink, DEVPKEY_Coval_UserSid, userSid)) {
        HANDLE hMap = CreateSession0SharedRing(nonce, userSid, kCovalVCamDefaultWidth, kCovalVCamDefaultHeight);
        if (hMap && SUCCEEDED(m_stream->AttachRing(hMap, kCovalVCamDefaultWidth, kCovalVCamDefaultHeight))) {
            SignalAnonymousReadyPipe(nonce);
        } else if (hMap) {
            CloseHandle(hMap);
        }
    }
    CoTaskMemFree(symLink);
}

STDMETHODIMP CovalVirtualCamMediaSource::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == IID_IUnknown || riid == IID_IMFMediaEventGenerator || riid == IID_IMFMediaSource || riid == IID_IMFMediaSourceEx) {
        *ppv = static_cast<IMFMediaSourceEx*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

STDMETHODIMP_(ULONG) CovalVirtualCamMediaSource::AddRef() { return m_refCount.fetch_add(1) + 1; }
STDMETHODIMP_(ULONG) CovalVirtualCamMediaSource::Release() {
    long r = m_refCount.fetch_sub(1) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP CovalVirtualCamMediaSource::GetEvent(DWORD f, IMFMediaEvent** e) { return m_eventQueue ? m_eventQueue->GetEvent(f, e) : MF_E_SHUTDOWN; }
STDMETHODIMP CovalVirtualCamMediaSource::BeginGetEvent(IMFAsyncCallback* c, IUnknown* s) { return m_eventQueue ? m_eventQueue->BeginGetEvent(c, s) : MF_E_SHUTDOWN; }
STDMETHODIMP CovalVirtualCamMediaSource::EndGetEvent(IMFAsyncResult* r, IMFMediaEvent** e) { return m_eventQueue ? m_eventQueue->EndGetEvent(r, e) : MF_E_SHUTDOWN; }
STDMETHODIMP CovalVirtualCamMediaSource::QueueEvent(MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT* v) { return m_eventQueue ? m_eventQueue->QueueEventParamVar(m, g, hr, v) : MF_E_SHUTDOWN; }
STDMETHODIMP CovalVirtualCamMediaSource::GetCharacteristics(DWORD* pdw) { if (!pdw) return E_POINTER; *pdw = MFMEDIASOURCE_IS_LIVE; return S_OK; }

STDMETHODIMP CovalVirtualCamMediaSource::CreatePresentationDescriptor(IMFPresentationDescriptor** pp) {
    if (!pp) return E_POINTER;
    return m_presDesc ? m_presDesc->Clone(pp) : MF_E_SHUTDOWN;
}

STDMETHODIMP CovalVirtualCamMediaSource::Start(IMFPresentationDescriptor*, const GUID*, const PROPVARIANT* pvarStart) {
    EnterCriticalSection(&m_cs);
    if (m_isShutdown) { LeaveCriticalSection(&m_cs); return MF_E_SHUTDOWN; }
    if (!m_isStarted) TryAttachFrameServerRingLocked();
    m_isStarted = true;
    const MediaEventType streamEvt = m_streamAnnounced ? MEUpdatedStream : MENewStream;
    HRESULT hr = m_eventQueue->QueueEventParamUnk(streamEvt, GUID_NULL, S_OK, m_stream);
    if (SUCCEEDED(hr)) {
        m_streamAnnounced = true;
        hr = m_stream->Start(pvarStart);
    }
    if (SUCCEEDED(hr)) hr = m_eventQueue->QueueEventParamVar(MESourceStarted, GUID_NULL, S_OK, pvarStart);
    LeaveCriticalSection(&m_cs);
    return hr;
}

STDMETHODIMP CovalVirtualCamMediaSource::Stop() {
    EnterCriticalSection(&m_cs);
    if (m_isShutdown) { LeaveCriticalSection(&m_cs); return MF_E_SHUTDOWN; }
    m_isStarted = false;
    HRESULT hr = m_stream ? m_stream->Stop() : S_OK;
    if (SUCCEEDED(hr)) hr = m_eventQueue->QueueEventParamVar(MESourceStopped, GUID_NULL, S_OK, nullptr);
    LeaveCriticalSection(&m_cs);
    return hr;
}

STDMETHODIMP CovalVirtualCamMediaSource::Pause() { return MF_E_INVALID_STATE_TRANSITION; }
STDMETHODIMP CovalVirtualCamMediaSource::Shutdown() {
    EnterCriticalSection(&m_cs);
    m_isShutdown = true;
    m_isStarted = false;
    if (m_stream) m_stream->Shutdown();
    if (m_eventQueue) m_eventQueue->Shutdown();
    LeaveCriticalSection(&m_cs);
    return S_OK;
}

STDMETHODIMP CovalVirtualCamMediaSource::GetSourceAttributes(IMFAttributes** pp) {
    if (!pp) return E_POINTER;
    if (!m_sourceAttributes) return MF_E_SHUTDOWN;
    *pp = m_sourceAttributes;
    (*pp)->AddRef();
    return S_OK;
}

STDMETHODIMP CovalVirtualCamMediaSource::GetStreamAttributes(DWORD id, IMFAttributes** pp) {
    if (!pp) return E_POINTER;
    if (id != 0 || !m_stream) return MF_E_INVALIDSTREAMNUMBER;
    IMFStreamDescriptor* sd = nullptr;
    HRESULT hr = m_stream->GetStreamDescriptor(&sd);
    if (SUCCEEDED(hr)) { hr = sd->QueryInterface(IID_PPV_ARGS(pp)); sd->Release(); }
    return hr;
}

STDMETHODIMP CovalVirtualCamMediaSource::SetD3DManager(IUnknown*) { return S_OK; }

// --- ClassFactory & DLL exports ---
CovalVirtualCamClassFactory::CovalVirtualCamClassFactory() { g_vcamRefCount.fetch_add(1); }
CovalVirtualCamClassFactory::~CovalVirtualCamClassFactory() { g_vcamRefCount.fetch_sub(1); }
STDMETHODIMP CovalVirtualCamClassFactory::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == IID_IUnknown || riid == IID_IClassFactory) { *ppv = static_cast<IClassFactory*>(this); AddRef(); return S_OK; }
    return E_NOINTERFACE;
}
STDMETHODIMP_(ULONG) CovalVirtualCamClassFactory::AddRef() { return m_refCount.fetch_add(1) + 1; }
STDMETHODIMP_(ULONG) CovalVirtualCamClassFactory::Release() { long r = m_refCount.fetch_sub(1) - 1; if (r == 0) delete this; return r; }
STDMETHODIMP CovalVirtualCamClassFactory::CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppvObject) {
    if (!ppvObject) return E_POINTER;
    *ppvObject = nullptr;
    if (pUnkOuter) return CLASS_E_NOAGGREGATION;
    auto* src = new CovalVirtualCamMediaSource();
    HRESULT hr = src->Initialize();
    if (SUCCEEDED(hr)) hr = src->QueryInterface(riid, ppvObject);
    src->Release();
    return hr;
}
STDMETHODIMP CovalVirtualCamClassFactory::LockServer(BOOL fLock) {
    if (fLock) g_vcamRefCount.fetch_add(1); else g_vcamRefCount.fetch_sub(1);
    return S_OK;
}

extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (rclsid != CLSID_CovalVirtualCameraMediaSource) return CLASS_E_CLASSNOTAVAILABLE;
    auto* factory = new CovalVirtualCamClassFactory();
    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}

extern "C" HRESULT STDAPICALLTYPE DllCanUnloadNow() { return g_vcamRefCount.load() == 0 ? S_OK : S_FALSE; }
extern "C" HRESULT STDAPICALLTYPE DllRegisterServer() { return RegisterVirtualCamComServer(g_hModule); }
extern "C" HRESULT STDAPICALLTYPE DllUnregisterServer() { return UnregisterVirtualCamComServer(); }

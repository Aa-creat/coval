#include <windows.h>
#include <winternl.h>
#include <shobjidl.h>
#include <thumbcache.h>
#include <propsys.h>
#include <cfapi.h>
#include <atomic>

// Coval.ShellExt.dll: Pure C++ /MT zero-CLR COM DLL registered exclusively under
// HKLM\...\SyncRootManager\<SyncRootId>\ThumbnailProvider.
// STRICT INVARIANT: Implements ONLY IInitializeWithItem + IThumbnailProvider.
// Explicitly rejects IInitializeWithStream (E_NOINTERFACE) to prevent cldflt.sys full-file hydration.

static std::atomic<long> g_moduleRefCount{0};

// {7D814F10-5B6A-4E81-9F1E-32A90C7A1001}
static const CLSID CLSID_CovalSyncRootThumbnailProvider =
    {0x7d814f10, 0x5b6a, 0x4e81, {0x9f, 0x1e, 0x32, 0xa9, 0x0c, 0x7a, 0x10, 0x01}};

class CovalThumbnailProvider final : public IInitializeWithItem, public IThumbnailProvider {
public:
    CovalThumbnailProvider() { ++g_moduleRefCount; }
    ~CovalThumbnailProvider() {
        if (m_item) m_item->Release();
        --g_moduleRefCount;
    }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == __uuidof(IThumbnailProvider)) {
            *ppv = static_cast<IThumbnailProvider*>(this);
        } else if (riid == __uuidof(IInitializeWithItem)) {
            *ppv = static_cast<IInitializeWithItem*>(this);
        } else {
            // IInitializeWithStream is strictly forbidden to prevent 5 GB hydration storms.
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return ++m_refCount; }
    IFACEMETHODIMP_(ULONG) Release() override {
        ULONG refs = --m_refCount;
        if (refs == 0) delete this;
        return refs;
    }

    IFACEMETHODIMP Initialize(IShellItem* psi, DWORD /*grfMode*/) override {
        if (!psi) return E_INVALIDARG;
        if (m_item) return HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED);
        m_item = psi;
        m_item->AddRef();
        return S_OK;
    }

    IFACEMETHODIMP GetThumbnail(UINT /*cx*/, HBITMAP* phbmp, WTS_ALPHATYPE* pdwAlpha) override {
        if (!phbmp || !pdwAlpha) return E_POINTER;
        *phbmp = nullptr;
        *pdwAlpha = WTSAT_UNKNOWN;
        if (!m_item) return E_UNEXPECTED;
        // Phase 2 wires CfGetPlaceholderInfo(FileIdentity) -> NamedPipe HIGH-priority 15 KB thumbnail fetch.
        return WTS_E_FAILEDEXTRACTION;
    }

private:
    std::atomic<ULONG> m_refCount{1};
    IShellItem* m_item{nullptr};
};

class CovalShellClassFactory final : public IClassFactory {
public:
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return 2; }
    IFACEMETHODIMP_(ULONG) Release() override { return 1; }
    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* inst = new (std::nothrow) CovalThumbnailProvider();
        if (!inst) return E_OUTOFMEMORY;
        HRESULT hr = inst->QueryInterface(riid, ppv);
        inst->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL fLock) override {
        if (fLock) ++g_moduleRefCount; else --g_moduleRefCount;
        return S_OK;
    }
};

static CovalShellClassFactory g_classFactory;

extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (rclsid == CLSID_CovalSyncRootThumbnailProvider) {
        return g_classFactory.QueryInterface(riid, ppv);
    }
    if (ppv) *ppv = nullptr;
    return CLASS_E_CLASSNOTAVAILABLE;
}

extern "C" HRESULT STDAPICALLTYPE DllCanUnloadNow() {
    return g_moduleRefCount.load() == 0 ? S_OK : S_FALSE;
}

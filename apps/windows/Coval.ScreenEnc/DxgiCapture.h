#pragma once

#include <windows.h>
#include <d3d11_4.h>
#include <dxgi1_2.h>
#include <mfapi.h>
#include <mfobjects.h>
#include <wrl/client.h>
#include <cstdint>
#include <vector>

class DxgiDesktopCapture {
public:
    static constexpr int kNv12PoolSize = 3;

    bool Init(int* outSrcW, int* outSrcH);
    bool ConfigureOutput(int outW, int outH);

    // Captures latest desktop frame into GPU NV12 ring buffer.
    // Returns true if a valid NV12 texture is ready (including cached last frame on WAIT_TIMEOUT).
    // Returns false if duplication is unavailable (e.g. UAC/access lost), allowing GDI fallback.
    bool CaptureToNv12(Microsoft::WRL::ComPtr<ID3D11Texture2D>& outNv12Tex);

    // Maps the specified NV12 GPU texture to CPU memory (for software/non-D3D11 MFT fallback).
    bool CopyNv12ToCpu(ID3D11Texture2D* nv12Tex, std::vector<uint8_t>& outNv12);

    IMFDXGIDeviceManager* DeviceManager() const { return _dxgiMgr.Get(); }
    bool IsReady() const { return _device != nullptr && _videoDevice != nullptr; }
    int SrcWidth() const { return _srcW; }
    int SrcHeight() const { return _srcH; }

    void Reset();

private:
    bool CreateDuplication();
    bool EnsureDesktopTexture(int w, int h, DXGI_FORMAT fmt);
    bool EnsureVideoProcessor();
    void ReleaseOutputResources();

    Microsoft::WRL::ComPtr<ID3D11Device> _device;
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> _context;
    Microsoft::WRL::ComPtr<ID3D11VideoDevice> _videoDevice;
    Microsoft::WRL::ComPtr<ID3D11VideoContext> _videoContext;
    Microsoft::WRL::ComPtr<IMFDXGIDeviceManager> _dxgiMgr;
    UINT _resetToken = 0;

    Microsoft::WRL::ComPtr<IDXGIOutput1> _output1;
    Microsoft::WRL::ComPtr<IDXGIOutputDuplication> _dupl;

    Microsoft::WRL::ComPtr<ID3D11Texture2D> _desktopTex;
    Microsoft::WRL::ComPtr<ID3D11VideoProcessorInputView> _inputView;
    DXGI_FORMAT _desktopFmt = DXGI_FORMAT_B8G8R8A8_UNORM;
    bool _hasDesktopFrame = false;

    Microsoft::WRL::ComPtr<ID3D11VideoProcessorEnumerator> _vpEnum;
    Microsoft::WRL::ComPtr<ID3D11VideoProcessor> _vp;

    Microsoft::WRL::ComPtr<ID3D11Texture2D> _nv12Pool[kNv12PoolSize];
    Microsoft::WRL::ComPtr<ID3D11VideoProcessorOutputView> _nv12Views[kNv12PoolSize];
    Microsoft::WRL::ComPtr<ID3D11Texture2D> _nv12Staging;
    int _poolIdx = 0;

    int _srcW = 0;
    int _srcH = 0;
    int _outW = 0;
    int _outH = 0;
    uint64_t _lastReinitMs = 0;
};

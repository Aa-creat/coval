#include "DxgiCapture.h"
#include <algorithm>
#include <cstring>

using Microsoft::WRL::ComPtr;

bool DxgiDesktopCapture::Init(int* outSrcW, int* outSrcH) {
    Reset();

    UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
    D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    D3D_FEATURE_LEVEL achieved = D3D_FEATURE_LEVEL_11_0;

    HRESULT hr = D3D11CreateDevice(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags,
        levels, static_cast<UINT>(std::size(levels)), D3D11_SDK_VERSION,
        &_device, &achieved, &_context);
    if (FAILED(hr) || !_device || !_context) {
        Reset();
        return false;
    }

    ComPtr<ID3D11Multithread> mt;
    if (SUCCEEDED(_device.As(&mt)) && mt) {
        mt->SetMultithreadProtected(TRUE);
    }

    if (FAILED(_device.As(&_videoDevice)) || FAILED(_context.As(&_videoContext))) {
        Reset();
        return false;
    }

    if (SUCCEEDED(MFCreateDXGIDeviceManager(&_resetToken, &_dxgiMgr)) && _dxgiMgr) {
        if (FAILED(_dxgiMgr->ResetDevice(_device.Get(), _resetToken))) {
            _dxgiMgr.Reset();
        }
    }

    ComPtr<IDXGIDevice> dxgiDev;
    ComPtr<IDXGIAdapter> adapter;
    if (FAILED(_device.As(&dxgiDev)) || FAILED(dxgiDev->GetAdapter(&adapter))) {
        Reset();
        return false;
    }

    // Prefer the Windows primary monitor so capture matches MOUSEEVENTF_ABSOLUTE primary-monitor input coordinates.
    ComPtr<IDXGIOutput> selectedOutput;
    ComPtr<IDXGIOutput> fallbackOutput;
    for (UINT idx = 0;; ++idx) {
        ComPtr<IDXGIOutput> candidate;
        if (FAILED(adapter->EnumOutputs(idx, &candidate)) || !candidate) break;
        if (!fallbackOutput) fallbackOutput = candidate;
        DXGI_OUTPUT_DESC od{};
        if (SUCCEEDED(candidate->GetDesc(&od))) {
            MONITORINFO mi{};
            mi.cbSize = sizeof(mi);
            if (od.Monitor && GetMonitorInfoW(od.Monitor, &mi) && (mi.dwFlags & MONITORINFOF_PRIMARY)) {
                selectedOutput = candidate;
                break;
            }
            if (!selectedOutput && od.DesktopCoordinates.left == 0 && od.DesktopCoordinates.top == 0) {
                selectedOutput = candidate;
            }
        }
    }
    if (!selectedOutput) selectedOutput = fallbackOutput;
    if (!selectedOutput || FAILED(selectedOutput.As(&_output1))) {
        Reset();
        return false;
    }

    if (!CreateDuplication()) {
        Reset();
        return false;
    }

    if (outSrcW) *outSrcW = _srcW;
    if (outSrcH) *outSrcH = _srcH;
    return true;
}

bool DxgiDesktopCapture::CreateDuplication() {
    _dupl.Reset();
    _hasDesktopFrame = false;
    if (!_output1 || !_device) return false;

    HRESULT hr = _output1->DuplicateOutput(_device.Get(), &_dupl);
    if (FAILED(hr) || !_dupl) return false;

    DXGI_OUTDUPL_DESC desc{};
    _dupl->GetDesc(&desc);
    int w = static_cast<int>(desc.ModeDesc.Width);
    int h = static_cast<int>(desc.ModeDesc.Height);
    if (w < 320 || h < 320) {
        DXGI_OUTPUT_DESC od{};
        if (SUCCEEDED(_output1->GetDesc(&od))) {
            w = std::max(320, static_cast<int>(od.DesktopCoordinates.right - od.DesktopCoordinates.left));
            h = std::max(320, static_cast<int>(od.DesktopCoordinates.bottom - od.DesktopCoordinates.top));
        }
    }

    DXGI_FORMAT fmt = desc.ModeDesc.Format;
    if (fmt == DXGI_FORMAT_UNKNOWN) fmt = DXGI_FORMAT_B8G8R8A8_UNORM;

    bool dimsChanged = (w != _srcW || h != _srcH || fmt != _desktopFmt);
    _srcW = w;
    _srcH = h;
    _desktopFmt = fmt;

    if ((dimsChanged || !_desktopTex) && !EnsureDesktopTexture(_srcW, _srcH, _desktopFmt)) return false;
    if ((dimsChanged || !_inputView) && _outW > 0 && _outH > 0) {
        EnsureVideoProcessor();
    }
    return true;
}

bool DxgiDesktopCapture::EnsureDesktopTexture(int w, int h, DXGI_FORMAT fmt) {
    _inputView.Reset();
    _desktopTex.Reset();

    D3D11_TEXTURE2D_DESC td{};
    td.Width = static_cast<UINT>(w);
    td.Height = static_cast<UINT>(h);
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = fmt;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;

    return SUCCEEDED(_device->CreateTexture2D(&td, nullptr, &_desktopTex));
}

void DxgiDesktopCapture::ReleaseOutputResources() {
    _inputView.Reset();
    _vp.Reset();
    _vpEnum.Reset();
    for (int i = 0; i < kNv12PoolSize; ++i) {
        _nv12Views[i].Reset();
        _nv12Pool[i].Reset();
    }
    _nv12Staging.Reset();
    _poolIdx = 0;
}

bool DxgiDesktopCapture::EnsureVideoProcessor() {
    if (!_videoDevice || !_desktopTex || _srcW <= 0 || _srcH <= 0 || _outW <= 0 || _outH <= 0) {
        return false;
    }
    _inputView.Reset();
    _vp.Reset();
    _vpEnum.Reset();
    for (int i = 0; i < kNv12PoolSize; ++i) _nv12Views[i].Reset();

    D3D11_VIDEO_PROCESSOR_CONTENT_DESC cd{};
    cd.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    cd.InputWidth = static_cast<UINT>(_srcW);
    cd.InputHeight = static_cast<UINT>(_srcH);
    cd.OutputWidth = static_cast<UINT>(_outW);
    cd.OutputHeight = static_cast<UINT>(_outH);
    cd.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;

    if (FAILED(_videoDevice->CreateVideoProcessorEnumerator(&cd, &_vpEnum)) || !_vpEnum) return false;
    if (FAILED(_videoDevice->CreateVideoProcessor(_vpEnum.Get(), 0, &_vp)) || !_vp) return false;

    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC ivd{};
    ivd.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
    ivd.Texture2D.MipSlice = 0;
    if (FAILED(_videoDevice->CreateVideoProcessorInputView(_desktopTex.Get(), _vpEnum.Get(), &ivd, &_inputView))) {
        return false;
    }

    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC ovd{};
    ovd.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
    ovd.Texture2D.MipSlice = 0;
    for (int i = 0; i < kNv12PoolSize; ++i) {
        if (!_nv12Pool[i]) return false;
        if (FAILED(_videoDevice->CreateVideoProcessorOutputView(_nv12Pool[i].Get(), _vpEnum.Get(), &ovd, &_nv12Views[i]))) {
            return false;
        }
    }
    return true;
}

bool DxgiDesktopCapture::ConfigureOutput(int outW, int outH) {
    if (!_device || !_videoDevice || outW <= 0 || outH <= 0) return false;
    ReleaseOutputResources();
    _outW = outW;
    _outH = outH;

    D3D11_TEXTURE2D_DESC td{};
    td.Width = static_cast<UINT>(outW);
    td.Height = static_cast<UINT>(outH);
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = DXGI_FORMAT_NV12;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;

    for (int i = 0; i < kNv12PoolSize; ++i) {
        if (FAILED(_device->CreateTexture2D(&td, nullptr, &_nv12Pool[i]))) {
            ReleaseOutputResources();
            return false;
        }
    }

    if (!EnsureVideoProcessor()) {
        ReleaseOutputResources();
        return false;
    }
    return true;
}

bool DxgiDesktopCapture::CaptureToNv12(ComPtr<ID3D11Texture2D>& outNv12Tex) {
    if (!_device || !_context || !_videoContext || !_vp) return false;

    if (!_dupl) {
        uint64_t now = GetTickCount64();
        if (now - _lastReinitMs < 400) return false;
        _lastReinitMs = now;
        if (!CreateDuplication()) return false;
    }

    DXGI_OUTDUPL_FRAME_INFO frameInfo{};
    ComPtr<IDXGIResource> res;
    HRESULT hr = _dupl->AcquireNextFrame(4, &frameInfo, &res);
    if (hr == DXGI_ERROR_ACCESS_LOST || hr == DXGI_ERROR_INVALID_CALL) {
        _dupl.Reset();
        _hasDesktopFrame = false;
        _lastReinitMs = GetTickCount64();
        if (!CreateDuplication()) return false;
        hr = _dupl->AcquireNextFrame(16, &frameInfo, &res);
    }

    if (SUCCEEDED(hr) && res) {
        ComPtr<ID3D11Texture2D> acquired;
        if (SUCCEEDED(res.As(&acquired)) && acquired) {
            D3D11_TEXTURE2D_DESC ad{};
            acquired->GetDesc(&ad);
            if (static_cast<int>(ad.Width) != _srcW || static_cast<int>(ad.Height) != _srcH || ad.Format != _desktopFmt) {
                _srcW = static_cast<int>(ad.Width);
                _srcH = static_cast<int>(ad.Height);
                _desktopFmt = ad.Format;
                if (EnsureDesktopTexture(_srcW, _srcH, _desktopFmt)) {
                    EnsureVideoProcessor();
                }
            }
            if (_desktopTex) {
                _context->CopyResource(_desktopTex.Get(), acquired.Get());
                _hasDesktopFrame = true;
            }
        }
        _dupl->ReleaseFrame();
    } else if (hr != DXGI_ERROR_WAIT_TIMEOUT) {
        return false;
    }

    if (!_hasDesktopFrame || !_inputView) return false;

    int idx = _poolIdx;
    _poolIdx = (_poolIdx + 1) % kNv12PoolSize;
    if (!_nv12Views[idx] || !_nv12Pool[idx]) return false;

    RECT srcRect{ 0, 0, _srcW, _srcH };
    RECT dstRect{ 0, 0, _outW, _outH };
    _videoContext->VideoProcessorSetStreamSourceRect(_vp.Get(), 0, TRUE, &srcRect);
    _videoContext->VideoProcessorSetStreamDestRect(_vp.Get(), 0, TRUE, &dstRect);
    _videoContext->VideoProcessorSetOutputTargetRect(_vp.Get(), TRUE, &dstRect);

    D3D11_VIDEO_PROCESSOR_STREAM stream{};
    stream.Enable = TRUE;
    stream.pInputSurface = _inputView.Get();

    hr = _videoContext->VideoProcessorBlt(_vp.Get(), _nv12Views[idx].Get(), 0, 1, &stream);
    if (FAILED(hr)) return false;
    _context->Flush();

    outNv12Tex = _nv12Pool[idx];
    return true;
}

bool DxgiDesktopCapture::CopyNv12ToCpu(ID3D11Texture2D* nv12Tex, std::vector<uint8_t>& outNv12) {
    if (!_device || !_context || !nv12Tex || _outW <= 0 || _outH <= 0) return false;

    if (!_nv12Staging) {
        D3D11_TEXTURE2D_DESC sd{};
        sd.Width = static_cast<UINT>(_outW);
        sd.Height = static_cast<UINT>(_outH);
        sd.MipLevels = 1;
        sd.ArraySize = 1;
        sd.Format = DXGI_FORMAT_NV12;
        sd.SampleDesc.Count = 1;
        sd.Usage = D3D11_USAGE_STAGING;
        sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        if (FAILED(_device->CreateTexture2D(&sd, nullptr, &_nv12Staging))) return false;
    }

    _context->CopyResource(_nv12Staging.Get(), nv12Tex);
    D3D11_MAPPED_SUBRESOURCE mapped{};
    if (FAILED(_context->Map(_nv12Staging.Get(), 0, D3D11_MAP_READ, 0, &mapped))) return false;

    size_t needed = static_cast<size_t>(_outW) * _outH * 3 / 2;
    if (outNv12.size() != needed) outNv12.resize(needed);

    const uint8_t* src = static_cast<const uint8_t*>(mapped.pData);
    uint8_t* dst = outNv12.data();
    for (int y = 0; y < _outH; ++y) {
        std::memcpy(dst + static_cast<size_t>(y) * _outW, src + static_cast<size_t>(y) * mapped.RowPitch, _outW);
    }
    const uint8_t* srcUv = src + static_cast<size_t>(_outH) * mapped.RowPitch;
    uint8_t* dstUv = dst + static_cast<size_t>(_outW) * _outH;
    int uvH = _outH / 2;
    for (int y = 0; y < uvH; ++y) {
        std::memcpy(dstUv + static_cast<size_t>(y) * _outW, srcUv + static_cast<size_t>(y) * mapped.RowPitch, _outW);
    }

    _context->Unmap(_nv12Staging.Get(), 0);
    return true;
}

void DxgiDesktopCapture::Reset() {
    ReleaseOutputResources();
    _desktopTex.Reset();
    _dupl.Reset();
    _output1.Reset();
    _dxgiMgr.Reset();
    _videoContext.Reset();
    _videoDevice.Reset();
    _context.Reset();
    _device.Reset();
    _hasDesktopFrame = false;
    _srcW = 0;
    _srcH = 0;
    _outW = 0;
    _outH = 0;
}

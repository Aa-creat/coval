#include "DxgiCapture.h"
#include "GdiFallback.h"
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <codecapi.h>
#include <wmcodecdsp.h>
#include <wrl/client.h>
#include <cstdint>
#include <cstring>
#include <vector>
#include <algorithm>
#include <mutex>

using Microsoft::WRL::ComPtr;

namespace {

// Ensures COM initialization and teardown always pair on the exact same OS thread.
struct ScopedComInit {
    bool init = false;
    ScopedComInit() { init = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)); }
    ~ScopedComInit() { if (init) CoUninitialize(); }
};

struct ScreenEncoderCtx {
    std::mutex mtx;
    int srcW = 0;
    int srcH = 0;
    int outW = 0;
    int outH = 0;
    int fps = 60;
    int bitrateBps = 8000000;
    bool isHevc = false;
    bool isAv1 = false;
    int64_t frameIndex = 0;
    bool mfStarted = false;

    DxgiDesktopCapture dxgi;
    GdiDesktopFallback gdi;
    bool useDxgi = false;
    bool mftUsesD3d = false;
    std::vector<uint8_t> nv12;

    ComPtr<IMFTransform> encoder;
    ComPtr<ICodecAPI> codecApi;
};

static int AlignEven(int v) {
    if (v < 320) v = 320;
    return v & ~1;
}

static bool HasAnnexBKeyOrCsd(const uint8_t* data, size_t len, bool isHevc, bool* outIsCsd) {
    bool isKey = false;
    bool isCsd = false;
    for (size_t i = 0; i + 4 < len; ++i) {
        if (data[i] == 0 && data[i + 1] == 0) {
            size_t nalStart = 0;
            if (data[i + 2] == 1) nalStart = i + 3;
            else if (data[i + 2] == 0 && data[i + 3] == 1) nalStart = i + 4;
            if (nalStart > 0 && nalStart < len) {
                if (isHevc) {
                    uint8_t nalType = (data[nalStart] >> 1) & 0x3F;
                    if (nalType >= 19 && nalType <= 21) isKey = true;
                    if (nalType >= 32 && nalType <= 34) isCsd = true;
                } else {
                    uint8_t nalType = data[nalStart] & 0x1F;
                    if (nalType == 5) isKey = true;
                    if (nalType == 7 || nalType == 8) isCsd = true;
                }
                i = nalStart;
            }
        }
    }
    if (outIsCsd) *outIsCsd = isCsd && !isKey;
    return isKey || isCsd;
}

static bool TryConfigureMft(
    ComPtr<IMFTransform>& enc, ComPtr<ICodecAPI>& api,
    const GUID& subtype, int outW, int outH, int fps, int bitrateBps)
{
    if (SUCCEEDED(enc.As(&api)) && api) {
        VARIANT vLowLat{}; vLowLat.vt = VT_BOOL; vLowLat.boolVal = VARIANT_TRUE;
        api->SetValue(&CODECAPI_AVEncCommonLowLatency, &vLowLat);
        VARIANT vZeroB{}; vZeroB.vt = VT_UI4; vZeroB.ulVal = 0;
        api->SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &vZeroB);
        VARIANT vSpeed{}; vSpeed.vt = VT_UI4; vSpeed.ulVal = 0;
        api->SetValue(&CODECAPI_AVEncCommonQualityVsSpeed, &vSpeed);
        VARIANT vRate{}; vRate.vt = VT_UI4; vRate.ulVal = eAVEncCommonRateControlMode_CBR;
        api->SetValue(&CODECAPI_AVEncCommonRateControlMode, &vRate);
        VARIANT vGop{}; vGop.vt = VT_UI4; vGop.ulVal = static_cast<ULONG>(fps);
        api->SetValue(&CODECAPI_AVEncMPVGOPSize, &vGop);
        VARIANT vBr{}; vBr.vt = VT_UI4; vBr.ulVal = static_cast<ULONG>(bitrateBps);
        api->SetValue(&CODECAPI_AVEncCommonMeanBitRate, &vBr);
    }

    ComPtr<IMFMediaType> outType;
    if (FAILED(MFCreateMediaType(&outType))) return false;
    outType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    outType->SetGUID(MF_MT_SUBTYPE, subtype);
    outType->SetUINT32(MF_MT_AVG_BITRATE, static_cast<UINT32>(bitrateBps));
    outType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    if (subtype == MFVideoFormat_H264) {
        outType->SetUINT32(MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base);
    }
    MFSetAttributeSize(outType.Get(), MF_MT_FRAME_SIZE, outW, outH);
    MFSetAttributeRatio(outType.Get(), MF_MT_FRAME_RATE, fps, 1);
    MFSetAttributeRatio(outType.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
    if (FAILED(enc->SetOutputType(0, outType.Get(), 0))) return false;

    ComPtr<IMFMediaType> inType;
    if (FAILED(MFCreateMediaType(&inType))) return false;
    inType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    inType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
    inType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    MFSetAttributeSize(inType.Get(), MF_MT_FRAME_SIZE, outW, outH);
    MFSetAttributeRatio(inType.Get(), MF_MT_FRAME_RATE, fps, 1);
    MFSetAttributeRatio(inType.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
    if (FAILED(enc->SetInputType(0, inType.Get(), 0))) return false;

    enc->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    enc->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
    return true;
}

static bool TryCreateHardwareMft(ScreenEncoderCtx* ctx, const GUID& subtype) {
    MFT_REGISTER_TYPE_INFO outInfo{ MFMediaType_Video, subtype };
    IMFActivate** activates = nullptr;
    UINT32 count = 0;
    if (FAILED(MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER, nullptr, &outInfo, &activates, &count)) || count == 0) {
        return false;
    }
    bool ok = false;
    for (UINT32 i = 0; i < count; ++i) {
        if (!ok) {
            ComPtr<IMFTransform> cand;
            ComPtr<ICodecAPI> api;
            if (SUCCEEDED(activates[i]->ActivateObject(IID_PPV_ARGS(&cand)))) {
                ComPtr<IMFAttributes> attrs;
                if (SUCCEEDED(cand->GetAttributes(&attrs)) && attrs) {
                    attrs->SetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, TRUE);
                }
                bool usesD3d = false;
                if (ctx->useDxgi && ctx->dxgi.DeviceManager()) {
                    usesD3d = SUCCEEDED(cand->ProcessMessage(
                        MFT_MESSAGE_SET_D3D_MANAGER,
                        reinterpret_cast<ULONG_PTR>(ctx->dxgi.DeviceManager())));
                }
                bool cfgOk = TryConfigureMft(cand, api, subtype, ctx->outW, ctx->outH, ctx->fps, ctx->bitrateBps);
                if (!cfgOk && usesD3d) {
                    // Retry without D3D manager if the vendor MFT rejects D3D11 NV12 negotiation.
                    cand->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, 0);
                    usesD3d = false;
                    api.Reset();
                    cfgOk = TryConfigureMft(cand, api, subtype, ctx->outW, ctx->outH, ctx->fps, ctx->bitrateBps);
                }
                ok = cfgOk;
                if (ok) {
                    ctx->encoder = cand;
                    ctx->codecApi = api;
                    ctx->isAv1 = (subtype == MFVideoFormat_AV1);
                    ctx->isHevc = (subtype == MFVideoFormat_HEVC);
                    ctx->mftUsesD3d = usesD3d;
                }
            }
        }
        activates[i]->Release();
    }
    CoTaskMemFree(activates);
    return ok;
}

static bool InitEncoderLocked(ScreenEncoderCtx* ctx, int maxLongEdge, int bitrateBps) {
    if (ctx->encoder) {
        ctx->encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        ctx->encoder->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
    }
    ctx->codecApi.Reset();
    ctx->encoder.Reset();
    ctx->mftUsesD3d = false;

    int targetW = ctx->srcW;
    int targetH = ctx->srcH;
    int longSide = std::max(targetW, targetH);
    if (maxLongEdge > 0 && longSide > maxLongEdge) {
        double scale = static_cast<double>(maxLongEdge) / static_cast<double>(longSide);
        targetW = static_cast<int>(targetW * scale);
        targetH = static_cast<int>(targetH * scale);
    }
    ctx->outW = AlignEven(targetW);
    ctx->outH = AlignEven(targetH);
    ctx->bitrateBps = std::clamp(bitrateBps, 1500000, 50000000);
    ctx->nv12.resize(static_cast<size_t>(ctx->outW) * ctx->outH * 3 / 2);

    if (ctx->useDxgi && !ctx->dxgi.ConfigureOutput(ctx->outW, ctx->outH)) {
        ctx->useDxgi = false;
    }

    if (TryCreateHardwareMft(ctx, MFVideoFormat_AV1)) return true;
    if (TryCreateHardwareMft(ctx, MFVideoFormat_HEVC)) return true;
    if (TryCreateHardwareMft(ctx, MFVideoFormat_H264)) return true;

    ComPtr<IMFTransform> sw;
    ComPtr<ICodecAPI> api;
    if (SUCCEEDED(CoCreateInstance(CLSID_CMSH264EncoderMFT, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&sw))) &&
        TryConfigureMft(sw, api, MFVideoFormat_H264, ctx->outW, ctx->outH, ctx->fps, ctx->bitrateBps)) {
        ctx->encoder = sw;
        ctx->codecApi = api;
        ctx->isAv1 = false;
        ctx->isHevc = false;
        ctx->mftUsesD3d = false;
        return true;
    }
    return false;
}

static bool CreateCpuNv12Sample(const std::vector<uint8_t>& nv12, int64_t sampleTime, int64_t dur, ComPtr<IMFSample>& outSample) {
    ComPtr<IMFMediaBuffer> buf;
    DWORD nv12Bytes = static_cast<DWORD>(nv12.size());
    if (FAILED(MFCreateSample(&outSample)) || FAILED(MFCreateMemoryBuffer(nv12Bytes, &buf))) return false;
    BYTE* dst = nullptr;
    if (FAILED(buf->Lock(&dst, nullptr, nullptr)) || !dst) return false;
    std::memcpy(dst, nv12.data(), nv12Bytes);
    buf->Unlock();
    buf->SetCurrentLength(nv12Bytes);
    outSample->AddBuffer(buf.Get());
    outSample->SetSampleTime(sampleTime);
    outSample->SetSampleDuration(dur);
    return true;
}

static bool CreateDxgiSurfaceSample(ID3D11Texture2D* tex, int64_t sampleTime, int64_t dur, ComPtr<IMFSample>& outSample) {
    ComPtr<IMFMediaBuffer> buf;
    if (FAILED(MFCreateSample(&outSample)) ||
        FAILED(MFCreateDXGISurfaceBuffer(__uuidof(ID3D11Texture2D), tex, 0, FALSE, &buf))) {
        return false;
    }
    ComPtr<IMF2DBuffer> buf2d;
    DWORD len = 0;
    if (SUCCEEDED(buf.As(&buf2d)) && SUCCEEDED(buf2d->GetContiguousLength(&len))) {
        buf->SetCurrentLength(len);
    }
    outSample->AddBuffer(buf.Get());
    outSample->SetSampleTime(sampleTime);
    outSample->SetSampleDuration(dur);
    return true;
}

static void DestroyContext(ScreenEncoderCtx* ctx) {
    if (!ctx) return;
    if (ctx->encoder) {
        ctx->encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        ctx->encoder->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
    }
    ctx->codecApi.Reset();
    ctx->encoder.Reset();
    ctx->dxgi.Reset();
    ctx->gdi.Reset();
    if (ctx->mfStarted) MFShutdown();
    delete ctx;
}

} // namespace

extern "C" {

__declspec(dllexport) void* __cdecl coval_enc_create(
    int maxLongEdge, int fps, int bitrateBps, int* outWidth, int* outHeight, int* outCodecFlag)
{
    ScopedComInit com;
    auto* ctx = new ScreenEncoderCtx();
    if (FAILED(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET))) { DestroyContext(ctx); return nullptr; }
    ctx->mfStarted = true;

    int srcW = 0, srcH = 0;
    if (ctx->dxgi.Init(&srcW, &srcH)) {
        ctx->useDxgi = true;
    } else {
        HDC dc = GetDC(nullptr);
        if (dc) {
            srcW = GetDeviceCaps(dc, DESKTOPHORZRES);
            srcH = GetDeviceCaps(dc, DESKTOPVERTRES);
            ReleaseDC(nullptr, dc);
        }
        if (srcW <= 0 || srcH <= 0) {
            srcW = GetSystemMetrics(SM_CXSCREEN);
            srcH = GetSystemMetrics(SM_CYSCREEN);
        }
    }
    ctx->srcW = std::max(320, srcW);
    ctx->srcH = std::max(320, srcH);
    ctx->fps = std::clamp(fps, 15, 60);

    if (!InitEncoderLocked(ctx, maxLongEdge, bitrateBps)) { DestroyContext(ctx); return nullptr; }
    if (outWidth) *outWidth = ctx->outW;
    if (outHeight) *outHeight = ctx->outH;
    if (outCodecFlag) *outCodecFlag = ctx->isAv1 ? 0x20 : (ctx->isHevc ? 0x10 : 0x00);
    return ctx;
}

__declspec(dllexport) int __cdecl coval_enc_reconfigure(
    void* handle, int maxLongEdge, int bitrateBps, int* outWidth, int* outHeight, int* outCodecFlag)
{
    ScopedComInit com;
    auto* ctx = static_cast<ScreenEncoderCtx*>(handle);
    if (!ctx) return 0;
    std::lock_guard<std::mutex> lock(ctx->mtx);
    int br = bitrateBps > 0 ? bitrateBps : ctx->bitrateBps;
    if (!InitEncoderLocked(ctx, maxLongEdge, br)) return 0;
    if (outWidth) *outWidth = ctx->outW;
    if (outHeight) *outHeight = ctx->outH;
    if (outCodecFlag) *outCodecFlag = ctx->isAv1 ? 0x20 : (ctx->isHevc ? 0x10 : 0x00);
    return 1;
}

__declspec(dllexport) int __cdecl coval_enc_capture_frame(
    void* handle, uint8_t* outBuf, int outBufCap, int* outFlags, int* outWidth, int* outHeight)
{
    ScopedComInit com;
    auto* ctx = static_cast<ScreenEncoderCtx*>(handle);
    if (!ctx || !outBuf || outBufCap <= 0) return -1;
    std::lock_guard<std::mutex> lock(ctx->mtx);
    if (!ctx->encoder) return -1;

    int64_t dur = 10000000LL / ctx->fps;
    int64_t sampleTime = ctx->frameIndex * dur;
    ComPtr<ID3D11Texture2D> nv12Tex;
    ComPtr<IMFSample> inSample;
    bool dxgiOk = ctx->useDxgi && ctx->dxgi.CaptureToNv12(nv12Tex) && nv12Tex;

    if (dxgiOk && ctx->mftUsesD3d) {
        if (!CreateDxgiSurfaceSample(nv12Tex.Get(), sampleTime, dur, inSample)) return 0;
    } else if (dxgiOk) {
        if (!ctx->dxgi.CopyNv12ToCpu(nv12Tex.Get(), ctx->nv12)) return 0;
        if (!CreateCpuNv12Sample(ctx->nv12, sampleTime, dur, inSample)) return -1;
    } else {
        if (!ctx->gdi.CaptureToNv12(ctx->srcW, ctx->srcH, ctx->outW, ctx->outH, ctx->nv12)) return 0;
        if (!CreateCpuNv12Sample(ctx->nv12, sampleTime, dur, inSample)) return -1;
    }

    HRESULT inHr = ctx->encoder->ProcessInput(0, inSample.Get(), 0);
    if (FAILED(inHr) && inHr != MF_E_NOTACCEPTING) {
        // Fallback to CPU staging NV12 if a vendor MFT rejects DXGI surface input at runtime.
        if (dxgiOk && ctx->mftUsesD3d && ctx->dxgi.CopyNv12ToCpu(nv12Tex.Get(), ctx->nv12)) {
            ctx->encoder->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, 0);
            ctx->mftUsesD3d = false;
            ComPtr<IMFSample> cpuSample;
            if (CreateCpuNv12Sample(ctx->nv12, sampleTime, dur, cpuSample)) {
                inHr = ctx->encoder->ProcessInput(0, cpuSample.Get(), 0);
            }
        }
        if (FAILED(inHr) && inHr != MF_E_NOTACCEPTING) return 0;
    }
    if (SUCCEEDED(inHr)) ctx->frameIndex++;

    MFT_OUTPUT_STREAM_INFO osi{};
    ctx->encoder->GetOutputStreamInfo(0, &osi);
    MFT_OUTPUT_DATA_BUFFER odb{};
    ComPtr<IMFSample> outSample;
    ComPtr<IMFMediaBuffer> outMfb;
    if (!(osi.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES))) {
        DWORD allocSize = std::max<DWORD>(osi.cbSize, 512 * 1024);
        if (FAILED(MFCreateSample(&outSample)) || FAILED(MFCreateMemoryBuffer(allocSize, &outMfb))) return -1;
        outSample->AddBuffer(outMfb.Get());
        odb.pSample = outSample.Get();
    }

    DWORD status = 0;
    HRESULT hr = ctx->encoder->ProcessOutput(0, 1, &odb, &status);
    ComPtr<IMFSample> ownedOutSample;
    if (!outSample && odb.pSample) ownedOutSample.Attach(odb.pSample);
    if (odb.pEvents) odb.pEvents->Release();
    if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT || FAILED(hr) || !odb.pSample) return 0;

    UINT32 cleanPoint = 0;
    bool mfKey = SUCCEEDED(odb.pSample->GetUINT32(MFSampleExtension_CleanPoint, &cleanPoint)) && cleanPoint != 0;

    ComPtr<IMFMediaBuffer> contiguous;
    hr = odb.pSample->ConvertToContiguousBuffer(&contiguous);
    if (FAILED(hr) || !contiguous) return 0;

    BYTE* encPtr = nullptr;
    DWORD encLen = 0;
    int copied = 0;
    if (SUCCEEDED(contiguous->Lock(&encPtr, nullptr, &encLen)) && encPtr && encLen > 0) {
        if (encLen > static_cast<DWORD>(outBufCap)) {
            contiguous->Unlock();
            if (ctx->codecApi) {
                VARIANT vKey{}; vKey.vt = VT_UI4; vKey.ulVal = 1;
                ctx->codecApi->SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &vKey);
            }
            return -2;
        }
        copied = static_cast<int>(encLen);
        std::memcpy(outBuf, encPtr, copied);
        bool isCsdOnly = false;
        bool isKey = mfKey || (!ctx->isAv1 && HasAnnexBKeyOrCsd(encPtr, encLen, ctx->isHevc, &isCsdOnly));
        int codecFlag = ctx->isAv1 ? 0x20 : (ctx->isHevc ? 0x10 : 0x00);
        int flags = codecFlag | (isKey ? 0x01 : 0) | (isCsdOnly ? 0x02 : 0);
        if (outFlags) *outFlags = flags;
        if (outWidth) *outWidth = ctx->outW;
        if (outHeight) *outHeight = ctx->outH;
        contiguous->Unlock();
    }
    return copied;
}

__declspec(dllexport) void __cdecl coval_enc_set_bitrate(void* handle, int bitrateBps) {
    ScopedComInit com;
    auto* ctx = static_cast<ScreenEncoderCtx*>(handle);
    if (!ctx) return;
    std::lock_guard<std::mutex> lock(ctx->mtx);
    ctx->bitrateBps = std::clamp(bitrateBps, 1500000, 50000000);
    if (ctx->codecApi) {
        VARIANT v{}; v.vt = VT_UI4; v.ulVal = static_cast<ULONG>(ctx->bitrateBps);
        ctx->codecApi->SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v);
        VARIANT vKey{}; vKey.vt = VT_UI4; vKey.ulVal = 1;
        ctx->codecApi->SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &vKey);
    }
}

__declspec(dllexport) void __cdecl coval_enc_destroy(void* handle) {
    ScopedComInit com;
    DestroyContext(static_cast<ScreenEncoderCtx*>(handle));
}

} // extern "C"

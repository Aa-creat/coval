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
    bool comInit = false;

    HDC screenDc = nullptr;
    HDC memDc = nullptr;
    HBITMAP bitmap = nullptr;
    HGDIOBJ oldObj = nullptr;
    std::vector<uint8_t> bgra;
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
                    if (nalType >= 19 && nalType <= 21) isKey = true; // IDR / CRA
                    if (nalType >= 32 && nalType <= 34) isCsd = true; // VPS/SPS/PPS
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

static void BgraToNv12Scaled(
    const uint8_t* bgra, int srcW, int srcH,
    uint8_t* nv12, int dstW, int dstH)
{
    uint8_t* yPlane = nv12;
    uint8_t* uvPlane = nv12 + static_cast<size_t>(dstW) * dstH;
    const uint32_t stepX = (static_cast<uint32_t>(srcW) << 16) / static_cast<uint32_t>(dstW);
    const uint32_t stepY = (static_cast<uint32_t>(srcH) << 16) / static_cast<uint32_t>(dstH);
    std::vector<int> sxLut(dstW);
    uint32_t fx = 0;
    for (int x = 0; x < dstW; ++x, fx += stepX) sxLut[x] = static_cast<int>(fx >> 16) * 4;

    uint32_t fy = 0;
    for (int y = 0; y < dstH; ++y, fy += stepY) {
        const uint8_t* srcRow = bgra + static_cast<size_t>(fy >> 16) * srcW * 4;
        uint8_t* yRow = yPlane + static_cast<size_t>(y) * dstW;
        if ((y & 1) == 0) {
            uint8_t* uvRow = uvPlane + static_cast<size_t>(y >> 1) * dstW;
            for (int x = 0; x < dstW; x += 2) {
                const uint8_t* p0 = srcRow + sxLut[x];
                int b0 = p0[0], g0 = p0[1], r0 = p0[2];
                yRow[x] = static_cast<uint8_t>(((66 * r0 + 129 * g0 + 25 * b0 + 128) >> 8) + 16);
                uvRow[x] = static_cast<uint8_t>(((-38 * r0 - 74 * g0 + 112 * b0 + 128) >> 8) + 128);
                uvRow[x + 1] = static_cast<uint8_t>(((112 * r0 - 94 * g0 - 18 * b0 + 128) >> 8) + 128);
                const uint8_t* p1 = srcRow + sxLut[x + 1];
                yRow[x + 1] = static_cast<uint8_t>(((66 * p1[2] + 129 * p1[1] + 25 * p1[0] + 128) >> 8) + 16);
            }
        } else {
            for (int x = 0; x < dstW; ++x) {
                const uint8_t* px = srcRow + sxLut[x];
                yRow[x] = static_cast<uint8_t>(((66 * px[2] + 129 * px[1] + 25 * px[0] + 128) >> 8) + 16);
            }
        }
    }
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
                if (TryConfigureMft(cand, api, subtype, ctx->outW, ctx->outH, ctx->fps, ctx->bitrateBps)) {
                    ctx->encoder = cand;
                    ctx->codecApi = api;
                    ctx->isAv1 = (subtype == MFVideoFormat_AV1);
                    ctx->isHevc = (subtype == MFVideoFormat_HEVC);
                    ok = true;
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

    // Default to GPU Hardware AV1 MFT -> Hardware HEVC MFT -> Hardware H.264 MFT -> Inbox CMSH264EncoderMFT
    if (TryCreateHardwareMft(ctx, MFVideoFormat_AV1)) return true;
    if (TryCreateHardwareMft(ctx, MFVideoFormat_HEVC)) return true;
    if (TryCreateHardwareMft(ctx, MFVideoFormat_H264)) return true;

    ComPtr<IMFTransform> sw;
    ComPtr<ICodecAPI> api;
    if (SUCCEEDED(CoCreateInstance(CLSID_CMSH264EncoderMFT, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&sw))) &&
        TryConfigureMft(sw, api, MFVideoFormat_H264, ctx->outW, ctx->outH, ctx->fps, ctx->bitrateBps)) {
        ctx->encoder = sw;
        ctx->codecApi = api;
        ctx->isHevc = false;
        return true;
    }
    return false;
}

static void DestroyContext(ScreenEncoderCtx* ctx) {
    if (!ctx) return;
    if (ctx->encoder) {
        ctx->encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        ctx->encoder->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
    }
    ctx->codecApi.Reset();
    ctx->encoder.Reset();
    if (ctx->memDc) {
        if (ctx->oldObj) SelectObject(ctx->memDc, ctx->oldObj);
        DeleteDC(ctx->memDc);
    }
    if (ctx->bitmap) DeleteObject(ctx->bitmap);
    if (ctx->screenDc) ReleaseDC(nullptr, ctx->screenDc);
    if (ctx->mfStarted) MFShutdown();
    if (ctx->comInit) CoUninitialize();
    delete ctx;
}

} // namespace

extern "C" {

__declspec(dllexport) void* __cdecl coval_enc_create(
    int maxLongEdge, int fps, int bitrateBps, int* outWidth, int* outHeight, int* outCodecFlag)
{
    auto* ctx = new ScreenEncoderCtx();
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    ctx->comInit = SUCCEEDED(hr);
    if (FAILED(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET))) { DestroyContext(ctx); return nullptr; }
    ctx->mfStarted = true;

    ctx->screenDc = GetDC(nullptr);
    if (!ctx->screenDc) { DestroyContext(ctx); return nullptr; }
    int physW = GetDeviceCaps(ctx->screenDc, DESKTOPHORZRES);
    int physH = GetDeviceCaps(ctx->screenDc, DESKTOPVERTRES);
    if (physW <= 0 || physH <= 0) {
        physW = GetSystemMetrics(SM_CXSCREEN);
        physH = GetSystemMetrics(SM_CYSCREEN);
    }
    ctx->srcW = std::max(320, physW);
    ctx->srcH = std::max(320, physH);
    ctx->fps = std::clamp(fps, 15, 60);

    ctx->memDc = CreateCompatibleDC(ctx->screenDc);
    ctx->bitmap = CreateCompatibleBitmap(ctx->screenDc, ctx->srcW, ctx->srcH);
    if (!ctx->memDc || !ctx->bitmap) { DestroyContext(ctx); return nullptr; }
    ctx->oldObj = SelectObject(ctx->memDc, ctx->bitmap);
    ctx->bgra.resize(static_cast<size_t>(ctx->srcW) * ctx->srcH * 4);

    if (!InitEncoderLocked(ctx, maxLongEdge, bitrateBps)) { DestroyContext(ctx); return nullptr; }
    if (outWidth) *outWidth = ctx->outW;
    if (outHeight) *outHeight = ctx->outH;
    if (outCodecFlag) *outCodecFlag = ctx->isAv1 ? 0x20 : (ctx->isHevc ? 0x10 : 0x00);
    return ctx;
}

__declspec(dllexport) int __cdecl coval_enc_reconfigure(
    void* handle, int maxLongEdge, int bitrateBps, int* outWidth, int* outHeight, int* outCodecFlag)
{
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
    auto* ctx = static_cast<ScreenEncoderCtx*>(handle);
    if (!ctx || !outBuf || outBufCap <= 0) return -1;
    std::lock_guard<std::mutex> lock(ctx->mtx);
    if (!ctx->encoder) return -1;

    if (!BitBlt(ctx->memDc, 0, 0, ctx->srcW, ctx->srcH, ctx->screenDc, 0, 0, SRCCOPY | CAPTUREBLT)) return 0;
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = ctx->srcW;
    bmi.bmiHeader.biHeight = -ctx->srcH;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    if (GetDIBits(ctx->memDc, ctx->bitmap, 0, ctx->srcH, ctx->bgra.data(), &bmi, DIB_RGB_COLORS) == 0) return 0;

    BgraToNv12Scaled(ctx->bgra.data(), ctx->srcW, ctx->srcH, ctx->nv12.data(), ctx->outW, ctx->outH);

    ComPtr<IMFSample> inSample;
    ComPtr<IMFMediaBuffer> inBuf;
    DWORD nv12Bytes = static_cast<DWORD>(ctx->nv12.size());
    if (FAILED(MFCreateSample(&inSample)) || FAILED(MFCreateMemoryBuffer(nv12Bytes, &inBuf))) return -1;
    BYTE* dst = nullptr;
    if (SUCCEEDED(inBuf->Lock(&dst, nullptr, nullptr))) {
        std::memcpy(dst, ctx->nv12.data(), nv12Bytes);
        inBuf->Unlock();
        inBuf->SetCurrentLength(nv12Bytes);
    }
    inSample->AddBuffer(inBuf.Get());
    int64_t dur = 10000000LL / ctx->fps;
    inSample->SetSampleTime(ctx->frameIndex * dur);
    inSample->SetSampleDuration(dur);
    ctx->frameIndex++;

    ctx->encoder->ProcessInput(0, inSample.Get(), 0);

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
    if (odb.pEvents) odb.pEvents->Release();
    if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT || FAILED(hr) || !odb.pSample) return 0;

    UINT32 cleanPoint = 0;
    bool mfKey = SUCCEEDED(odb.pSample->GetUINT32(MFSampleExtension_CleanPoint, &cleanPoint)) && cleanPoint != 0;

    ComPtr<IMFMediaBuffer> contiguous;
    hr = odb.pSample->ConvertToContiguousBuffer(&contiguous);
    if (!outSample && odb.pSample) odb.pSample->Release();
    if (FAILED(hr) || !contiguous) return 0;

    BYTE* encPtr = nullptr;
    DWORD encLen = 0;
    int copied = 0;
    if (SUCCEEDED(contiguous->Lock(&encPtr, nullptr, &encLen)) && encPtr && encLen > 0) {
        copied = static_cast<int>(std::min<DWORD>(encLen, static_cast<DWORD>(outBufCap)));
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
    DestroyContext(static_cast<ScreenEncoderCtx*>(handle));
}

} // extern "C"

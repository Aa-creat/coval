#pragma once

#include <windows.h>
#include <cstdint>
#include <vector>

class GdiDesktopFallback {
public:
    ~GdiDesktopFallback() { Reset(); }

    void Reset() {
        if (_memDc) {
            if (_oldObj) SelectObject(_memDc, _oldObj);
            DeleteDC(_memDc);
            _memDc = nullptr;
            _oldObj = nullptr;
        }
        if (_bitmap) { DeleteObject(_bitmap); _bitmap = nullptr; }
        if (_screenDc) { ReleaseDC(nullptr, _screenDc); _screenDc = nullptr; }
        _w = 0;
        _h = 0;
    }

    bool CaptureToNv12(int srcW, int srcH, int outW, int outH, std::vector<uint8_t>& nv12) {
        if (!EnsureBuffers(srcW, srcH)) return false;
        if (!BitBlt(_memDc, 0, 0, srcW, srcH, _screenDc, 0, 0, SRCCOPY | CAPTUREBLT)) return false;

        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = srcW;
        bmi.bmiHeader.biHeight = -srcH;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        if (GetDIBits(_memDc, _bitmap, 0, srcH, _bgra.data(), &bmi, DIB_RGB_COLORS) == 0) return false;

        BgraToNv12Scaled(_bgra.data(), srcW, srcH, nv12.data(), outW, outH);
        return true;
    }

private:
    bool EnsureBuffers(int srcW, int srcH) {
        if (_memDc && _bitmap && _w == srcW && _h == srcH) return true;
        if (_memDc) {
            if (_oldObj) SelectObject(_memDc, _oldObj);
            DeleteDC(_memDc);
            _memDc = nullptr;
            _oldObj = nullptr;
        }
        if (_bitmap) { DeleteObject(_bitmap); _bitmap = nullptr; }
        if (!_screenDc) _screenDc = GetDC(nullptr);
        if (!_screenDc) return false;
        _memDc = CreateCompatibleDC(_screenDc);
        _bitmap = CreateCompatibleBitmap(_screenDc, srcW, srcH);
        if (!_memDc || !_bitmap) return false;
        _oldObj = SelectObject(_memDc, _bitmap);
        _w = srcW;
        _h = srcH;
        _bgra.resize(static_cast<size_t>(srcW) * srcH * 4);
        return true;
    }

    static void BgraToNv12Scaled(const uint8_t* bgra, int srcW, int srcH, uint8_t* nv12, int dstW, int dstH) {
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

    HDC _screenDc = nullptr;
    HDC _memDc = nullptr;
    HBITMAP _bitmap = nullptr;
    HGDIOBJ _oldObj = nullptr;
    int _w = 0;
    int _h = 0;
    std::vector<uint8_t> _bgra;
};

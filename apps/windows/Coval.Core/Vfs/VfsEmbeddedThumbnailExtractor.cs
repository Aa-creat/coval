using System.Buffers.Binary;

namespace Coval.Core.Vfs;

/// <summary>
/// Zero-reflection JPEG APP1/EXIF embedded thumbnail extractor designed to operate on a
/// single <= 64 KiB light head read (CvdtProtocol.LightHeadReadThresholdBytes) without
/// hydrating multi-megabyte originals over the network.
/// </summary>
public static class VfsEmbeddedThumbnailExtractor
{
    private const ushort TagJpegInterchangeFormat = 0x0201;
    private const ushort TagJpegInterchangeFormatLength = 0x0202;

    public static bool TryExtractEmbeddedJpegThumbnail(ReadOnlySpan<byte> headBytes, out byte[] jpegThumbnail)
    {
        jpegThumbnail = [];
        if (headBytes.Length < 32 || headBytes[0] != 0xFF || headBytes[1] != 0xD8)
        {
            return false;
        }

        int pos = 2;
        while (pos + 4 <= headBytes.Length)
        {
            if (headBytes[pos] != 0xFF) return false;
            while (pos < headBytes.Length && headBytes[pos] == 0xFF) pos++;
            if (pos >= headBytes.Length) return false;

            byte marker = headBytes[pos++];
            if (marker == 0xD9 || marker == 0xDA) return false; // EOI or SOS reached
            if (marker is >= 0xD0 and <= 0xD8 || marker == 0x01) continue;
            if (pos + 2 > headBytes.Length) return false;

            int segLen = BinaryPrimitives.ReadUInt16BigEndian(headBytes.Slice(pos, 2));
            if (segLen < 2 || pos + segLen > headBytes.Length) return false;

            if (marker == 0xE1 && segLen >= 16)
            {
                ReadOnlySpan<byte> payload = headBytes.Slice(pos + 2, segLen - 2);
                if (TryParseExifApp1(payload, out jpegThumbnail))
                {
                    return true;
                }
            }
            pos += segLen;
        }
        return false;
    }

    private static bool TryParseExifApp1(ReadOnlySpan<byte> app1, out byte[] jpegThumbnail)
    {
        jpegThumbnail = [];
        if (app1.Length < 14 ||
            app1[0] != (byte)'E' || app1[1] != (byte)'x' || app1[2] != (byte)'i' ||
            app1[3] != (byte)'f' || app1[4] != 0 || app1[5] != 0)
        {
            return false;
        }

        ReadOnlySpan<byte> tiff = app1.Slice(6);
        if (tiff.Length < 8) return false;

        bool littleEndian;
        if (tiff[0] == (byte)'I' && tiff[1] == (byte)'I') littleEndian = true;
        else if (tiff[0] == (byte)'M' && tiff[1] == (byte)'M') littleEndian = false;
        else return false;

        if (ReadU16(tiff.Slice(2, 2), littleEndian) != 42) return false;
        uint ifd0Offset = ReadU32(tiff.Slice(4, 4), littleEndian);
        if (ifd0Offset < 8 || ifd0Offset > (uint)(tiff.Length - 2)) return false;

        int ifd0Count = ReadU16(tiff.Slice((int)ifd0Offset, 2), littleEndian);
        long nextIfdPos = ifd0Offset + 2L + (long)ifd0Count * 12L;
        if (nextIfdPos < 8 || nextIfdPos + 4 > tiff.Length) return false;

        uint ifd1Offset = ReadU32(tiff.Slice((int)nextIfdPos, 4), littleEndian);
        if (ifd1Offset < 8 || ifd1Offset > (uint)(tiff.Length - 2)) return false;

        int ifd1Count = ReadU16(tiff.Slice((int)ifd1Offset, 2), littleEndian);
        int entryBase = (int)ifd1Offset + 2;
        uint thumbOffset = 0;
        uint thumbLength = 0;

        for (int i = 0; i < ifd1Count; i++)
        {
            int off = entryBase + i * 12;
            if (off + 12 > tiff.Length) break;
            ushort tag = ReadU16(tiff.Slice(off, 2), littleEndian);
            ushort type = ReadU16(tiff.Slice(off + 2, 2), littleEndian);
            if (tag == TagJpegInterchangeFormat)
            {
                thumbOffset = type == 3 ? ReadU16(tiff.Slice(off + 8, 2), littleEndian) : ReadU32(tiff.Slice(off + 8, 4), littleEndian);
            }
            else if (tag == TagJpegInterchangeFormatLength)
            {
                thumbLength = type == 3 ? ReadU16(tiff.Slice(off + 8, 2), littleEndian) : ReadU32(tiff.Slice(off + 8, 4), littleEndian);
            }
        }

        if (thumbOffset < 8 || thumbLength < 4 || (long)thumbOffset + thumbLength > tiff.Length)
        {
            return false;
        }
        ReadOnlySpan<byte> thumb = tiff.Slice((int)thumbOffset, (int)thumbLength);
        if (thumb[0] != 0xFF || thumb[1] != 0xD8 || thumb[^2] != 0xFF || thumb[^1] != 0xD9) return false;

        jpegThumbnail = thumb.ToArray();
        return true;
    }

    private static ushort ReadU16(ReadOnlySpan<byte> s, bool le) =>
        le ? BinaryPrimitives.ReadUInt16LittleEndian(s) : BinaryPrimitives.ReadUInt16BigEndian(s);

    private static uint ReadU32(ReadOnlySpan<byte> s, bool le) =>
        le ? BinaryPrimitives.ReadUInt32LittleEndian(s) : BinaryPrimitives.ReadUInt32BigEndian(s);
}

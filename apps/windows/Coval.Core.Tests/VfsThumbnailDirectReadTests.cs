using System.Buffers.Binary;
using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class VfsThumbnailDirectReadTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ExtractsEmbeddedExifThumbnail_BothEndiannesses(bool littleEndian)
    {
        byte[] fakeThumb = [0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x11, 0x22, 0xFF, 0xD9];
        byte[] jpeg = BuildSyntheticExifJpeg(fakeThumb, littleEndian);

        Assert.True(VfsEmbeddedThumbnailExtractor.TryExtractEmbeddedJpegThumbnail(jpeg, out byte[] extracted));
        Assert.Equal(fakeThumb, extracted);
    }

    [Fact]
    public void ReturnsFalse_ForPlainNonJpegOrTruncatedThumbnail()
    {
        Assert.False(VfsEmbeddedThumbnailExtractor.TryExtractEmbeddedJpegThumbnail([0x89, 0x50, 0x4E, 0x47], out _));
        Assert.False(VfsEmbeddedThumbnailExtractor.TryExtractEmbeddedJpegThumbnail([0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02, 0xFF, 0xD9], out _));

        // Truncated thumbnail missing trailing EOI (0xFF 0xD9) must be rejected
        byte[] truncatedThumb = [0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x11, 0x22];
        byte[] jpeg = BuildSyntheticExifJpeg(truncatedThumb, le: true);
        Assert.False(VfsEmbeddedThumbnailExtractor.TryExtractEmbeddedJpegThumbnail(jpeg, out _));
    }

    [Fact]
    public void RejectsMalformedTiffLowerBoundAndOverflowOffsets()
    {
        byte[] fakeThumb = [0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x11, 0x22, 0xFF, 0xD9];
        byte[] badIfd0 = BuildSyntheticExifJpeg(fakeThumb, le: true);
        BinaryPrimitives.WriteUInt32LittleEndian(badIfd0.AsSpan(16, 4), 4u);
        Assert.False(VfsEmbeddedThumbnailExtractor.TryExtractEmbeddedJpegThumbnail(badIfd0, out _));

        byte[] overflowLen = BuildSyntheticExifJpeg(fakeThumb, le: true);
        BinaryPrimitives.WriteUInt32LittleEndian(overflowLen.AsSpan(48, 4), 0x7FFFFFFFu);
        Assert.False(VfsEmbeddedThumbnailExtractor.TryExtractEmbeddedJpegThumbnail(overflowLen, out _));
    }

    private static byte[] BuildSyntheticExifJpeg(byte[] thumb, bool le)
    {
        // TIFF layout: 8-byte header + IFD0 (2 + 0 + 4 = 6 bytes @ offset 8) + IFD1 (2 + 2*12 + 4 = 30 bytes @ offset 14) + thumb @ offset 44
        byte[] tiff = new byte[44 + thumb.Length];
        tiff[0] = le ? (byte)'I' : (byte)'M';
        tiff[1] = le ? (byte)'I' : (byte)'M';
        WriteU16(tiff.AsSpan(2, 2), 42, le);
        WriteU32(tiff.AsSpan(4, 4), 8, le); // IFD0 offset

        WriteU16(tiff.AsSpan(8, 2), 0, le); // IFD0 count = 0
        WriteU32(tiff.AsSpan(10, 4), 14, le); // IFD1 offset = 14

        WriteU16(tiff.AsSpan(14, 2), 2, le); // IFD1 count = 2
        // Entry 0: JPEGInterchangeFormat (0x0201), LONG (4), count 1, value 44
        WriteU16(tiff.AsSpan(16, 2), 0x0201, le);
        WriteU16(tiff.AsSpan(18, 2), 4, le);
        WriteU32(tiff.AsSpan(20, 4), 1, le);
        WriteU32(tiff.AsSpan(24, 4), 44, le);
        // Entry 1: JPEGInterchangeFormatLength (0x0202), LONG (4), count 1, value thumb.Length
        WriteU16(tiff.AsSpan(28, 2), 0x0202, le);
        WriteU16(tiff.AsSpan(30, 2), 4, le);
        WriteU32(tiff.AsSpan(32, 4), 1, le);
        WriteU32(tiff.AsSpan(36, 4), (uint)thumb.Length, le);
        WriteU32(tiff.AsSpan(40, 4), 0, le); // Next IFD = 0
        thumb.CopyTo(tiff.AsSpan(44));

        int app1PayloadLen = 6 + tiff.Length;
        byte[] jpeg = new byte[2 + 2 + 2 + app1PayloadLen + 2];
        jpeg[0] = 0xFF; jpeg[1] = 0xD8;
        jpeg[2] = 0xFF; jpeg[3] = 0xE1;
        BinaryPrimitives.WriteUInt16BigEndian(jpeg.AsSpan(4, 2), (ushort)(2 + app1PayloadLen));
        jpeg[6] = (byte)'E'; jpeg[7] = (byte)'x'; jpeg[8] = (byte)'i'; jpeg[9] = (byte)'f'; jpeg[10] = 0; jpeg[11] = 0;
        tiff.CopyTo(jpeg.AsSpan(12));
        jpeg[^2] = 0xFF; jpeg[^1] = 0xD9;
        return jpeg;
    }

    private static void WriteU16(Span<byte> s, ushort v, bool le)
    {
        if (le) BinaryPrimitives.WriteUInt16LittleEndian(s, v);
        else BinaryPrimitives.WriteUInt16BigEndian(s, v);
    }

    private static void WriteU32(Span<byte> s, uint v, bool le)
    {
        if (le) BinaryPrimitives.WriteUInt32LittleEndian(s, v);
        else BinaryPrimitives.WriteUInt32BigEndian(s, v);
    }
}

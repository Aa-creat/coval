using System.Buffers.Binary;
using System.Text;

namespace Coval.Core.Vfs;

public readonly record struct CloudFileIdentity(string DeviceId, string PosixPath);

public static class FileIdentityCodec
{
    public const int MaxBlobBytes = 4096;
    private static ReadOnlySpan<byte> Magic => "CVFI"u8;
    private const byte CurrentVersion = 1;

    public static byte[] Encode(string deviceId, string posixPath)
    {
        if (string.IsNullOrEmpty(deviceId))
        {
            throw new ArgumentException("DeviceId cannot be empty.", nameof(deviceId));
        }
        if (string.IsNullOrEmpty(posixPath) || posixPath[0] != '/')
        {
            throw new ArgumentException("PosixPath must begin with '/'.", nameof(posixPath));
        }

        byte[] devBytes = Encoding.UTF8.GetBytes(deviceId);
        byte[] pathBytes = Encoding.UTF8.GetBytes(posixPath);
        if (devBytes.Length is < 1 or > 128)
        {
            throw new ArgumentOutOfRangeException(nameof(deviceId), "DeviceId UTF-8 byte length must be 1..128.");
        }

        int totalLen = 8 + devBytes.Length + pathBytes.Length;
        if (totalLen > MaxBlobBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(posixPath), "Encoded FileIdentity exceeds 4096-byte NTFS limit.");
        }

        byte[] blob = new byte[totalLen];
        Magic.CopyTo(blob);
        blob[4] = CurrentVersion;
        blob[5] = (byte)devBytes.Length;
        devBytes.CopyTo(blob.AsSpan(6));
        BinaryPrimitives.WriteUInt16BigEndian(blob.AsSpan(6 + devBytes.Length, 2), (ushort)pathBytes.Length);
        pathBytes.CopyTo(blob.AsSpan(8 + devBytes.Length));
        return blob;
    }

    public static CloudFileIdentity Decode(ReadOnlySpan<byte> blob)
    {
        if (blob.Length is < 10 or > MaxBlobBytes)
        {
            throw new InvalidDataException("FileIdentity blob length out of bounds.");
        }
        if (!blob[..4].SequenceEqual(Magic) || blob[4] != CurrentVersion)
        {
            throw new InvalidDataException("Invalid FileIdentity magic or version.");
        }

        int devLen = blob[5];
        if (devLen == 0 || 8 + devLen > blob.Length)
        {
            throw new InvalidDataException("Truncated FileIdentity deviceId.");
        }

        int pathLen = BinaryPrimitives.ReadUInt16BigEndian(blob.Slice(6 + devLen, 2));
        if (pathLen == 0 || 8 + devLen + pathLen != blob.Length)
        {
            throw new InvalidDataException("Mismatched FileIdentity posixPath length.");
        }

        string deviceId = Encoding.UTF8.GetString(blob.Slice(6, devLen));
        string posixPath = Encoding.UTF8.GetString(blob.Slice(8 + devLen, pathLen));
        if (posixPath[0] != '/')
        {
            throw new InvalidDataException("Decoded FileIdentity posixPath must start with '/'.");
        }
        return new CloudFileIdentity(deviceId, posixPath);
    }

    public static string SanitizeNtfsDisplayName(string posixSegment)
    {
        if (string.IsNullOrEmpty(posixSegment))
        {
            throw new ArgumentException("Segment cannot be empty.", nameof(posixSegment));
        }

        Span<char> chars = posixSegment.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            char c = chars[i];
            if (c < 0x20 || c is '<' or '>' or ':' or '"' or '/' or '\\' or '|' or '?' or '*')
            {
                chars[i] = '_';
            }
        }

        if (chars[^1] is ' ' or '.')
        {
            chars[^1] = '_';
        }
        return new string(chars);
    }
}

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Protocol;

namespace Coval.Core.Vfs;

public enum CvdtOp : byte
{
    ReadReq = 0x01,
    CancelReq = 0x02,
    WriteReq = 0x03,
    TruncateReq = 0x04,
    FlushCloseReq = 0x05
}

[Flags]
public enum CvdtWriteFlags : ushort
{
    None = 0,
    CreateTruncate = 0x01,
    Flush = 0x02
}

[Flags]
public enum DataChunkFlags : ushort
{
    None = 0,
    Fin = 0x0001,
    RstCancel = 0x0002,
    Err = 0x0004,
    Resume = 0x0008,
    Eof = 0x0010
}

public enum CovalFsError : uint
{
    Ok = 0,
    Enoent = 1,
    Eacces = 2,
    Eio = 3,
    Estale = 4,
    Enospc = 5,
    Ebusy = 6,
    Eexist = 7,
    Eisdir = 8,
    Enotdir = 9,
    Enotempty = 10,
    Einval = 11,
    Etimedout = 12
}

public enum CvdtHandshakeStatus : byte
{
    Ok = 0x00,
    ErrAuth = 0x01,
    ErrStaleSession = 0x02,
    ErrVer = 0x03
}

public readonly record struct DataTransportProfile(
    int MaxChunkSize,
    int PrefetchBlocks,
    int MaxConcurrentConns)
{
    public static readonly DataTransportProfile LanDefault = new(256 * 1024, 16, 6);
    public static readonly DataTransportProfile WanMediaActive = new(32 * 1024, 0, 1);
}

public readonly record struct CvdtSessionCredentials(byte[] SessionId16, byte[] PoolToken32);

public readonly record struct CvdtReadResult(bool Ok, CovalFsError Error, byte[] Data, bool Eof);

public interface IRemoteFsClient
{
    DataTransportProfile GetTransportProfile(string peerId);
    Task<VfsListResultPayload?> ListAsync(string peerId, string posixPath, CancellationToken ct = default);
    Task<VfsStatResultPayload?> StatAsync(string peerId, string posixPath, CancellationToken ct = default);
    Task<CvdtReadResult> ReadAsync(string peerId, string posixPath, long offset, int length, long knownSize, long knownMtimeMs, ushort priority = 0, CancellationToken ct = default);
    Task<CovalFsError> WriteAsync(string peerId, string posixPath, long offset, ReadOnlyMemory<byte> data, CvdtWriteFlags flags = CvdtWriteFlags.None, CancellationToken ct = default);
    Task<CovalFsError> TruncateAsync(string peerId, string posixPath, long newSize, CancellationToken ct = default);
    Task<CovalFsError> FlushCloseAsync(string peerId, string posixPath, CancellationToken ct = default);
    Task<bool> MutateAsync(string peerId, VfsMutateRequestPayload request, CancellationToken ct = default);
    void CancelActiveReads(string peerId, string posixPath);
    void InvalidatePathCache(string peerId, string posixPath);
}

public static class CvdtProtocol
{
    public static readonly byte[] MagicBytes = [(byte)'C', (byte)'V', (byte)'D', (byte)'T'];
    public const byte ProtoVersion = 1;
    public const int HandshakeBytes = 53;
    public const int HandshakeAckBytes = 4;
    public const int LightHeadReadThresholdBytes = 64 * 1024;
    public const int DefaultBlockBytes = 256 * 1024;

    public static bool IsCvdtMagic(ReadOnlySpan<byte> first4) =>
        first4.Length >= 4 && first4[0] == (byte)'C' && first4[1] == (byte)'V' && first4[2] == (byte)'D' && first4[3] == (byte)'T';

    public static CvdtSessionCredentials DeriveSessionCredentials(
        ReadOnlySpan<byte> fpA,
        ReadOnlySpan<byte> fpB,
        string sessionSalt)
    {
        // Canonical order by SPKI fingerprint so both sides derive identical credentials regardless of role.
        bool aFirst = fpA.SequenceCompareTo(fpB) <= 0;
        ReadOnlySpan<byte> first = aFirst ? fpA : fpB;
        ReadOnlySpan<byte> second = aFirst ? fpB : fpA;
        byte[] saltBytes = Encoding.UTF8.GetBytes(sessionSalt);

        byte[] idInput = Concat(Encoding.ASCII.GetBytes("coval-session-id-v1"), first, second, saltBytes);
        byte[] idHash = SHA256.HashData(idInput);
        byte[] sessionId16 = idHash[..16];

        byte[] keyInput = Concat(Encoding.ASCII.GetBytes("coval-session-key-v1"), first, second, saltBytes);
        byte[] sessionKey = SHA256.HashData(keyInput);

        byte[] tokenMsg = Concat(Encoding.ASCII.GetBytes("coval-data-pool-v1"), sessionId16, ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty);
        byte[] poolToken32 = HMACSHA256.HashData(sessionKey, tokenMsg);
        return new CvdtSessionCredentials(sessionId16, poolToken32);
    }

    public static byte[] BuildHandshake(CvdtSessionCredentials creds)
    {
        byte[] buf = new byte[HandshakeBytes];
        MagicBytes.CopyTo(buf, 0);
        buf[4] = ProtoVersion;
        creds.SessionId16.CopyTo(buf, 5);
        creds.PoolToken32.CopyTo(buf, 21);
        return buf;
    }

    public static byte[] BuildReadReq(uint streamId, ushort priority, long offset, int length, string posixPath)
    {
        byte[] pathBytes = Encoding.UTF8.GetBytes(posixPath);
        byte[] buf = new byte[21 + pathBytes.Length];
        buf[0] = (byte)CvdtOp.ReadReq;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(1, 4), streamId);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(5, 2), priority);
        BinaryPrimitives.WriteInt64BigEndian(buf.AsSpan(7, 8), offset);
        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(15, 4), length);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(19, 2), (ushort)pathBytes.Length);
        pathBytes.CopyTo(buf, 21);
        return buf;
    }

    public static byte[] BuildCancelReq(uint streamId)
    {
        byte[] buf = new byte[5];
        buf[0] = (byte)CvdtOp.CancelReq;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(1, 4), streamId);
        return buf;
    }

    public static byte[] BuildWriteReq(uint streamId, CvdtWriteFlags flags, long offset, string posixPath, ReadOnlySpan<byte> data)
    {
        if (data.Length > DataChunkHeader.MaxChunkPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(data));
        byte[] pathBytes = Encoding.UTF8.GetBytes(posixPath);
        byte[] buf = new byte[21 + pathBytes.Length + data.Length];
        buf[0] = (byte)CvdtOp.WriteReq;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(1, 4), streamId);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(5, 2), (ushort)flags);
        BinaryPrimitives.WriteInt64BigEndian(buf.AsSpan(7, 8), offset);
        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(15, 4), data.Length);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(19, 2), (ushort)pathBytes.Length);
        pathBytes.CopyTo(buf, 21);
        data.CopyTo(buf.AsSpan(21 + pathBytes.Length));
        return buf;
    }

    public static byte[] BuildTruncateReq(uint streamId, long newSize, string posixPath)
    {
        byte[] pathBytes = Encoding.UTF8.GetBytes(posixPath);
        byte[] buf = new byte[15 + pathBytes.Length];
        buf[0] = (byte)CvdtOp.TruncateReq;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(1, 4), streamId);
        BinaryPrimitives.WriteInt64BigEndian(buf.AsSpan(5, 8), newSize);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(13, 2), (ushort)pathBytes.Length);
        pathBytes.CopyTo(buf, 15);
        return buf;
    }

    public static byte[] BuildFlushCloseReq(uint streamId, string posixPath)
    {
        byte[] pathBytes = Encoding.UTF8.GetBytes(posixPath);
        byte[] buf = new byte[7 + pathBytes.Length];
        buf[0] = (byte)CvdtOp.FlushCloseReq;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(1, 4), streamId);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(5, 2), (ushort)pathBytes.Length);
        pathBytes.CopyTo(buf, 7);
        return buf;
    }

    public static async Task<bool> ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer[offset..], ct).ConfigureAwait(false);
            if (n == 0) return offset == 0 ? false : throw new EndOfStreamException("Truncated CVDT frame.");
            offset += n;
        }
        return true;
    }

    public static async Task DiscardExactAsync(Stream stream, int length, CancellationToken ct)
    {
        byte[] scratch = new byte[Math.Min(length, 16384)];
        int remaining = length;
        while (remaining > 0)
        {
            int toRead = Math.Min(remaining, scratch.Length);
            int n = await stream.ReadAsync(scratch.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n == 0) throw new EndOfStreamException("Truncated CVDT payload during drain.");
            remaining -= n;
        }
    }

    private static byte[] Concat(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, ReadOnlySpan<byte> c, ReadOnlySpan<byte> d)
    {
        byte[] res = new byte[a.Length + b.Length + c.Length + d.Length];
        int pos = 0;
        a.CopyTo(res.AsSpan(pos)); pos += a.Length;
        b.CopyTo(res.AsSpan(pos)); pos += b.Length;
        c.CopyTo(res.AsSpan(pos)); pos += c.Length;
        d.CopyTo(res.AsSpan(pos));
        return res;
    }
}

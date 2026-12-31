using System.Security.Cryptography;

namespace Coval.Core.Security;

/// <summary>
/// Constant-time RFC 7748 X25519 scalar multiplication (16-limb Montgomery ladder)
/// with zero external dependencies and full NativeAOT / trimming compatibility (#173, #133).
/// Rejects all-zero low-order shared secrets per RFC 7748 Section 6.1.
/// </summary>
public static class X25519Primitive
{
    public const int KeySizeBytes = 32;

    private static readonly byte[] Basepoint =
    [
        9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    ];

    public static byte[] GeneratePrivateKey() => RandomNumberGenerator.GetBytes(KeySizeBytes);

    public static byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey)
        => ScalarMultInternal(privateKey, Basepoint, rejectAllZero: true);

    public static byte[] ScalarMult(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey)
        => ScalarMultInternal(privateKey, peerPublicKey, rejectAllZero: true);

    private static byte[] ScalarMultInternal(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> uCoord,
        bool rejectAllZero)
    {
        if (privateKey.Length != KeySizeBytes)
            throw new ArgumentException($"X25519 private key must be {KeySizeBytes} bytes.", nameof(privateKey));
        if (uCoord.Length != KeySizeBytes)
            throw new ArgumentException($"X25519 public key must be {KeySizeBytes} bytes.", nameof(uCoord));

        byte[] z = new byte[KeySizeBytes];
        byte[] uMasked = new byte[KeySizeBytes];
        try
        {
            privateKey.CopyTo(z);
            z[0] &= 248;
            z[31] = (byte)((z[31] & 127) | 64);

            uCoord.CopyTo(uMasked);
            uMasked[31] &= 127;

            long[] x = Unpack(uMasked);
            long[] a = new long[16];
            long[] b = new long[16];
            long[] c = new long[16];
            long[] d = new long[16];
            long[] e = new long[16];
            long[] f = new long[16];
            long[] a24 = new long[16];
            a[0] = 1;
            d[0] = 1;
            a24[0] = 0xdb41;
            a24[1] = 1;
            Array.Copy(x, b, 16);

            for (int i = 254; i >= 0; i--)
            {
                long r = (z[i >> 3] >> (i & 7)) & 1;
                Sel(a, b, r);
                Sel(c, d, r);
                Add(e, a, c);
                Sub(a, a, c);
                Add(c, b, d);
                Sub(b, b, d);
                Sqr(d, e);
                Sqr(f, a);
                Mul(a, c, a);
                Mul(c, b, e);
                Add(e, a, c);
                Sub(a, a, c);
                Sqr(b, a);
                Sub(c, d, f);
                Mul(a, c, a24);
                Add(a, a, d);
                Mul(c, c, a);
                Mul(a, d, f);
                Mul(d, b, x);
                Sqr(b, e);
                Sel(a, b, r);
                Sel(c, d, r);
            }

            long[] invC = new long[16];
            long[] outField = new long[16];
            Inv(invC, c);
            Mul(outField, a, invC);
            byte[] result = Pack(outField);

            if (rejectAllZero && IsAllZero(result))
            {
                CryptographicOperations.ZeroMemory(result);
                throw new CryptographicException("X25519 produced an all-zero low-order shared secret.");
            }
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(z);
            CryptographicOperations.ZeroMemory(uMasked);
        }
    }

    private static bool IsAllZero(ReadOnlySpan<byte> data)
    {
        int acc = 0;
        for (int i = 0; i < data.Length; i++) acc |= data[i];
        return acc == 0;
    }

    private static long[] Unpack(ReadOnlySpan<byte> n)
    {
        long[] o = new long[16];
        for (int i = 0; i < 16; i++)
            o[i] = n[2 * i] + ((long)n[2 * i + 1] << 8);
        return o;
    }

    private static void Carry(long[] o)
    {
        for (int i = 0; i < 16; i++)
        {
            o[i] += 1L << 16;
            long c = o[i] >> 16;
            o[(i + 1) * (i < 15 ? 1 : 0)] += c - 1 + 37 * (c - 1) * (i == 15 ? 1 : 0);
            o[i] -= c << 16;
        }
    }

    private static void Sel(long[] p, long[] q, long b)
    {
        long c = ~(b - 1);
        for (int i = 0; i < 16; i++)
        {
            long t = c & (p[i] ^ q[i]);
            p[i] ^= t;
            q[i] ^= t;
        }
    }

    private static byte[] Pack(long[] n)
    {
        long[] t = new long[16];
        long[] m = new long[16];
        Array.Copy(n, t, 16);
        Carry(t);
        Carry(t);
        Carry(t);
        for (int j = 0; j < 2; j++)
        {
            m[0] = t[0] - 0xffed;
            for (int i = 1; i < 15; i++)
            {
                m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                m[i - 1] &= 0xffff;
            }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            long b = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            Sel(t, m, 1 - b);
        }
        byte[] o = new byte[KeySizeBytes];
        for (int i = 0; i < 16; i++)
        {
            o[2 * i] = (byte)(t[i] & 0xff);
            o[2 * i + 1] = (byte)((t[i] >> 8) & 0xff);
        }
        return o;
    }

    private static void Add(long[] o, long[] a, long[] b)
    {
        for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
    }

    private static void Sub(long[] o, long[] a, long[] b)
    {
        for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
    }

    private static void Mul(long[] o, long[] a, long[] b)
    {
        long[] t = new long[31];
        for (int i = 0; i < 16; i++)
        {
            for (int j = 0; j < 16; j++)
                t[i + j] += a[i] * b[j];
        }
        for (int i = 0; i < 15; i++)
            t[i] += 38 * t[i + 16];
        for (int i = 0; i < 16; i++)
            o[i] = t[i];
        Carry(o);
        Carry(o);
    }

    private static void Sqr(long[] o, long[] a) => Mul(o, a, a);

    private static void Inv(long[] o, long[] i)
    {
        long[] c = new long[16];
        Array.Copy(i, c, 16);
        for (int a = 253; a >= 0; a--)
        {
            Sqr(c, c);
            if (a != 2 && a != 4)
                Mul(c, c, i);
        }
        Array.Copy(c, o, 16);
    }
}

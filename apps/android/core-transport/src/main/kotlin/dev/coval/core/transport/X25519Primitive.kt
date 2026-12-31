package dev.coval.core.transport

import java.security.GeneralSecurityException
import java.security.SecureRandom

/**
 * Constant-time RFC 7748 X25519 scalar multiplication (Curve25519 Montgomery ladder).
 * Pure Kotlin 16-limb GF(2^255 - 19) implementation with zero API-level or JCA provider
 * dependencies, symmetric with Windows Coval.Core.Security.X25519Primitive (#173, #133).
 */
object X25519Primitive {
    const val KEY_LENGTH = 32
    private val BASE_POINT = ByteArray(KEY_LENGTH).apply { this[0] = 9 }
    private val C121665 = LongArray(16).apply {
        this[0] = 0xdb41L
        this[1] = 1L
    }
    private val rng = SecureRandom()

    fun generatePrivateKey(): ByteArray {
        val key = ByteArray(KEY_LENGTH)
        rng.nextBytes(key)
        clampScalar(key)
        return key
    }

    fun derivePublicKey(privateKey: ByteArray): ByteArray = scalarMult(privateKey, BASE_POINT)

    fun scalarMult(scalar: ByteArray, uCoordinate: ByteArray): ByteArray {
        require(scalar.size == KEY_LENGTH) { "X25519 scalar must be 32 bytes." }
        require(uCoordinate.size == KEY_LENGTH) { "X25519 u-coordinate must be 32 bytes." }

        val z = scalar.copyOf()
        clampScalar(z)

        val x = LongArray(16)
        val a = LongArray(16).apply { this[0] = 1L }
        val b = LongArray(16)
        val c = LongArray(16)
        val d = LongArray(16).apply { this[0] = 1L }
        val e = LongArray(16)
        val f = LongArray(16)

        try {
            unpack25519(x, uCoordinate)
            x.copyInto(b)

            for (i in 254 downTo 0) {
                val r = ((z[i ushr 3].toInt() ushr (i and 7)) and 1).toLong()
                sel25519(a, b, r)
                sel25519(c, d, r)
                add(e, a, c)
                sub(a, a, c)
                add(c, b, d)
                sub(b, b, d)
                sqr(d, e)
                sqr(f, a)
                mul(a, c, a)
                mul(c, b, e)
                add(e, a, c)
                sub(a, a, c)
                sqr(b, a)
                sub(c, d, f)
                mul(a, c, C121665)
                add(a, a, d)
                mul(c, c, a)
                mul(a, d, f)
                mul(d, b, x)
                sqr(b, e)
                sel25519(a, b, r)
                sel25519(c, d, r)
            }

            inv25519(c, c)
            mul(a, a, c)

            val output = ByteArray(KEY_LENGTH)
            pack25519(output, a)

            // Reject low-order points yielding an all-zero shared secret (constant-time).
            var diff = 0
            for (i in 0 until KEY_LENGTH) {
                diff = diff or (output[i].toInt() and 0xFF)
            }
            if (diff == 0) {
                output.fill(0)
                throw GeneralSecurityException("X25519 produced an all-zero low-order shared secret.")
            }

            return output
        } finally {
            z.fill(0)
            a.fill(0)
            b.fill(0)
            c.fill(0)
            d.fill(0)
            e.fill(0)
            f.fill(0)
            x.fill(0)
        }
    }

    private fun clampScalar(z: ByteArray) {
        z[0] = (z[0].toInt() and 248).toByte()
        z[31] = ((z[31].toInt() and 127) or 64).toByte()
    }

    private fun unpack25519(o: LongArray, n: ByteArray) {
        for (i in 0 until 16) {
            val lo = n[2 * i].toInt() and 0xFF
            val hi = n[2 * i + 1].toInt() and 0xFF
            o[i] = (lo + (hi shl 8)).toLong()
        }
        o[15] = o[15] and 0x7fffL
    }

    private fun carry25519(o: LongArray) {
        for (i in 0 until 16) {
            o[i] += 1L shl 16
            val c = o[i] shr 16
            if (i < 15) {
                o[i + 1] += c - 1L
            } else {
                o[0] += 38L * (c - 1L)
            }
            o[i] -= c shl 16
        }
    }

    private fun sel25519(p: LongArray, q: LongArray, b: Long) {
        val c = -(b and 1L)
        for (i in 0 until 16) {
            val t = c and (p[i] xor q[i])
            p[i] = p[i] xor t
            q[i] = q[i] xor t
        }
    }

    private fun pack25519(o: ByteArray, n: LongArray) {
        val t = n.copyOf()
        val m = LongArray(16)
        try {
            carry25519(t)
            carry25519(t)
            carry25519(t)
            repeat(2) {
                m[0] = t[0] - 0xffedL
                for (i in 1 until 15) {
                    m[i] = t[i] - 0xffffL - ((m[i - 1] shr 16) and 1L)
                    m[i - 1] = m[i - 1] and 0xffffL
                }
                m[15] = t[15] - 0x7fffL - ((m[14] shr 16) and 1L)
                val b = (m[15] shr 16) and 1L
                m[14] = m[14] and 0xffffL
                sel25519(t, m, 1L - b)
            }
            for (i in 0 until 16) {
                o[2 * i] = (t[i] and 0xffL).toByte()
                o[2 * i + 1] = ((t[i] shr 8) and 0xffL).toByte()
            }
        } finally {
            t.fill(0)
            m.fill(0)
        }
    }

    private fun add(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0 until 16) o[i] = a[i] + b[i]
    }

    private fun sub(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0 until 16) o[i] = a[i] - b[i]
    }

    private fun mul(o: LongArray, a: LongArray, b: LongArray) {
        val t = LongArray(31)
        try {
            for (i in 0 until 16) {
                for (j in 0 until 16) {
                    t[i + j] += a[i] * b[j]
                }
            }
            for (i in 0 until 15) {
                t[i] += 38L * t[i + 16]
            }
            for (i in 0 until 16) o[i] = t[i]
            carry25519(o)
            carry25519(o)
        } finally {
            t.fill(0)
        }
    }

    private fun sqr(o: LongArray, a: LongArray) = mul(o, a, a)

    private fun inv25519(o: LongArray, i: LongArray) {
        val c = i.copyOf()
        try {
            for (a in 253 downTo 0) {
                sqr(c, c)
                if (a != 2 && a != 4) {
                    mul(c, c, i)
                }
            }
            c.copyInto(o)
        } finally {
            c.fill(0)
        }
    }
}

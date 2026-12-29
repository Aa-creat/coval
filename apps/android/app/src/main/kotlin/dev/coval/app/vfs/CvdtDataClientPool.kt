package dev.coval.app.vfs

import android.os.SystemClock
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.core.transport.CovalFsError
import dev.coval.core.transport.CvdtHandshakeStatus
import dev.coval.core.transport.CvdtProtocol
import dev.coval.core.transport.CvdtSessionCredentials
import dev.coval.core.transport.CvdtWriteFlags
import dev.coval.core.transport.DataChunkFlags
import dev.coval.core.transport.DataChunkHeader
import dev.coval.core.transport.DataTransportProfile
import dev.coval.core.transport.LanTlsClient
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

data class CvdtReadResult(val ok: Boolean, val error: Int, val data: ByteArray, val eof: Boolean)
data class PeerDataEndpoint(val peerId: String, val host: String, val port: Int, val creds: CvdtSessionCredentials)

/**
 * High-speed CVDT binary data client pool for Android.
 * Features: 1-4 warm mTLS data connections per peer, full-duplex frame draining,
 * 16 MiB (64 * 256 KiB) versioned RAM LRU cache (peerId, path, size, mtime, blockIndex),
 * Singleflight dedup, 64 KiB light head-read, sequential read-ahead (N+2, N+3),
 * and instant CANCEL_REQ preemption on seek/release.
 */
object CvdtDataClientPool {
    private const val MAX_CACHE_BLOCKS = 64 // 64 * 256 KiB = 16 MiB
    private const val MAX_STREAM_BUFFER_BYTES = 16 * 1024 * 1024
    private const val CONN_IDLE_TIMEOUT_MS = 60_000L
    internal val TRANSIENT_RETRY_BACKOFF_MS = longArrayOf(100L, 300L, 800L)
    internal fun isTransientError(error: Int): Boolean =
        error == CovalFsError.ESTALE || error == CovalFsError.ETIMEDOUT || error == CovalFsError.EBUSY
    private val ioPool = Executors.newCachedThreadPool()
    private val endpoints = ConcurrentHashMap<String, PeerDataEndpoint>()
    private val peerConns = ConcurrentHashMap<String, MutableList<PooledConn>>()
    private val inflightReads = ConcurrentHashMap<BlockCacheKey, CompletableFuture<CvdtReadResult>>()
    private val seqTrackers = ConcurrentHashMap<String, AtomicLong>()
    private val activePrefetchStreams = ConcurrentHashMap<String, ConcurrentHashMap<Int, PooledConn>>()
    private val nextStreamId = AtomicInteger(2) // Even IDs

    private val cacheLock = Any()
    private val lruCache = object : LinkedHashMap<BlockCacheKey, Pair<ByteArray, Boolean>>(MAX_CACHE_BLOCKS + 1, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<BlockCacheKey, Pair<ByteArray, Boolean>>?): Boolean = size > MAX_CACHE_BLOCKS
    }

    fun registerEndpoint(peerId: String, host: String, port: Int, creds: CvdtSessionCredentials) {
        endpoints[peerId] = PeerDataEndpoint(peerId, host, port, creds)
        CvdtDataServer.registerSession(peerId, creds)
    }

    fun unregisterEndpoint(peerId: String, expectedCreds: CvdtSessionCredentials? = null) {
        if (expectedCreds != null) {
            val current = endpoints[peerId]
            if (current != null && current.creds !== expectedCreds) return
        }
        endpoints.remove(peerId)
        CvdtDataServer.unregisterSession(peerId)
        peerConns.remove(peerId)?.let { list ->
            synchronized(list) { list.forEach { it.close() }; list.clear() }
        }
        val prefix = "$peerId:"
        seqTrackers.keys.removeIf { it.startsWith(prefix) }
        activePrefetchStreams.keys.removeIf { it.startsWith(prefix) }
    }

    fun hasEndpoint(peerId: String): Boolean = endpoints.containsKey(peerId)

    fun getEndpoint(peerId: String): Pair<String, Int>? =
        endpoints[peerId]?.let { it.host to it.port }

    fun readBlocking(
        peerId: String,
        posixPath: String,
        offset: Long,
        length: Int,
        knownSize: Long,
        knownMtimeMs: Long,
        priority: Int = 0
    ): CvdtReadResult {
        if (length <= 0 || offset < 0L) return CvdtReadResult(false, CovalFsError.EINVAL, ByteArray(0), true)
        val profile = DataTransportProfile.LAN_DEFAULT
        if (offset == 0L && length <= CvdtProtocol.LIGHT_HEAD_READ_THRESHOLD_BYTES) {
            return executeRawReadWithRetry(peerId, posixPath, 0L, length, priority)
        }

        val blockSize = profile.maxChunkSize
        val startBlock = offset / blockSize
        val endBlock = (offset + length - 1) / blockSize
        if (seqTrackers.size > 2048) seqTrackers.clear()
        val tracker = seqTrackers.computeIfAbsent("$peerId:$posixPath") { AtomicLong(-100L) }
        val prevBlock = tracker.getAndSet(startBlock)
        val isSequential = startBlock == prevBlock || startBlock == prevBlock + 1
        if (!isSequential) {
            cancelActiveReads(peerId, posixPath)
        }

        val out = ByteArrayOutputStream(length)
        var eof = false
        for (b in startBlock..endBlock) {
            val blkRes = readBlockSingleflight(peerId, posixPath, b, blockSize, knownSize, knownMtimeMs, priority)
            if (!blkRes.ok) return blkRes
            val blkStart = b * blockSize
            val relStart = (offset - blkStart).coerceAtLeast(0L).toInt()
            val avail = (blkRes.data.size - relStart).coerceAtLeast(0)
            val need = minOf(avail, length - out.size())
            if (need > 0) out.write(blkRes.data, relStart, need)
            if (blkRes.eof || blkRes.data.size < blockSize) { eof = true; break }
        }

        if (isSequential && !eof && profile.prefetchBlocks > 0) {
            for (p in 1..profile.prefetchBlocks) {
                val nextBlk = endBlock + p
                if (knownSize > 0L && nextBlk * blockSize >= knownSize) break
                ioPool.execute {
                    runCatching { readBlockSingleflight(peerId, posixPath, nextBlk, blockSize, knownSize, knownMtimeMs, priority = 100) }
                }
            }
        }
        return CvdtReadResult(true, CovalFsError.OK, out.toByteArray(), eof)
    }

    fun writeBlocking(peerId: String, posixPath: String, offset: Long, data: ByteArray, flags: Int = CvdtWriteFlags.NONE): Int {
        invalidatePath(peerId, posixPath)
        var pos = 0
        do {
            val sliceLen = minOf(data.size - pos, DataChunkHeader.MAX_CHUNK_PAYLOAD_BYTES.toInt())
            val slice = if (pos == 0 && sliceLen == data.size) data else data.copyOfRange(pos, pos + sliceLen)
            val sliceOffset = offset + pos
            val chunkFlags = if (pos == 0) flags else (flags and CvdtWriteFlags.CREATE_TRUNCATE.inv())
            val err = executeMutateWithRetry(peerId) { sid ->
                CvdtProtocol.buildWriteReq(sid, chunkFlags, sliceOffset, posixPath, slice)
            }
            if (err != CovalFsError.OK) return err
            pos += sliceLen
        } while (pos < data.size)
        return CovalFsError.OK
    }

    fun truncateBlocking(peerId: String, posixPath: String, newSize: Long): Int {
        invalidatePath(peerId, posixPath)
        return executeMutateWithRetry(peerId) { sid -> CvdtProtocol.buildTruncateReq(sid, newSize, posixPath) }
    }

    fun flushCloseBlocking(peerId: String, posixPath: String): Int =
        executeMutateWithRetry(peerId) { sid -> CvdtProtocol.buildFlushCloseReq(sid, posixPath) }

    private fun executeMutateWithRetry(peerId: String, frameBuilder: (Int) -> ByteArray): Int {
        var lastErr = CovalFsError.ESTALE
        for (attempt in 0..TRANSIENT_RETRY_BACKOFF_MS.size) {
            if (!hasEndpoint(peerId)) return CovalFsError.ESTALE
            val conn = acquireConn(peerId)
            if (conn != null) {
                val sid = nextId()
                val res = conn.executeStream(sid, frameBuilder(sid))
                if (res.ok) return CovalFsError.OK
                lastErr = res.error
                if (!isTransientError(lastErr)) return lastErr
                if (lastErr == CovalFsError.ESTALE || lastErr == CovalFsError.ETIMEDOUT) evictConn(peerId, conn, forceClose = lastErr == CovalFsError.ESTALE)
            } else {
                lastErr = CovalFsError.ESTALE
            }
            if (attempt < TRANSIENT_RETRY_BACKOFF_MS.size && hasEndpoint(peerId)) {
                try {
                    Thread.sleep(TRANSIENT_RETRY_BACKOFF_MS[attempt])
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return lastErr
                }
            }
        }
        return lastErr
    }

    private fun evictConn(peerId: String, conn: PooledConn, forceClose: Boolean) {
        peerConns[peerId]?.let { list -> synchronized(list) { list.remove(conn) } }
        if (forceClose) conn.close() else conn.retire()
    }

    fun cancelActiveReads(peerId: String, posixPath: String) {
        val map = activePrefetchStreams["$peerId:$posixPath"] ?: return
        map.keys.toList().forEach { sid ->
            map.remove(sid)?.let { conn -> ioPool.execute { conn.sendCancel(sid) } }
        }
    }

    fun invalidatePath(peerId: String, posixPath: String) {
        synchronized(cacheLock) {
            val iter = lruCache.keys.iterator()
            while (iter.hasNext()) {
                val k = iter.next()
                if (k.peerId == peerId && k.posixPath == posixPath) iter.remove()
            }
        }
    }

    private fun readBlockSingleflight(
        peerId: String, posixPath: String, blockIndex: Long, blockSize: Int, knownSize: Long, knownMtimeMs: Long, priority: Int
    ): CvdtReadResult {
        val key = BlockCacheKey(peerId, posixPath, knownSize, knownMtimeMs, blockIndex)
        synchronized(cacheLock) {
            lruCache[key]?.let { (bytes, eof) -> return CvdtReadResult(true, CovalFsError.OK, bytes, eof) }
        }
        val created = CompletableFuture<CvdtReadResult>()
        val existing = inflightReads.putIfAbsent(key, created)
        if (existing != null) {
            return runCatching { existing.get(8_000L, TimeUnit.MILLISECONDS) }
                .getOrElse { CvdtReadResult(false, CovalFsError.ETIMEDOUT, ByteArray(0), true) }
        }
        return try {
            val res = executeRawReadWithRetry(peerId, posixPath, blockIndex * blockSize, blockSize, priority)
            if (res.ok) synchronized(cacheLock) { lruCache[key] = res.data to res.eof }
            created.complete(res)
            res
        } catch (_: Throwable) {
            val errRes = CvdtReadResult(false, CovalFsError.EIO, ByteArray(0), true)
            created.complete(errRes)
            errRes
        } finally {
            inflightReads.remove(key, created)
        }
    }

    private fun executeRawReadWithRetry(peerId: String, posixPath: String, offset: Long, length: Int, priority: Int): CvdtReadResult {
        val trackPrefetch = priority >= 100
        if (trackPrefetch && activePrefetchStreams.size > 2048) activePrefetchStreams.clear()
        val streamMap = if (trackPrefetch) activePrefetchStreams.computeIfAbsent("$peerId:$posixPath") { ConcurrentHashMap() } else null
        val maxAttempts = if (trackPrefetch) 2 else TRANSIENT_RETRY_BACKOFF_MS.size + 1
        var lastErr = CovalFsError.ESTALE
        for (attempt in 0 until maxAttempts) {
            if (!hasEndpoint(peerId)) return CvdtReadResult(false, CovalFsError.ESTALE, ByteArray(0), true)
            val conn = acquireConn(peerId)
            if (conn != null) {
                val sid = nextId()
                streamMap?.put(sid, conn)
                try {
                    val res = conn.executeStream(sid, CvdtProtocol.buildReadReq(sid, priority, offset, length, posixPath))
                    if (res.ok) return res
                    lastErr = res.error
                    if (!isTransientError(lastErr)) return res
                    if (lastErr == CovalFsError.ESTALE || lastErr == CovalFsError.ETIMEDOUT) evictConn(peerId, conn, forceClose = lastErr == CovalFsError.ESTALE)
                } finally {
                    streamMap?.remove(sid)
                }
            } else {
                lastErr = CovalFsError.ESTALE
            }
            if (attempt + 1 < maxAttempts && hasEndpoint(peerId)) {
                val delayMs = TRANSIENT_RETRY_BACKOFF_MS[minOf(attempt, TRANSIENT_RETRY_BACKOFF_MS.lastIndex)]
                try {
                    Thread.sleep(delayMs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return CvdtReadResult(false, lastErr, ByteArray(0), true)
                }
            }
        }
        return CvdtReadResult(false, lastErr, ByteArray(0), true)
    }

    private fun acquireConn(peerId: String): PooledConn? {
        val ep = endpoints[peerId] ?: return null
        val list = peerConns.computeIfAbsent(peerId) { ArrayList() }
        var chosen: PooledConn?
        var shouldDial = false
        synchronized(list) {
            val now = SystemClock.elapsedRealtime()
            val it = list.iterator()
            while (it.hasNext()) {
                val c = it.next()
                if (c.retiring) {
                    if (c.inflightCount == 0) c.close()
                    it.remove()
                } else if (!c.isAlive || (c.inflightCount == 0 && now - c.lastUsedMonoMs > CONN_IDLE_TIMEOUT_MS)) {
                    c.close()
                    it.remove()
                }
            }
            chosen = list.minByOrNull { it.inflightCount }
            if (chosen == null || (chosen!!.inflightCount > 0 && list.size < maxOf(DataTransportProfile.LAN_DEFAULT.maxConcurrentConns, 6))) {
                shouldDial = true
            }
        }
        if (!shouldDial && chosen != null) return chosen
        return runCatching {
            val identity = AndroidIdentityStore.loadOrCreate()
            val tls = LanTlsClient.connect(ep.host, ep.port, identity.keyManagers, expectedRemoteDeviceId = peerId, timeoutMs = 8_000)
            tls.setReadTimeout(0)
            tls.rawOutputStream.write(CvdtProtocol.buildHandshake(ep.creds))
            tls.rawOutputStream.flush()
            val ack = ByteArray(CvdtProtocol.HANDSHAKE_ACK_BYTES)
            if (!CvdtProtocol.readExact(tls.rawInputStream, ack) || ack[0] != CvdtHandshakeStatus.OK) {
                tls.close()
                return chosen
            }
            val created = PooledConn(tls)
            val maxConns = maxOf(DataTransportProfile.LAN_DEFAULT.maxConcurrentConns, 6)
            var accepted = false
            var fallback: PooledConn? = null
            synchronized(list) {
                if (endpoints[peerId]?.creds === ep.creds && peerConns[peerId] === list && list.size < maxConns) {
                    list.add(created)
                    accepted = true
                } else {
                    fallback = list.minByOrNull { it.inflightCount }
                }
            }
            if (!accepted) {
                created.close()
                return fallback
            }
            created
        }.getOrElse { chosen }
    }

    private fun nextId(): Int = nextStreamId.addAndGet(2) and 0x7FFFFFFF

    private data class BlockCacheKey(val peerId: String, val posixPath: String, val fileSize: Long, val mtimeMs: Long, val blockIndex: Long)

    private class PooledConn(private val tls: LanTlsClient) {
        private val writeLock = Any()
        private val pending = ConcurrentHashMap<Int, PendingStream>()
        @Volatile var isAlive = true
        @Volatile var retiring = false
        @Volatile var lastUsedMonoMs = SystemClock.elapsedRealtime()
        val inflightCount: Int get() = pending.size

        init { ioPool.execute { readLoop() } }

        fun executeStream(streamId: Int, reqFrame: ByteArray): CvdtReadResult {
            lastUsedMonoMs = SystemClock.elapsedRealtime()
            val p = PendingStream()
            pending[streamId] = p
            return try {
                synchronized(writeLock) {
                    tls.rawOutputStream.write(reqFrame)
                    tls.rawOutputStream.flush()
                }
                p.future.get(8_000L, TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                ioPool.execute { sendCancel(streamId) }
                CvdtReadResult(false, CovalFsError.ETIMEDOUT, ByteArray(0), true)
            } catch (_: Exception) {
                isAlive = false
                CvdtReadResult(false, CovalFsError.ESTALE, ByteArray(0), true)
            } finally {
                pending.remove(streamId)
                lastUsedMonoMs = SystemClock.elapsedRealtime()
                if (retiring && pending.isEmpty()) close()
            }
        }

        fun sendCancel(streamId: Int) {
            pending.remove(streamId)?.future?.complete(CvdtReadResult(false, CovalFsError.EIO, ByteArray(0), true))
            if (!isAlive) return
            runCatching {
                synchronized(writeLock) {
                    tls.rawOutputStream.write(CvdtProtocol.buildCancelReq(streamId))
                    tls.rawOutputStream.flush()
                }
            }
        }

        private fun readLoop() {
            val hdrBuf = ByteArray(DataChunkHeader.SIZE_BYTES)
            try {
                while (isAlive && CvdtProtocol.readExact(tls.rawInputStream, hdrBuf)) {
                    val hdr = DataChunkHeader.decode(hdrBuf)
                    val lenLong = hdr.payloadLen.toLong()
                    if (lenLong < 0L || lenLong > DataChunkHeader.MAX_CHUNK_PAYLOAD_BYTES.toLong()) break
                    val len = lenLong.toInt()
                    val p = pending[hdr.streamId.toInt()]
                    if (p == null) {
                        if (len > 0) CvdtProtocol.discardExact(tls.rawInputStream, len)
                        continue
                    }
                    val payload = if (len > 0) ByteArray(len) else ByteArray(0)
                    if (len > 0 && !CvdtProtocol.readExact(tls.rawInputStream, payload)) break
                    val flags = hdr.flags.toInt()
                    when {
                        (flags and DataChunkFlags.ERR) != 0 -> {
                            val code = if (payload.size >= 4) ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN).int else CovalFsError.EIO
                            p.future.complete(CvdtReadResult(false, code, ByteArray(0), true))
                        }
                        (flags and DataChunkFlags.RST_CANCEL) != 0 -> {
                            p.future.complete(CvdtReadResult(false, CovalFsError.EIO, ByteArray(0), true))
                        }
                        else -> {
                            if (len > 0) {
                                if (p.buf.size() + len > MAX_STREAM_BUFFER_BYTES) break
                                p.buf.write(payload)
                            }
                            if ((flags and DataChunkFlags.FIN) != 0) {
                                val isEof = (flags and DataChunkFlags.EOF) != 0 || len == 0
                                p.future.complete(CvdtReadResult(true, CovalFsError.OK, p.buf.toByteArray(), isEof))
                            }
                        }
                    }
                }
            } catch (_: Exception) {
            } finally {
                isAlive = false
                pending.values.forEach { it.future.complete(CvdtReadResult(false, CovalFsError.ESTALE, ByteArray(0), true)) }
                pending.clear()
                runCatching { tls.close() }
            }
        }

        fun retire() { retiring = true; if (pending.isEmpty()) close() }
        fun close() { isAlive = false; runCatching { tls.close() } }
        private class PendingStream {
            val buf = ByteArrayOutputStream()
            val future = CompletableFuture<CvdtReadResult>()
        }
    }
}

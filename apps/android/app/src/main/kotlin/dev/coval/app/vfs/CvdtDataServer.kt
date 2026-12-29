package dev.coval.app.vfs

import android.os.SystemClock
import dev.coval.app.service.AndroidLocalVfsHandler
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.core.transport.CovalFsError
import dev.coval.core.transport.CvdtHandshakeStatus
import dev.coval.core.transport.CvdtOp
import dev.coval.core.transport.CvdtProtocol
import dev.coval.core.transport.CvdtSessionCredentials
import dev.coval.core.transport.CvdtWriteFlags
import dev.coval.core.transport.DataChunkFlags
import dev.coval.core.transport.DataChunkHeader
import java.io.BufferedOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * High-throughput zero-JSON/zero-Base64 CVDT binary server on Android.
 * Decouples reader loop from async streaming writers so CANCEL_REQ preempts in-flight streams,
 * maintains a 24-slot short-TTL read-only FD pool to avoid MediaProvider FUSE open/close overhead,
 * and closes all writable FDs immediately when the data connection drops.
 */
object CvdtDataServer {
    private const val MAX_READ_FD_POOL = 24
    private const val MAX_WRITE_FD_POOL = 16
    private const val MAX_READ_REQUEST_BYTES = 16 * 1024 * 1024
    private const val MAX_PATH_BYTES = 4096
    private const val MAX_CONCURRENT_READS = 16
    private const val READ_FD_IDLE_TTL_MS = 8_000L
    private val workerPool = Executors.newCachedThreadPool()
    private val activeCredentials = ConcurrentHashMap<String, CvdtSessionCredentials>()

    fun registerSession(peerId: String, creds: CvdtSessionCredentials) {
        activeCredentials[peerId] = creds
    }

    fun unregisterSession(peerId: String) {
        activeCredentials.remove(peerId)
    }

    fun getSession(peerId: String): CvdtSessionCredentials? = activeCredentials[peerId]

    fun handleConnection(peerId: String, input: InputStream, output: OutputStream) {
        val rest = ByteArray(CvdtProtocol.HANDSHAKE_BYTES - 4)
        if (!CvdtProtocol.readExact(input, rest)) return

        val protoVer = rest[0]
        val sessionId16 = rest.copyOfRange(1, 17)
        val poolToken32 = rest.copyOfRange(17, 49)
        val status = validateHandshake(peerId, protoVer, sessionId16, poolToken32)
        output.write(byteArrayOf(status, 0, 0, 0))
        output.flush()
        if (status != CvdtHandshakeStatus.OK) return

        val bufferedOut = BufferedOutputStream(output, DataChunkHeader.MAX_CHUNK_PAYLOAD_BYTES.toInt() + DataChunkHeader.SIZE_BYTES)
        val writeLock = Any()
        val readConcurrency = Semaphore(MAX_CONCURRENT_READS)
        val closed = AtomicBoolean(false)
        val activeReadStreams = ConcurrentHashMap.newKeySet<Int>()
        val cancelledStreams = ConcurrentHashMap<Int, Boolean>()
        val readPool = ConcurrentHashMap<String, PooledReadRaf>()
        val writeHandles = ConcurrentHashMap<String, RandomAccessFile>()

        try {
            val opBuf = ByteArray(5)
            while (CvdtProtocol.readExact(input, opBuf)) {
                val op = opBuf[0]
                val streamId = ByteBuffer.wrap(opBuf, 1, 4).order(ByteOrder.BIG_ENDIAN).int
                when (op) {
                    CvdtOp.CANCEL_REQ -> if (activeReadStreams.contains(streamId) && cancelledStreams.size < 4096) cancelledStreams[streamId] = true
                    CvdtOp.READ_REQ -> if (!dispatchReadReq(input, bufferedOut, streamId, writeLock, readConcurrency, closed, activeReadStreams, cancelledStreams, readPool)) break
                    CvdtOp.WRITE_REQ -> if (!handleWriteReq(input, bufferedOut, streamId, writeLock, readPool, writeHandles)) break
                    CvdtOp.TRUNCATE_REQ -> if (!handleTruncateReq(input, bufferedOut, streamId, writeLock, readPool, writeHandles)) break
                    CvdtOp.FLUSH_CLOSE_REQ -> if (!handleFlushCloseReq(input, bufferedOut, streamId, writeLock, writeHandles)) break
                    else -> break
                }
            }
        } catch (_: Exception) {
        } finally {
            closed.set(true)
            cancelledStreams.clear()
            writeHandles.values.forEach { raf -> runCatching { raf.fd.sync(); raf.close() } }
            writeHandles.clear()
            readPool.values.forEach { h -> runCatching { h.release() } }
            readPool.clear()
        }
    }

    private fun validateHandshake(peerId: String, protoVer: Byte, sessionId16: ByteArray, poolToken32: ByteArray): Byte {
        if (protoVer != CvdtProtocol.PROTO_VERSION) return CvdtHandshakeStatus.ERR_VER
        val expected = activeCredentials[peerId] ?: return CvdtHandshakeStatus.ERR_STALE_SESSION
        if (!MessageDigest.isEqual(expected.sessionId16, sessionId16)) return CvdtHandshakeStatus.ERR_STALE_SESSION
        if (!MessageDigest.isEqual(expected.poolToken32, poolToken32)) return CvdtHandshakeStatus.ERR_AUTH
        return CvdtHandshakeStatus.OK
    }

    private fun dispatchReadReq(
        input: InputStream,
        output: OutputStream,
        streamId: Int,
        writeLock: Any,
        readConcurrency: Semaphore,
        closed: AtomicBoolean,
        activeReadStreams: MutableSet<Int>,
        cancelledStreams: ConcurrentHashMap<Int, Boolean>,
        readPool: ConcurrentHashMap<String, PooledReadRaf>
    ): Boolean {
        val hdr = ByteArray(16)
        if (!CvdtProtocol.readExact(input, hdr)) return false
        val bb = ByteBuffer.wrap(hdr).order(ByteOrder.BIG_ENDIAN)
        val priority = bb.short.toInt() and 0xFFFF
        val offset = bb.long
        val length = bb.int
        val pathLen = bb.short.toInt() and 0xFFFF
        if (pathLen == 0 || pathLen > MAX_PATH_BYTES) {
            sendError(output, writeLock, streamId, 0L, priority, CovalFsError.EINVAL)
            return false
        }
        val pathBuf = ByteArray(pathLen)
        if (!CvdtProtocol.readExact(input, pathBuf)) return false
        val posixPath = AndroidSynergyHub.normalizeSafePosixPath(String(pathBuf, StandardCharsets.UTF_8))

        // Non-blocking acquire so the main reader loop stays free to process CANCEL_REQ immediately.
        if (!readConcurrency.tryAcquire()) {
            sendError(output, writeLock, streamId, offset.coerceAtLeast(0L), priority, CovalFsError.EBUSY)
            return true
        }
        activeReadStreams.add(streamId)
        workerPool.execute {
            var handle: PooledReadRaf? = null
            try {
                if (closed.get()) return@execute
                val file = AndroidLocalVfsHandler.resolveAndroidRootFile(posixPath, allowReadOnlyAlias = true)
                if (file == null || !file.isFile) {
                    sendError(output, writeLock, streamId, offset.coerceAtLeast(0L), priority, CovalFsError.ENOENT)
                    return@execute
                }
                if (length <= 0 || length > MAX_READ_REQUEST_BYTES || offset < 0L) {
                    sendError(output, writeLock, streamId, 0L, priority, CovalFsError.EINVAL)
                    return@execute
                }
                handle = acquireReadRaf(readPool, file, closed)
                var remaining = length
                var cursor = offset
                val chunkBuf = ByteArray(minOf(length, DataChunkHeader.MAX_CHUNK_PAYLOAD_BYTES.toInt()))
                while (remaining > 0) {
                    if (cancelledStreams.remove(streamId) != null) {
                        sendChunk(output, writeLock, DataChunkHeader(streamId.toUInt(), cursor.toULong(), priority.toUShort(), DataChunkFlags.RST_CANCEL.toUShort(), 0u), ByteArray(0), 0)
                        return@execute
                    }
                    val toRead = minOf(remaining, chunkBuf.size)
                    val (read, eof) = handle.readAt(cursor, chunkBuf, toRead)
                    val isFinal = eof || read == 0 || (remaining - read <= 0)
                    var flags = if (isFinal) DataChunkFlags.FIN else DataChunkFlags.NONE
                    if (eof) flags = flags or DataChunkFlags.EOF
                    sendChunk(output, writeLock, DataChunkHeader(streamId.toUInt(), cursor.toULong(), priority.toUShort(), flags.toUShort(), read.toUInt()), chunkBuf, read)
                    cursor += read
                    remaining -= read
                    if (isFinal) break
                }
            } catch (_: SecurityException) {
                sendError(output, writeLock, streamId, offset.coerceAtLeast(0L), priority, CovalFsError.EACCES)
            } catch (_: Exception) {
                sendError(output, writeLock, streamId, offset.coerceAtLeast(0L), priority, CovalFsError.EIO)
            } finally {
                handle?.release()
                activeReadStreams.remove(streamId)
                cancelledStreams.remove(streamId)
                readConcurrency.release()
            }
        }
        return true
    }

    private fun handleWriteReq(
        input: InputStream,
        output: OutputStream,
        streamId: Int,
        writeLock: Any,
        readPool: ConcurrentHashMap<String, PooledReadRaf>,
        writeHandles: ConcurrentHashMap<String, RandomAccessFile>
    ): Boolean {
        val hdr = ByteArray(16)
        if (!CvdtProtocol.readExact(input, hdr)) return false
        val bb = ByteBuffer.wrap(hdr).order(ByteOrder.BIG_ENDIAN)
        val wFlags = bb.short.toInt() and 0xFFFF
        val offset = bb.long
        val dataLen = bb.int
        val pathLen = bb.short.toInt() and 0xFFFF
        if (dataLen < 0 || dataLen > DataChunkHeader.MAX_CHUNK_PAYLOAD_BYTES.toInt() || pathLen == 0 || pathLen > MAX_PATH_BYTES) {
            sendError(output, writeLock, streamId, 0L, 0, CovalFsError.EINVAL)
            return false // Close connection to prevent stream desync
        }
        val pathBuf = ByteArray(pathLen)
        if (!CvdtProtocol.readExact(input, pathBuf)) return false
        val dataBuf = ByteArray(dataLen)
        if (dataLen > 0 && !CvdtProtocol.readExact(input, dataBuf)) return false

        val file = AndroidLocalVfsHandler.resolveAndroidRootFile(AndroidSynergyHub.normalizeSafePosixPath(String(pathBuf, StandardCharsets.UTF_8)))
        if (file == null || offset < 0L) {
            sendError(output, writeLock, streamId, 0L, 0, CovalFsError.EINVAL)
            return true
        }
        try {
            readPool.remove(file.absolutePath)?.release()
            file.parentFile?.mkdirs()
            val raf = getOrOpenWriteRaf(writeHandles, file)
            synchronized(raf) {
                if ((wFlags and CvdtWriteFlags.CREATE_TRUNCATE) != 0 && offset == 0L) raf.setLength(0L)
                raf.seek(offset)
                if (dataLen > 0) raf.write(dataBuf, 0, dataLen)
                if ((wFlags and CvdtWriteFlags.FLUSH) != 0) raf.fd.sync()
            }
            sendChunk(output, writeLock, DataChunkHeader(streamId.toUInt(), offset.toULong(), 0u, DataChunkFlags.FIN.toUShort(), 0u), ByteArray(0), 0)
        } catch (_: Exception) {
            sendError(output, writeLock, streamId, offset.coerceAtLeast(0L), 0, CovalFsError.EIO)
        }
        return true
    }

    private fun handleTruncateReq(
        input: InputStream,
        output: OutputStream,
        streamId: Int,
        writeLock: Any,
        readPool: ConcurrentHashMap<String, PooledReadRaf>,
        writeHandles: ConcurrentHashMap<String, RandomAccessFile>
    ): Boolean {
        val hdr = ByteArray(10)
        if (!CvdtProtocol.readExact(input, hdr)) return false
        val bb = ByteBuffer.wrap(hdr).order(ByteOrder.BIG_ENDIAN)
        val newSize = bb.long
        val pathLen = bb.short.toInt() and 0xFFFF
        if (pathLen == 0 || pathLen > MAX_PATH_BYTES) {
            sendError(output, writeLock, streamId, 0L, 0, CovalFsError.EINVAL)
            return false
        }
        val pathBuf = ByteArray(pathLen)
        if (!CvdtProtocol.readExact(input, pathBuf)) return false
        val file = AndroidLocalVfsHandler.resolveAndroidRootFile(AndroidSynergyHub.normalizeSafePosixPath(String(pathBuf, StandardCharsets.UTF_8)))
        if (file == null || newSize < 0L) {
            sendError(output, writeLock, streamId, 0L, 0, CovalFsError.EINVAL)
            return true
        }
        try {
            readPool.remove(file.absolutePath)?.release()
            val raf = getOrOpenWriteRaf(writeHandles, file)
            synchronized(raf) { raf.setLength(newSize) }
            sendChunk(output, writeLock, DataChunkHeader(streamId.toUInt(), newSize.toULong(), 0u, DataChunkFlags.FIN.toUShort(), 0u), ByteArray(0), 0)
        } catch (_: Exception) {
            sendError(output, writeLock, streamId, 0L, 0, CovalFsError.EIO)
        }
        return true
    }

    private fun handleFlushCloseReq(
        input: InputStream,
        output: OutputStream,
        streamId: Int,
        writeLock: Any,
        writeHandles: ConcurrentHashMap<String, RandomAccessFile>
    ): Boolean {
        val lenBuf = ByteArray(2)
        if (!CvdtProtocol.readExact(input, lenBuf)) return false
        val pathLen = ByteBuffer.wrap(lenBuf).order(ByteOrder.BIG_ENDIAN).short.toInt() and 0xFFFF
        if (pathLen == 0 || pathLen > MAX_PATH_BYTES) {
            sendError(output, writeLock, streamId, 0L, 0, CovalFsError.EINVAL)
            return false
        }
        val pathBuf = ByteArray(pathLen)
        if (!CvdtProtocol.readExact(input, pathBuf)) return false
        val file = AndroidLocalVfsHandler.resolveAndroidRootFile(AndroidSynergyHub.normalizeSafePosixPath(String(pathBuf, StandardCharsets.UTF_8)))
        if (file != null) {
            writeHandles.remove(file.absolutePath)?.let { raf -> runCatching { synchronized(raf) { raf.fd.sync() }; raf.close() } }
        }
        sendChunk(output, writeLock, DataChunkHeader(streamId.toUInt(), 0uL, 0u, DataChunkFlags.FIN.toUShort(), 0u), ByteArray(0), 0)
        return true
    }

    private fun acquireReadRaf(pool: ConcurrentHashMap<String, PooledReadRaf>, file: File, closed: AtomicBoolean): PooledReadRaf {
        if (closed.get()) return PooledReadRaf(file)
        val now = SystemClock.elapsedRealtime()
        if (pool.size >= MAX_READ_FD_POOL && !pool.containsKey(file.absolutePath)) {
            pool.entries.forEach { (k, v) ->
                if (now - v.lastAccessMonoMs > READ_FD_IDLE_TTL_MS) pool.remove(k)?.release()
            }
            while (pool.size >= MAX_READ_FD_POOL) {
                val oldestKey = pool.entries.minByOrNull { it.value.lastAccessMonoMs }?.key ?: break
                pool.remove(oldestKey)?.release()
            }
        }
        while (true) {
            if (closed.get()) return PooledReadRaf(file)
            val handle = pool.computeIfAbsent(file.absolutePath) { PooledReadRaf(file) }
            if (handle.tryAddRef()) {
                if (closed.get() && pool.remove(file.absolutePath, handle)) handle.release()
                return handle
            }
            pool.remove(file.absolutePath, handle)
        }
    }

    private fun getOrOpenWriteRaf(writeHandles: ConcurrentHashMap<String, RandomAccessFile>, file: File): RandomAccessFile {
        if (writeHandles.size >= MAX_WRITE_FD_POOL && !writeHandles.containsKey(file.absolutePath)) {
            writeHandles.keys.take(writeHandles.size - MAX_WRITE_FD_POOL + 1).forEach { k ->
                writeHandles.remove(k)?.let { raf -> runCatching { synchronized(raf) { raf.fd.sync() }; raf.close() } }
            }
        }
        return writeHandles.computeIfAbsent(file.absolutePath) { RandomAccessFile(file, "rw") }
    }

    private fun sendError(output: OutputStream, writeLock: Any, streamId: Int, offset: Long, priority: Int, errCode: Int) {
        val payload = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(errCode).array()
        val hdr = DataChunkHeader(streamId.toUInt(), offset.toULong(), priority.toUShort(), (DataChunkFlags.ERR or DataChunkFlags.FIN).toUShort(), 4u)
        runCatching { sendChunk(output, writeLock, hdr, payload, 4) }
    }

    private fun sendChunk(output: OutputStream, writeLock: Any, header: DataChunkHeader, payload: ByteArray, len: Int) {
        val hdrBytes = header.encode()
        synchronized(writeLock) {
            output.write(hdrBytes)
            if (len > 0) output.write(payload, 0, len)
            output.flush()
        }
    }

    private class PooledReadRaf(file: File) {
        private val raf = RandomAccessFile(file, "r")
        private val channel = raf.channel
        @Volatile private var cachedLength: Long = channel.size()
        private val refCount = AtomicInteger(1) // Pool ownership counts as 1
        @Volatile var lastAccessMonoMs: Long = SystemClock.elapsedRealtime()

        fun tryAddRef(): Boolean {
            while (true) {
                val cur = refCount.get()
                if (cur <= 0) return false
                if (refCount.compareAndSet(cur, cur + 1)) return true
            }
        }

        fun readAt(offset: Long, buf: ByteArray, count: Int): Pair<Int, Boolean> {
            lastAccessMonoMs = SystemClock.elapsedRealtime()
            var len = cachedLength
            if (offset + count > len) {
                len = channel.size()
                cachedLength = len
            }
            if (offset >= len) return 0 to true
            val bb = ByteBuffer.wrap(buf, 0, count)
            var total = 0
            while (bb.hasRemaining()) {
                val n = channel.read(bb, offset + total)
                if (n <= 0) return total to true
                total += n
            }
            return total to (offset + total >= len)
        }

        fun release() {
            if (refCount.decrementAndGet() == 0) {
                runCatching { raf.close() }
            }
        }
    }
}

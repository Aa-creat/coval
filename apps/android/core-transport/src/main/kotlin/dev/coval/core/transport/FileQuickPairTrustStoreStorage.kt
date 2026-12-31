package dev.coval.core.transport

import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Locale
import java.util.UUID

/**
 * Atomic file-backed [QuickPairTrustStorePersistence] for [QuickPairTrustStore] snapshots,
 * symmetric with Windows `FileTrustStorePersistence.cs` (#173, #116, #133).
 */
class FileQuickPairTrustStoreStorage(
    directory: File,
    trustedFileName: String = DEFAULT_TRUSTED_FILE_NAME,
    revokedFileName: String = DEFAULT_REVOKED_FILE_NAME,
) : QuickPairTrustStorePersistence {
    private val ioGate = Any()
    val directory: File = directory.absoluteFile
    val trustedFile: File
    val revokedFile: File

    init {
        val safeTrusted = validateFileName(trustedFileName, "trustedFileName")
        val safeRevoked = validateFileName(revokedFileName, "revokedFileName")
        require(!safeTrusted.equals(safeRevoked, ignoreCase = true)) {
            "trustedFileName and revokedFileName must be distinct."
        }
        trustedFile = File(this.directory, safeTrusted)
        revokedFile = File(this.directory, safeRevoked)
    }

    override fun saveTrusted(serializedTrusted: String) {
        writeAtomicUtf8(trustedFile, serializedTrusted)
    }

    override fun saveRevoked(serializedRevoked: String) {
        writeAtomicUtf8(revokedFile, serializedRevoked)
    }

    fun readTrustedRaw(): String = synchronized(ioGate) {
        if (trustedFile.isFile) trustedFile.readText(StandardCharsets.UTF_8) else ""
    }

    fun readRevokedRaw(): String = synchronized(ioGate) {
        if (revokedFile.isFile) revokedFile.readText(StandardCharsets.UTF_8) else ""
    }

    /**
     * Loads persisted trusted and revoked snapshots into [trustStore].
     * Delegates to [QuickPairTrustStore.loadSnapshot], ensuring revoked peers always override
     * trusted entries (fail-closed).
     */
    fun loadInto(trustStore: QuickPairTrustStore, loadedAtMonoMs: Long) {
        val (trustedText, revokedText) = synchronized(ioGate) {
            val t = if (trustedFile.isFile) trustedFile.readText(StandardCharsets.UTF_8) else ""
            val r = if (revokedFile.isFile) revokedFile.readText(StandardCharsets.UTF_8) else ""
            t to r
        }
        trustStore.loadSnapshot(trustedText, revokedText, loadedAtMonoMs)
    }

    private fun writeAtomicUtf8(target: File, content: String) {
        synchronized(ioGate) {
            if (!directory.exists()) {
                Files.createDirectories(directory.toPath())
            }
            val temp = File(directory, ".${target.name}.${UUID.randomUUID().toString().lowercase(Locale.ROOT)}.tmp")
            try {
                FileOutputStream(temp).use { fos ->
                    fos.write(content.toByteArray(StandardCharsets.UTF_8))
                    fos.flush()
                    fos.fd.sync()
                }
                try {
                    Files.move(
                        temp.toPath(),
                        target.toPath(),
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                } catch (_: AtomicMoveNotSupportedException) {
                    Files.move(
                        temp.toPath(),
                        target.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                }
            } finally {
                if (temp.exists()) {
                    runCatching { temp.delete() }
                }
            }
        }
    }

    companion object {
        const val DEFAULT_TRUSTED_FILE_NAME = "trusted-peers.txt"
        const val DEFAULT_REVOKED_FILE_NAME = "revoked-peers.txt"

        private fun validateFileName(fileName: String, paramName: String): String {
            val trimmed = fileName.trim()
            require(trimmed.isNotEmpty()) { "$paramName must not be empty." }
            require(
                trimmed != "." &&
                    !trimmed.contains('\u0000') &&
                    !trimmed.contains('/') &&
                    !trimmed.contains('\\') &&
                    !trimmed.contains(".."),
            ) {
                "$paramName must be a plain file name without path separators."
            }
            return trimmed
        }
    }
}

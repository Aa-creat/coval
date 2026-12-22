package dev.coval.core.session

import dev.coval.core.transport.DataChunkHeader

data class ConnectionDescriptor(
    val dialerId: String,
    val listenerId: String,
    val remoteBootId: String,
    val connSeq: ULong
)

enum class ArbitrationDecision {
    REPLACE_EXISTING,
    REJECT_INCOMING,
    KEEP_INCOMING_CLOSE_EXISTING_DUPLICATE,
    KEEP_EXISTING_CLOSE_INCOMING_DUPLICATE
}

object SessionArbitrator {
    fun arbitrate(existing: ConnectionDescriptor, incoming: ConnectionDescriptor): ArbitrationDecision {
        val sameDirection = existing.dialerId == incoming.dialerId && existing.listenerId == incoming.listenerId
        if (sameDirection) {
            if (existing.remoteBootId != incoming.remoteBootId) {
                return ArbitrationDecision.REPLACE_EXISTING
            }
            return if (incoming.connSeq > existing.connSeq) {
                ArbitrationDecision.REPLACE_EXISTING
            } else {
                ArbitrationDecision.REJECT_INCOMING
            }
        }

        val crossDirection = existing.dialerId == incoming.listenerId && existing.listenerId == incoming.dialerId
        require(crossDirection) { "Connections do not belong to the same peer pair" }

        return if (incoming.dialerId < incoming.listenerId) {
            ArbitrationDecision.KEEP_INCOMING_CLOSE_EXISTING_DUPLICATE
        } else {
            ArbitrationDecision.KEEP_EXISTING_CLOSE_INCOMING_DUPLICATE
        }
    }

    fun shouldYieldWanBulkData(
        isMediaActive: Boolean,
        currentBufferedAmount: UInt,
        srttMs: Int,
        minRttMs: Int
    ): Boolean {
        if (!isMediaActive) return false
        return currentBufferedAmount > DataChunkHeader.WAN_MEDIA_LOW_WATERMARK_BYTES || srttMs > minRttMs + 25
    }
}

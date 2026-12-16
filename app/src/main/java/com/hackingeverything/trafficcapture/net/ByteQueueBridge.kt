package com.hackingeverything.trafficcapture.net

import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * A small byte-chunk hand-off queue used to move payload bytes from the
 * single shared tun-reader thread (which must NEVER block, because it
 * services every session) to one session's own relay/MITM worker thread
 * (which is free to block).
 *
 * offerNonBlocking() is called from the shared tun-reader thread via
 * TcpSession.onAppData(). If the queue is full, it returns false instead
 * of blocking; TcpSession interprets that as backpressure and withholds
 * the TCP ACK for that data, which makes the app's own TCP stack slow
 * down and retransmit later — the normal, correct way TCP handles a slow
 * receiver, rather than us ever stalling the shared reader loop.
 */
class ByteQueueBridge(capacityChunks: Int = 256) {
    private val queue = ArrayBlockingQueue<ByteArray>(capacityChunks)

    @Volatile
    var closed = false
        private set

    fun offerNonBlocking(chunk: ByteArray): Boolean {
        if (closed) return false
        return queue.offer(chunk)
    }

    /** Blocks up to timeoutMs waiting for a chunk; returns null on timeout (caller should loop). */
    fun take(timeoutMs: Long = 500): ByteArray? {
        return queue.poll(timeoutMs, TimeUnit.MILLISECONDS)
    }

    fun close() {
        closed = true
    }

    fun isEmptyAndClosed(): Boolean = closed && queue.isEmpty()
}

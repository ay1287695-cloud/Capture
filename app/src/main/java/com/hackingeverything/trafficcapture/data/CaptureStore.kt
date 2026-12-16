package com.hackingeverything.trafficcapture.data

import java.io.File
import java.io.FileOutputStream
import java.io.PrintWriter
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Central, process-wide capture buffer.
 *
 * Deliberately NOT a Room/SQLite database: for a tool whose whole purpose
 * is "capture a session, export it, inspect it", an in-memory list plus an
 * append-only JSON-Lines file is simpler, has no schema-migration surface,
 * and removes one more untested dependency (Room's annotation processor)
 * from a build we cannot compile-test locally before handing it to CI.
 * If you later want cross-launch history browsing, swapping this for Room
 * is a contained change — only this file and JsonExporter touch storage.
 */
object CaptureStore {

    interface Listener {
        fun onEntryAdded(entry: CapturedEntry)
        fun onCleared()
    }

    private val entries = CopyOnWriteArrayList<CapturedEntry>()
    private val listeners = Collections.synchronizedList(mutableListOf<Listener>())

    @Volatile
    var paused: Boolean = false
        private set

    private var jsonlWriter: PrintWriter? = null

    fun startSession(sessionFile: File) {
        closeJsonl()
        jsonlWriter = PrintWriter(FileOutputStream(sessionFile, true))
    }

    fun stopSession() {
        closeJsonl()
    }

    private fun closeJsonl() {
        jsonlWriter?.flush()
        jsonlWriter?.close()
        jsonlWriter = null
    }

    fun setPaused(value: Boolean) {
        paused = value
    }

    fun add(entry: CapturedEntry) {
        if (paused) return
        entries.add(entry)
        synchronized(jsonlLock) {
            jsonlWriter?.let {
                it.println(entry.toJson().toString())
                it.flush()
            }
        }
        synchronized(listeners) {
            listeners.forEach { it.onEntryAdded(entry) }
        }
    }

    fun clear() {
        entries.clear()
        synchronized(listeners) {
            listeners.forEach { it.onCleared() }
        }
    }

    fun all(): List<CapturedEntry> = entries.toList()

    fun search(query: String): List<CapturedEntry> =
        if (query.isBlank()) all() else entries.filter { it.matchesQuery(query) }

    fun count(): Int = entries.size

    fun addListener(listener: Listener) {
        synchronized(listeners) { listeners.add(listener) }
    }

    fun removeListener(listener: Listener) {
        synchronized(listeners) { listeners.remove(listener) }
    }

    private val jsonlLock = Any()
}

package com.hackingeverything.trafficcapture.data

import android.content.Context
import androidx.core.content.FileProvider
import org.json.JSONArray
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object JsonExporter {

    /** Writes every currently buffered entry as a single JSON array and returns a content:// Uri for sharing. */
    fun exportAll(context: Context): android.net.Uri {
        val array = JSONArray()
        CaptureStore.all().forEach { array.put(it.toJson()) }

        val dir = File(context.getExternalFilesDir(null), "exports").apply { mkdirs() }
        val name = "capture_" + SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date()) + ".json"
        val file = File(dir, name)
        FileOutputStream(file).use { it.write(array.toString(2).toByteArray(Charsets.UTF_8)) }

        return FileProvider.getUriForFile(context, context.packageName + ".fileprovider", file)
    }

    /** The raw append-only .jsonl file this run is writing live, for CaptureStore.startSession(). */
    fun newSessionFile(context: Context): File {
        val dir = File(context.getExternalFilesDir(null), "sessions").apply { mkdirs() }
        val name = "session_" + SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date()) + ".jsonl"
        return File(dir, name)
    }
}

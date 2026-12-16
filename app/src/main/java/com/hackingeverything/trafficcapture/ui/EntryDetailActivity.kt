package com.hackingeverything.trafficcapture.ui

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.hackingeverything.trafficcapture.data.CaptureStore
import com.hackingeverything.trafficcapture.databinding.ActivityEntryDetailBinding

class EntryDetailActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val binding = ActivityEntryDetailBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val id = intent.getLongExtra(EXTRA_ENTRY_ID, -1)
        val entry = CaptureStore.all().firstOrNull { it.id == id }
        if (entry == null) {
            binding.textSummary.text = "Entry no longer available (capture was cleared?)"
            return
        }

        binding.textSummary.text = buildString {
            append(entry.protocolLabel).append("  ")
            append(entry.method ?: "").append(" ")
            append(entry.host ?: entry.destinationIp).append(entry.path ?: "")
            append("\n").append(entry.sourceIp).append(":").append(entry.sourcePort)
            append("  ->  ").append(entry.destinationIp).append(":").append(entry.destinationPort)
            entry.appPackage?.let { append("\napp: ").append(it) }
            append("\nup: ${entry.byteCountUp} bytes, down: ${entry.byteCountDown} bytes")
            entry.note?.let { append("\nnote: ").append(it) }
        }

        binding.textRequest.text = buildString {
            if (entry.requestHeaders != null) {
                append(entry.requestHeaders).append("\n\n")
                append(entry.requestBodyPreview ?: "")
            } else if (entry.rawPreview != null) {
                append(entry.rawPreview)
            } else {
                append("(no request body captured)")
            }
        }

        binding.textResponse.text = buildString {
            append("status: ").append(entry.statusCode ?: "-").append("\n\n")
            if (entry.responseHeaders != null) {
                append(entry.responseHeaders).append("\n\n")
                append(entry.responseBodyPreview ?: "")
            } else {
                append("(no response captured)")
            }
        }
    }

    companion object {
        const val EXTRA_ENTRY_ID = "entry_id"
    }
}

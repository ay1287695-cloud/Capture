package com.hackingeverything.trafficcapture.ui

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.hackingeverything.trafficcapture.data.CapturedEntry
import com.hackingeverything.trafficcapture.databinding.ItemCaptureBinding
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class CaptureListAdapter(
    private val onClick: (CapturedEntry) -> Unit
) : ListAdapter<CapturedEntry, CaptureListAdapter.ViewHolder>(DIFF) {

    private val timeFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val binding = ItemCaptureBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return ViewHolder(binding)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        holder.bind(getItem(position))
    }

    inner class ViewHolder(private val binding: ItemCaptureBinding) : RecyclerView.ViewHolder(binding.root) {
        fun bind(entry: CapturedEntry) {
            binding.textMethod.text = entry.method ?: entry.protocolLabel
            binding.textStatusCode.text = entry.statusCode?.toString() ?: "--"
            binding.textProtocol.text = entry.protocolLabel
            binding.textAppLabel.text = entry.appPackage ?: ""
            binding.textHostPath.text = buildString {
                append(entry.host ?: entry.destinationIp)
                if (!entry.path.isNullOrEmpty()) append(entry.path)
            }
            binding.textTimestamp.text = timeFormat.format(Date(entry.timestampMillis))
            binding.root.setOnClickListener { onClick(entry) }
        }
    }

    companion object {
        private val DIFF = object : DiffUtil.ItemCallback<CapturedEntry>() {
            override fun areItemsTheSame(oldItem: CapturedEntry, newItem: CapturedEntry) = oldItem.id == newItem.id
            override fun areContentsTheSame(oldItem: CapturedEntry, newItem: CapturedEntry) = oldItem == newItem
        }
    }
}

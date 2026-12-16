package com.hackingeverything.trafficcapture

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.TextWatcher
import android.util.Log
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.recyclerview.widget.LinearLayoutManager
import com.hackingeverything.trafficcapture.data.CaptureStore
import com.hackingeverything.trafficcapture.data.CapturedEntry
import com.hackingeverything.trafficcapture.data.JsonExporter
import com.hackingeverything.trafficcapture.databinding.ActivityMainBinding
import com.hackingeverything.trafficcapture.tls.CertificateAuthority
import com.hackingeverything.trafficcapture.ui.CaptureListAdapter
import com.hackingeverything.trafficcapture.ui.EntryDetailActivity

class MainActivity : AppCompatActivity(), CaptureStore.Listener {

    private lateinit var binding: ActivityMainBinding
    private lateinit var adapter: CaptureListAdapter
    private val mainHandler = Handler(Looper.getMainLooper())
    private var capturing = false

    // Nullable, and built in a try/catch in onCreate: certificate
    // generation is untested, CPU-heavy crypto code running at the very
    // start of app launch, so a failure here must not take the whole app
    // down with it — only the Install Root CA button depends on it.
    private var certificateAuthority: CertificateAuthority? = null

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                actuallyStartService()
            } else {
                Toast.makeText(this, "VPN permission denied — cannot capture without it.", Toast.LENGTH_LONG).show()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)

        try {
            certificateAuthority = CertificateAuthority(this)
        } catch (e: Throwable) {
            Log.e(TAG, "CertificateAuthority init failed — Install Root CA / HTTPS MITM will be unavailable", e)
            Toast.makeText(this, "Certificate setup failed (see Logcat tag $TAG) — HTTPS decoding will be unavailable, everything else still works.", Toast.LENGTH_LONG).show()
        }

        adapter = CaptureListAdapter { entry -> openDetail(entry) }
        binding.recyclerCaptures.layoutManager = LinearLayoutManager(this)
        binding.recyclerCaptures.adapter = adapter

        binding.buttonStartStop.setOnClickListener { onStartStopClicked() }
        binding.buttonPauseResume.setOnClickListener { onPauseResumeClicked() }
        binding.buttonClear.setOnClickListener {
            CaptureStore.clear()
            Toast.makeText(this, "Cleared", Toast.LENGTH_SHORT).show()
        }
        binding.buttonExport.setOnClickListener { onExportClicked() }
        binding.buttonInstallCa.setOnClickListener { onInstallCaClicked() }

        binding.editSearch.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                adapter.submitList(CaptureStore.search(s?.toString().orEmpty()))
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ActivityCompat.requestPermissions(this, arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 1)
        }

        refreshStatus()
    }

    override fun onStart() {
        super.onStart()
        CaptureStore.addListener(this)
        adapter.submitList(CaptureStore.search(binding.editSearch.text?.toString().orEmpty()))
        refreshStatus()
    }

    override fun onStop() {
        super.onStop()
        CaptureStore.removeListener(this)
    }

    private fun onStartStopClicked() {
        if (capturing) {
            startService(Intent(this, CaptureVpnService::class.java).setAction(CaptureVpnService.ACTION_STOP))
            capturing = false
            refreshStatus()
        } else {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                actuallyStartService()
            }
        }
    }

    private fun actuallyStartService() {
        val intent = Intent(this, CaptureVpnService::class.java).setAction(CaptureVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        capturing = true
        refreshStatus()
    }

    private fun onPauseResumeClicked() {
        CaptureStore.setPaused(!CaptureStore.paused)
        refreshStatus()
    }

    private fun onExportClicked() {
        try {
            val uri = JsonExporter.exportAll(this)
            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                type = "application/json"
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(shareIntent, "Export capture JSON"))
        } catch (e: Exception) {
            Toast.makeText(this, "Export failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun onInstallCaClicked() {
        val ca = certificateAuthority
        if (ca == null) {
            Toast.makeText(this, "Certificate setup failed at launch — check Logcat tag $TAG, HTTPS decoding is unavailable this run.", Toast.LENGTH_LONG).show()
            return
        }
        Toast.makeText(this, R.string.ca_install_explanation, Toast.LENGTH_LONG).show()
        try {
            startActivity(ca.buildInstallIntent())
        } catch (e: Exception) {
            Toast.makeText(this, "Could not open certificate install screen: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun openDetail(entry: CapturedEntry) {
        startActivity(Intent(this, EntryDetailActivity::class.java).putExtra(EntryDetailActivity.EXTRA_ENTRY_ID, entry.id))
    }

    private fun refreshStatus() {
        val count = CaptureStore.count()
        binding.textStatus.text = when {
            !capturing -> getString(R.string.status_idle)
            CaptureStore.paused -> getString(R.string.status_paused, count)
            else -> getString(R.string.status_running, count)
        }
        binding.buttonStartStop.setText(if (capturing) R.string.btn_stop else R.string.btn_start)
        binding.buttonPauseResume.setText(if (CaptureStore.paused) R.string.btn_resume else R.string.btn_pause)
        binding.buttonPauseResume.isEnabled = capturing
    }

    // CaptureStore.Listener — may be called from a relay/session background thread
    override fun onEntryAdded(entry: CapturedEntry) {
        mainHandler.post {
            adapter.submitList(CaptureStore.search(binding.editSearch.text?.toString().orEmpty()))
            refreshStatus()
        }
    }

    override fun onCleared() {
        mainHandler.post {
            adapter.submitList(emptyList())
            refreshStatus()
        }
    }

    companion object {
        private const val TAG = "MainActivity"
    }
}

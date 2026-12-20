package com.scamshield.ng

import android.app.Activity
import android.app.ActivityManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import com.scamshield.ng.core.ProtectionState
import com.scamshield.ng.core.VpnServiceLifecycle
import com.scamshield.ng.vpn.ScamShieldVpnService

@Suppress("DEPRECATION")
class MainActivity : Activity() {
    private lateinit var statusText: TextView
    private lateinit var detailText: TextView
    private lateinit var serviceSwitch: Switch
    private var waitingForVpnConsent = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildScreen()
        refreshStatus()
    }

    override fun onResume() {
        super.onResume()
        refreshStatus()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != VPN_REQUEST_CODE) return
        waitingForVpnConsent = false
        if (resultCode == RESULT_OK) startFoundationService()
        else {
            serviceSwitch.isChecked = false
            refreshStatus()
        }
    }

    private fun buildScreen() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(24), dp(40), dp(24), dp(24))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
            )
        }
        val title = TextView(this).apply {
            text = "ScamShield NG"
            textSize = 28f
            setTypeface(null, android.graphics.Typeface.BOLD)
        }
        val subtitle = TextView(this).apply {
            text = "Local network security foundation"
            textSize = 15f
            setPadding(0, dp(8), 0, dp(28))
        }
        statusText = TextView(this).apply {
            textSize = 20f
            setTypeface(null, android.graphics.Typeface.BOLD)
            setPadding(0, dp(12), 0, dp(12))
        }
        detailText = TextView(this).apply {
            textSize = 14f
            setPadding(0, 0, 0, dp(24))
        }
        serviceSwitch = Switch(this).apply {
            text = "Run VPN foundation service"
            textSize = 16f
            setOnCheckedChangeListener { _, checked ->
                if (checked) requestVpnConsentAndStart() else stopFoundationService()
            }
        }
        val warning = TextView(this).apply {
            text = "IMPORTANT: Traffic filtering is not implemented yet. Turning on this service does not block ads, scams, trackers, or other network traffic. Your normal network connection is not routed through a new VPN tunnel in this milestone."
            textSize = 14f
            setPadding(0, dp(28), 0, 0)
        }
        root.addView(title)
        root.addView(subtitle)
        root.addView(statusText)
        root.addView(detailText)
        root.addView(serviceSwitch)
        root.addView(warning)
        setContentView(root)
    }

    private fun requestVpnConsentAndStart() {
        if (waitingForVpnConsent) return
        val consentIntent = VpnService.prepare(this)
        if (consentIntent == null) startFoundationService()
        else {
            waitingForVpnConsent = true
            startActivityForResult(consentIntent, VPN_REQUEST_CODE)
        }
    }

    private fun startFoundationService() {
        val intent = Intent(this, ScamShieldVpnService::class.java)
            .setAction(ScamShieldVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(intent)
        else startService(intent)
        serviceSwitch.isChecked = true
        statusText.text = "Starting VPN service…"
        detailText.text = "Traffic filtering is not implemented."
    }

    private fun stopFoundationService() {
        ScamShieldVpnService.setServiceRunning(this, false)
        stopService(Intent(this, ScamShieldVpnService::class.java))
        serviceSwitch.isChecked = false
        statusText.text = "Not protected"
        detailText.text = "Protection off"
    }

    private fun refreshStatus() {
        if (!::statusText.isInitialized) return
        val preferences = getSharedPreferences(ScamShieldVpnService.PREFERENCES, MODE_PRIVATE)
        val persistedRunning = preferences
            .getBoolean(ScamShieldVpnService.KEY_SERVICE_RUNNING, false)
        val actualRunning = isFoundationServiceRunning()
        val running = VpnServiceLifecycle.reconcile(actualRunning)
        if (persistedRunning != actualRunning) {
            ScamShieldVpnService.setServiceRunning(this, actualRunning)
        }
        val state = ProtectionState(serviceRunning = running)
        statusText.text = if (state.isProtected) "Protection active" else "Not protected"
        detailText.text = state.statusMessage
        if (serviceSwitch.isChecked != running) {
            serviceSwitch.setOnCheckedChangeListener(null)
            serviceSwitch.isChecked = running
            serviceSwitch.setOnCheckedChangeListener { _, checked ->
                if (checked) requestVpnConsentAndStart() else stopFoundationService()
            }
        }
    }

    private fun isFoundationServiceRunning(): Boolean {
        val activityManager = getSystemService(ActivityManager::class.java)
        return activityManager.getRunningServices(Int.MAX_VALUE).any { service ->
            service.service.className == ScamShieldVpnService::class.java.name
        }
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

    companion object {
        private const val VPN_REQUEST_CODE = 4101
    }
}

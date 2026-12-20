package com.scamshield.ng

import android.app.Activity
import android.app.ActivityManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import com.scamshield.ng.core.ProtectionState
import com.scamshield.ng.core.VpnServiceLifecycle
import com.scamshield.ng.vpn.ScamShieldVpnService
import com.scamshield.ng.blocklists.BlocklistRepository
import java.io.IOException

@Suppress("DEPRECATION")
class MainActivity : Activity() {
    private lateinit var statusText: TextView
    private lateinit var detailText: TextView
    private lateinit var serviceSwitch: Switch
    private lateinit var domainInput: EditText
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
        if (requestCode == RULE_FILE_REQUEST_CODE) {
            val selectedFile = data?.data
            if (resultCode == RESULT_OK && selectedFile != null) importRules(selectedFile)
            return
        }
        if (requestCode != VPN_REQUEST_CODE) return
        waitingForVpnConsent = false
        if (resultCode == RESULT_OK) startDnsService()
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
            text = "Run DNS-only VPN"
            textSize = 16f
            setOnCheckedChangeListener { _, checked ->
                if (checked) requestVpnConsentAndStart() else stopDnsService()
            }
        }
        domainInput = EditText(this).apply {
            hint = "example.test"
            setSingleLine(true)
            textSize = 16f
        }
        val rulesDescription = TextView(this).apply {
            text = "Local rules (allow rules override block rules)"
            textSize = 16f
            setPadding(0, dp(28), 0, dp(4))
        }
        val warning = TextView(this).apply {
            text = "DNS-only filtering: only UDP DNS sent to this VPN's synthetic resolver endpoints is handled. Other destination traffic is not routed into the VPN. Hardcoded DNS, DNS-over-HTTPS, and DNS-over-TLS may bypass filtering. Allowed DNS queries are sent to the DNS servers configured by your current network; those providers can see the queries. No browsing history is collected or sent to ScamShield."
            textSize = 14f
            setPadding(0, dp(28), 0, 0)
        }
        root.addView(title)
        root.addView(subtitle)
        root.addView(statusText)
        root.addView(detailText)
        root.addView(serviceSwitch)
        root.addView(rulesDescription)
        root.addView(domainInput)
        root.addView(ruleButton("Block domain") { editRules("Domain blocked") { blocklists().addCustom(domainInput.text.toString()) } })
        root.addView(ruleButton("Allow domain") { editRules("Domain allowed") { blocklists().addAllow(domainInput.text.toString()) } })
        root.addView(ruleButton("Remove custom block") { editRules("Custom block removed") { blocklists().removeCustom(domainInput.text.toString()) } })
        root.addView(ruleButton("Remove allow") { editRules("Allow rule removed") { blocklists().removeAllow(domainInput.text.toString()) } })
        root.addView(ruleButton("Import local blocklist file") { chooseRuleFile() })
        root.addView(warning)
        setContentView(ScrollView(this).apply {
            addView(root)
            setFillViewport(true)
        })
    }

    private fun requestVpnConsentAndStart() {
        if (waitingForVpnConsent) return
        val consentIntent = VpnService.prepare(this)
        if (consentIntent == null) startDnsService()
        else {
            waitingForVpnConsent = true
            startActivityForResult(consentIntent, VPN_REQUEST_CODE)
        }
    }

    private fun startDnsService() {
        val intent = Intent(this, ScamShieldVpnService::class.java)
            .setAction(ScamShieldVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(intent)
        else startService(intent)
        serviceSwitch.isChecked = true
        statusText.text = "Starting DNS-only VPN…"
        detailText.text = "DNS filtering will be reported active only after a DNS query is processed."
    }

    private fun stopDnsService() {
        ScamShieldVpnService.setServiceRunning(this, false)
        stopService(Intent(this, ScamShieldVpnService::class.java))
        serviceSwitch.isChecked = false
        statusText.text = "DNS filtering off"
        detailText.text = "DNS filtering off"
    }

    private fun ruleButton(label: String, action: () -> Unit): Button =
        Button(this).apply {
            text = label
            setOnClickListener { action() }
        }

    private fun editRules(successMessage: String, action: () -> Unit) {
        try {
            action()
            startService(
                Intent(this, ScamShieldVpnService::class.java)
                    .setAction(ScamShieldVpnService.ACTION_RELOAD_BLOCKLIST)
            )
            Toast.makeText(this, successMessage, Toast.LENGTH_SHORT).show()
        } catch (exception: IOException) {
            Toast.makeText(this, "Could not save local rules: ${exception.message}", Toast.LENGTH_LONG).show()
        } catch (exception: com.scamshield.ng.blocklists.RuleFileFormatException) {
            Toast.makeText(this, "Invalid blocklist: ${exception.message}", Toast.LENGTH_LONG).show()
        } catch (exception: IllegalArgumentException) {
            Toast.makeText(this, "Invalid domain: ${exception.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun chooseRuleFile() {
        startActivityForResult(
            Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "text/plain"
            },
            RULE_FILE_REQUEST_CODE
        )
    }

    private fun importRules(uri: android.net.Uri) {
        try {
            val text = contentResolver.openInputStream(uri)?.bufferedReader()?.use { reader ->
                buildString {
                    val buffer = CharArray(8_192)
                    while (true) {
                        val count = reader.read(buffer)
                        if (count < 0) break
                        if (length + count > BlocklistRepository.MAX_RULE_FILE_CHARS) {
                            throw IOException("Local blocklist file is too large")
                        }
                        append(buffer, 0, count)
                    }
                }
            } ?: throw IOException("Could not open selected blocklist file")
            editRules("Local blocklist imported") { blocklists().importLocalText(text) }
        } catch (exception: IOException) {
            Toast.makeText(this, "Could not read local blocklist: ${exception.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun blocklists(): BlocklistRepository =
        BlocklistRepository(
            java.io.File(
                filesDir,
                "${BlocklistRepository.DIRECTORY_NAME}/${BlocklistRepository.FILE_NAME}"
            )
        )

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
        val dnsQueryProcessed = preferences.getBoolean(
            ScamShieldVpnService.KEY_DNS_QUERY_PROCESSED,
            false
        )
        val state = ProtectionState(
            serviceRunning = running,
            dnsQueryProcessed = running && dnsQueryProcessed
        )
        statusText.text = when {
            state.isProtected -> "DNS filtering active"
            running -> "DNS-only VPN running"
            else -> "DNS filtering off"
        }
        detailText.text = state.statusMessage
        if (serviceSwitch.isChecked != running) {
            serviceSwitch.setOnCheckedChangeListener(null)
            serviceSwitch.isChecked = running
            serviceSwitch.setOnCheckedChangeListener { _, checked ->
                if (checked) requestVpnConsentAndStart() else stopDnsService()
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
        private const val RULE_FILE_REQUEST_CODE = 4102
    }
}

package com.scamshield.ng.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.IBinder

/**
 * Milestone 1 VPNService lifecycle foundation.
 * Does not establish a TUN interface: without packet processing, doing so
 * could interrupt the device's network connectivity.
 */
class ScamShieldVpnService : VpnService() {
    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID, "ScamShield service", NotificationManager.IMPORTANCE_LOW
            ).apply { description = "ScamShield VPN foundation service status." }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            setServiceRunning(this, false)
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, buildNotification())
        setServiceRunning(this, true)
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        setServiceRunning(this, false)
        super.onDestroy()
    }

    override fun onRevoke() {
        setServiceRunning(this, false)
        stopSelf()
        super.onRevoke()
    }

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    private fun buildNotification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder.setContentTitle("ScamShield NG")
            .setContentText("VPN foundation running; traffic filtering is not active.")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_START = "com.scamshield.ng.vpn.START"
        const val ACTION_STOP = "com.scamshield.ng.vpn.STOP"
        const val PREFERENCES = "scamshield_preferences"
        const val KEY_SERVICE_RUNNING = "vpn_service_running"
        private const val CHANNEL_ID = "scamshield_vpn_foundation"
        private const val NOTIFICATION_ID = 1001

        fun setServiceRunning(context: Context, running: Boolean) {
            context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_SERVICE_RUNNING, running)
                .apply()
        }
    }
}

package com.scamshield.ng.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.util.Log
import com.scamshield.ng.blocklists.BlocklistRepository
import com.scamshield.ng.blocklists.RuleFileFormatException
import com.scamshield.ng.dns.IpPacketFormatException
import com.scamshield.ng.filtering.DomainFilter
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Routes only DNS endpoint host addresses into the VPN. It never routes the
 * device's default IPv4 or IPv6 traffic through the TUN.
 */
class ScamShieldVpnService : VpnService() {
    @Volatile private var tunnelRunning = false
    @Volatile private var dnsQueryProcessed = false
    @Volatile private var activeFilter = DomainFilter.fromRules(emptyList(), emptyList())
    private var blocklistRepository: BlocklistRepository? = null
    private var tunnel: ParcelFileDescriptor? = null
    private var upstreamNetwork: Network? = null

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
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_RELOAD_BLOCKLIST) {
            if (tunnelRunning) reloadRules() else stopSelf(startId)
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, buildNotification())
        try {
            startDnsTunnel()
        } catch (exception: IOException) {
            Log.e(TAG, "Could not start DNS-only VPN", exception)
            stopTunnel()
            stopSelf(startId)
        } catch (exception: RuleFileFormatException) {
            Log.e(TAG, "Cannot start because the local DNS rule file is malformed", exception)
            stopTunnel()
            stopSelf(startId)
        } catch (exception: SecurityException) {
            Log.e(TAG, "VPN permission or network access was revoked", exception)
            stopTunnel()
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopTunnel()
        upstreamNetwork = null
        super.onDestroy()
    }

    override fun onRevoke() {
        stopTunnel()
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
            .setContentText(
                if (dnsQueryProcessed) "DNS filtering active for intercepted UDP queries."
                else "DNS-only VPN running; waiting for DNS traffic."
            )
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }

    private fun startDnsTunnel() {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val underlyingNetwork = upstreamNetwork ?: connectivity.activeNetwork
            ?: throw IOException("No active underlying network is available")
        upstreamNetwork = underlyingNetwork
        val upstreamServers = connectivity.getLinkProperties(underlyingNetwork)?.dnsServers
            ?.filterNot { it.isAnyLocalAddress || it.isMulticastAddress }
            .orEmpty()
        if (upstreamServers.isEmpty()) {
            throw IOException("The active network has no usable DNS servers")
        }

        stopTunnel(removeNotification = false)
        setDnsQueryProcessed(false)
        setServiceRunning(this, false)
        val repository = BlocklistRepository(
            File(filesDir, "${BlocklistRepository.DIRECTORY_NAME}/${BlocklistRepository.FILE_NAME}")
        )
        activeFilter = repository.filter()
        blocklistRepository = repository
        val builder = Builder()
            .setSession("ScamShield DNS")
            .setMtu(TUN_MTU)
            .addAddress(DNS_IPV4_CLIENT, 32)
            .addAddress(DNS_IPV6_CLIENT, 128)
            .addDnsServer(DNS_IPV4_SERVER)
            .addDnsServer(DNS_IPV6_SERVER)
            .addRoute(DNS_IPV4_SERVER, 32)
            .addRoute(DNS_IPV6_SERVER, 128)
            .setUnderlyingNetworks(arrayOf(underlyingNetwork))

        val descriptor = builder.establish() ?: throw IOException("Android did not establish the VPN interface")
        tunnel = descriptor
        val processor = DnsPacketProcessor(
            filter = { activeFilter },
            resolver = NetworkDnsResolver(upstreamServers),
            onUpstreamFailure = { Log.w(TAG, "Upstream DNS resolution failed", it) }
        )
        tunnelRunning = true
        setServiceRunning(this, true)
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification())
        Thread({ processPackets(descriptor, processor) }, "ScamShield-DNS").start()
    }

    private fun processPackets(descriptor: ParcelFileDescriptor, processor: DnsPacketProcessor) {
        val buffer = ByteArray(MAX_PACKET_SIZE)
        try {
            val input = FileInputStream(descriptor.fileDescriptor)
            val output = FileOutputStream(descriptor.fileDescriptor)
            while (tunnelRunning) {
                val length = input.read(buffer)
                if (length <= 0) continue
                val result = try {
                    processor.process(buffer.copyOf(length))
                } catch (exception: IpPacketFormatException) {
                    Log.w(TAG, "Rejected unsupported or malformed packet to DNS endpoint: ${exception.message}")
                    continue
                }
                output.write(result.packet)
                if (result.validQuery && !dnsQueryProcessed) {
                    setDnsQueryProcessed(true)
                    getSystemService(NotificationManager::class.java)
                        .notify(NOTIFICATION_ID, buildNotification())
                }
            }
        } catch (exception: IOException) {
            if (tunnelRunning) Log.e(TAG, "DNS packet processing stopped unexpectedly", exception)
        } finally {
            if (tunnelRunning) stopSelf()
        }
    }

    private fun stopTunnel(removeNotification: Boolean = true) {
        tunnelRunning = false
        activeFilter = DomainFilter.fromRules(emptyList(), emptyList())
        blocklistRepository = null
        setDnsQueryProcessed(false)
        setServiceRunning(this, false)
        try {
            tunnel?.close()
        } catch (exception: IOException) {
            Log.w(TAG, "Error closing DNS-only VPN interface", exception)
        } finally {
            tunnel = null
            if (removeNotification) stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    private fun setDnsQueryProcessed(processed: Boolean) {
        dnsQueryProcessed = processed
        getSharedPreferences(PREFERENCES, MODE_PRIVATE).edit()
            .putBoolean(KEY_DNS_QUERY_PROCESSED, processed)
            .apply()
    }

    private fun reloadRules() {
        try {
            activeFilter = blocklistRepository?.filter()
                ?: throw IOException("Local blocklist repository is unavailable")
        } catch (exception: IOException) {
            Log.e(TAG, "Could not reload local DNS rules", exception)
        } catch (exception: RuleFileFormatException) {
            Log.e(TAG, "Local DNS rule file is malformed; retaining the last valid rules", exception)
        }
    }

    private inner class NetworkDnsResolver(
        private val servers: List<InetAddress>
    ) : DnsResolver {
        override fun resolve(query: ByteArray, parsedQuery: com.scamshield.ng.dns.DnsQuery): ByteArray {
            var lastError: IOException? = null
            for (server in servers) {
                try {
                    DatagramSocket().use { socket ->
                        if (!protect(socket)) throw IOException("Could not protect upstream DNS socket")
                        socket.connect(server, DNS_PORT)
                        socket.soTimeout = UPSTREAM_TIMEOUT_MS
                        socket.send(DatagramPacket(query, query.size))
                        val receiveBuffer = ByteArray(MAX_DNS_PACKET_SIZE)
                        val response = DatagramPacket(receiveBuffer, receiveBuffer.size)
                        socket.receive(response)
                        return response.data.copyOf(response.length)
                    }
                } catch (exception: IOException) {
                    lastError = exception
                }
            }
            throw lastError ?: IOException("No usable upstream DNS server")
        }
    }

    companion object {
        const val ACTION_START = "com.scamshield.ng.vpn.START"
        const val ACTION_STOP = "com.scamshield.ng.vpn.STOP"
        const val ACTION_RELOAD_BLOCKLIST = "com.scamshield.ng.vpn.RELOAD_BLOCKLIST"
        const val PREFERENCES = "scamshield_preferences"
        const val KEY_SERVICE_RUNNING = "vpn_service_running"
        const val KEY_DNS_QUERY_PROCESSED = "dns_query_processed"
        private const val TAG = "ScamShieldVpn"
        private const val DNS_PORT = 53
        private const val TUN_MTU = 1500
        private const val MAX_PACKET_SIZE = 65_535
        private const val MAX_DNS_PACKET_SIZE = 65_507
        private const val UPSTREAM_TIMEOUT_MS = 3_000
        private val DNS_IPV4_CLIENT: InetAddress
            get() = InetAddress.getByAddress(byteArrayOf(10, 77, 0, 2))
        private val DNS_IPV4_SERVER: InetAddress
            get() = InetAddress.getByAddress(byteArrayOf(10, 77, 0, 1))
        private val DNS_IPV6_CLIENT: InetAddress
            get() = InetAddress.getByAddress(
                byteArrayOf(
                    0xfd.toByte(), 0x77, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 2
                )
            )
        private val DNS_IPV6_SERVER: InetAddress
            get() = InetAddress.getByAddress(
                byteArrayOf(
                    0xfd.toByte(), 0x77, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 1
                )
            )
        private const val CHANNEL_ID = "scamshield_vpn_foundation"
        private const val NOTIFICATION_ID = 1001

        fun setServiceRunning(context: Context, running: Boolean) {
            context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_SERVICE_RUNNING, running)
                .putBoolean(KEY_DNS_QUERY_PROCESSED, false)
                .apply()
        }

    }
}

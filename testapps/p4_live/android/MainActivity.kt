package dev.open_shorebird.p4_live

import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.util.UUID
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "dev.open_shorebird.p4_live")
            .setMethodCallHandler { call, reply ->
                when (call.method) {
                    "launch" -> {
                        val dataMarker = appDataMarker()
                        if (dataMarker == null) {
                            reply.error("fixture_data_unavailable", null, null)
                        } else {
                            reply.success(mapOf(
                                "nonce" to intent.getStringExtra("p4_nonce"),
                                "action" to intent.getStringExtra("p4_action"),
                                "data_marker" to dataMarker,
                            ))
                        }
                    }
                    "keyInfo" -> {
                        try {
                            reply.success(keyInfo())
                        } catch (_: Exception) {
                            reply.error("key_info_unavailable", null, null)
                        }
                    }
                    else -> reply.notImplemented()
                }
            }
    }

    private fun appDataMarker(): String? {
        val data = getSharedPreferences("p4_fixture_data", MODE_PRIVATE)
        val stored = data.getString("marker", null)
        if (stored != null) return stored
        val marker = UUID.randomUUID().toString().replace("-", "")
        return if (data.edit().putString("marker", marker).commit()) marker else null
    }

    // Observe key storage class and count wrapping objects without exporting keys.
    private fun keyInfo(): Map<String, Any> {
        val store = KeyStore.getInstance("AndroidKeyStore")
        store.load(null)
        val signing = mutableListOf<String>()
        val wrapping = mutableListOf<String>()
        for (alias in store.aliases()) {
            if (!alias.startsWith("open-shorebird.install.v3:")) continue
            when (val key = store.getKey(alias, null)) {
                is PrivateKey -> signing.add(storageClass(
                    KeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                        .getKeySpec(key, KeyInfo::class.java),
                ))
                is SecretKey -> wrapping.add(storageClass(
                    SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                        .getKeySpec(key, KeyInfo::class.java) as KeyInfo,
                ))
            }
        }
        val root = File(noBackupFilesDir, "shorebird-installation-v3")
        val entries = root.listFiles().orEmpty().sumOf { scope ->
            scope.listFiles().orEmpty().count { it.isFile && it.name.matches(Regex("key-[0-9a-f]{64}")) }
        }
        return mapOf(
            "store" to store.type,
            "signing" to signing.sorted(),
            "wrapping" to wrapping.sorted(),
            "wrapped_entries" to entries,
        )
    }

    @Suppress("DEPRECATION")
    private fun storageClass(info: KeyInfo): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return if (info.isInsideSecureHardware) "secure_hardware_reported" else "software"
        }
        return when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "trusted_environment_reported"
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox_reported"
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "unknown_secure_reported"
            else -> "unknown"
        }
    }
}

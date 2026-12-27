package me.weishu.kernelsu

import android.content.Context
import android.util.Log
import java.io.File

/**
 * DFRoot bootstrap.
 *
 * The manager APK embeds the live SELinux policy batch and the userland
 * binaries. On first startup after KKO is loaded it applies the policy via
 * its injected KKO driver fd, then deploys /data/adb/ksu using a forked
 * granted-root child. This replaces the old manual dfpol + dfdeploy2 steps.
 */
object ManagerBootstrap {
    private const val TAG = "KsuDFRoot"
    private const val PREFS = "dfroot_bootstrap"
    private const val BOOTSTRAP_REVISION = 5
    private const val POLICY_REVISION = 2
    private const val ASSET_POLICY = "pol_all.sepolicy"
    private const val ASSET_POLICY_SU = "su_domain.sepolicy"
    private const val EXPECTED_POLICY_COMMANDS = 650 + 37
    private const val ROOT_DOMAIN = "u:r:su:s0"
    private val ASSETS = arrayOf(
        "ksud", "su", "ksudrain", "ksuev", "busybox", "dfnsenter", "mrun.sh", "ksudshim.sh"
    )

    @Volatile
    private var ready = false

    @Volatile
    private var loadListClaimed = false

    private fun readBootId(): String? = runCatching {
        File("/proc/sys/kernel/random/boot_id").readText().trim().ifEmpty { null }
    }.getOrNull()

    fun claimLoadList(): Boolean {
        if (loadListClaimed) return false
        loadListClaimed = true
        return true
    }

    /**
     * Re-apply "Disable always" (mode 2) after KKO loads. The kernel feature
     * defaults to enabled, so modes 0/1 need no write. Mode 1 is live-off
     * until reboot/KKO reload and is persisted as pref 0 by the settings UI,
     * so it naturally becomes enabled at the next boot.
     */
    private fun applySuCompatPreference(context: Context) {
        val mode = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getInt("su_compat_mode", 0)
        if (mode != 2) return
        var ok = false
        for (i in 0 until 20) {
            ok = Natives.setSuEnabled(false)
            if (ok) break
            try {
                Thread.sleep(100)
            } catch (e: InterruptedException) {
                break
            }
        }
        if (ok) {
            Log.i(TAG, "su_compat disabled (persisted mode 2)")
        } else {
            Log.w(TAG, "su_compat disable failed (mode 2)")
        }
    }

    @Synchronized
    fun ensureReady(context: Context): Boolean {
        try {
            applySuCompatPreference(context)
        } catch (t: Throwable) {
            Log.w(TAG, "su_compat preference apply failed", t)
        }
        if (ready) return true
        return try {
            doEnsureReady(context)
        } catch (t: Throwable) {
            Log.e(TAG, "bootstrap failed", t)
            false
        }
    }

    private fun readIntLE(data: ByteArray, offset: Int): Int {
        return (data[offset].toInt() and 0xff) or
            ((data[offset + 1].toInt() and 0xff) shl 8) or
            ((data[offset + 2].toInt() and 0xff) shl 16) or
            ((data[offset + 3].toInt() and 0xff) shl 24)
    }

    /**
     * KKO's compiled-in default root profile still uses u:r:init:s0. The
     * manager UI stores u:r:ksu:s0 in each entry but marks them "use
     * default", which ignores that stored domain. Move existing allowlist
     * entries to a custom root profile in Samsung's existing `su` domain
     * (populated by su_domain.sepolicy) so root children can actually use
     * binder, /cache, BPF, etc. instead of being stuck in init/toolbox.
     */
    private fun migrateRootProfiles() {
        try {
            val file = File("/data/adb/ksu/.allowlist")
            if (!file.isFile) {
                Log.w(TAG, "profile migration skipped: no allowlist file")
                return
            }
            val data = file.readBytes()
            if (data.size < 8 ||
                data[0] != 'U'.code.toByte() || data[1] != 'S'.code.toByte() ||
                data[2] != 'K'.code.toByte() || data[3] != 0x7f.toByte()
            ) {
                Log.w(TAG, "profile migration skipped: bad allowlist magic")
                return
            }
            val version = readIntLE(data, 4)
            if (version != 4) {
                Log.w(TAG, "profile migration skipped: unsupported allowlist version $version")
                return
            }
            val recordSize = 784
            val caps = (0..40).toList()
            var total = 0
            var updated = 0
            var failed = 0
            var offset = 8
            while (offset + recordSize <= data.size) {
                var keyEnd = offset + 4
                val keyLimit = keyEnd + 256
                while (keyEnd < keyLimit && data[keyEnd] != 0.toByte()) keyEnd++
                val key = String(data, offset + 4, keyEnd - (offset + 4), Charsets.UTF_8)
                val uid = readIntLE(data, offset + 260)
                val allowSu = data[offset + 264].toInt() != 0
                if (key.isNotEmpty() && allowSu && uid != 2000) {
                    total++
                    val p = Natives.getAppProfile(key, uid)
                    val needsMigration = p.allowSu && (
                        p.rootUseDefault ||
                            p.context != ROOT_DOMAIN ||
                            p.uid != 0 || p.gid != 0 ||
                            p.capabilities.size < caps.size
                        )
                    if (needsMigration) {
                        val next = p.copy(
                            allowSu = true,
                            rootUseDefault = false,
                            rootTemplate = p.rootTemplate ?: "o1s.fullroot",
                            uid = 0,
                            gid = 0,
                            groups = listOf(0),
                            capabilities = caps,
                            context = ROOT_DOMAIN,
                            namespace = Natives.Profile.Namespace.INHERITED.ordinal
                        )
                        if (Natives.setAppProfile(next)) {
                            updated++
                        } else {
                            failed++
                            Log.w(TAG, "profile migration failed for $key/$uid")
                        }
                    }
                }
                offset += recordSize
            }
            Log.i(TAG, "root profiles -> $ROOT_DOMAIN: updated=$updated failed=$failed total=$total")
        } catch (t: Throwable) {
            Log.w(TAG, "root profile migration error", t)
        }
    }

    private fun doEnsureReady(context: Context): Boolean {
        val dctx = context.createDeviceProtectedStorageContext()
        val prefs = dctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val boot = readBootId()
        if (boot != null &&
            prefs.getInt("revision", 0) >= BOOTSTRAP_REVISION &&
            prefs.getString("ready_boot", null) == boot &&
            prefs.getBoolean("ready", false)
        ) {
            Log.i(TAG, "already bootstrapped for boot $boot")
            ready = true
            return true
        }

        val assets = dctx.assets

        val policyDoneThisBoot = boot != null &&
            prefs.getString("policy_boot", null) == boot &&
            prefs.getInt("policy_revision", 0) >= POLICY_REVISION
        if (!policyDoneThisBoot) {
            val basePolicy = assets.open(ASSET_POLICY).use { it.readBytes() }
            val suPolicy = assets.open(ASSET_POLICY_SU).use { it.readBytes() }
            val policy = basePolicy + suPolicy
            var ret = Int.MIN_VALUE
            for (i in 0 until 20) {
                ret = Natives.setSepolicy(policy)
                if (ret >= 0) break
                if (i == 0 || i % 5 == 0) {
                    Log.w(TAG, "setSepolicy not ready (try $i): $ret")
                }
                Thread.sleep(100)
            }
            if (ret < 0) {
                Log.e(TAG, "setSepolicy FAILED: $ret")
                return false
            }
            if (ret < EXPECTED_POLICY_COMMANDS) {
                Log.w(TAG, "policy applied partially: ret=$ret expected=$EXPECTED_POLICY_COMMANDS")
            } else {
                Log.i(TAG, "policy applied: ret=$ret commands")
            }
            if (boot != null) {
                prefs.edit()
                    .putString("policy_boot", boot)
                    .putInt("policy_revision", POLICY_REVISION)
                    .commit()
            }
        }

        val files = Array(ASSETS.size + 1) { i ->
            if (i < ASSETS.size) {
                assets.open(ASSETS[i]).use { it.readBytes() }
            } else {
                val lib = File(context.applicationInfo.nativeLibraryDir, "libadbroot.so")
                if (!lib.isFile) {
                    Log.e(TAG, "libadbroot.so missing from ${lib.absolutePath}")
                    return false
                }
                lib.readBytes()
            }
        }
        var deployRet = Int.MIN_VALUE
        for (i in 0 until 3) {
            deployRet = Natives.deployUserland(files)
            if (deployRet == 0) break
            Log.w(TAG, "deployUserland not ready (try $i): $deployRet")
            Thread.sleep(200)
        }
        if (deployRet != 0) {
            Log.e(TAG, "deployUserland FAILED: $deployRet")
            return false
        }
        Log.i(TAG, "userland + libadbroot deployed to /data/adb/ksu")

        migrateRootProfiles()

        ready = true
        val edit = prefs.edit()
            .putBoolean("ready", true)
            .putInt("revision", BOOTSTRAP_REVISION)
        if (boot != null) {
            edit.putString("ready_boot", boot)
        }
        edit.commit()
        return true
    }
}

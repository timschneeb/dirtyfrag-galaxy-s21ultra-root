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
    private const val BOOTSTRAP_REVISION = 2
    private const val ASSET_POLICY = "pol_all.sepolicy"
    private val ASSETS = arrayOf(
        "ksud", "su", "ksudrain", "ksuev", "busybox", "mrun.sh", "ksudshim.sh"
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

        val policyDoneThisBoot = boot != null && prefs.getString("policy_boot", null) == boot
        if (!policyDoneThisBoot) {
            val policy = assets.open(ASSET_POLICY).use { it.readBytes() }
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
            Log.i(TAG, "policy applied: ret=$ret commands")
            if (boot != null) {
                prefs.edit().putString("policy_boot", boot).commit()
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

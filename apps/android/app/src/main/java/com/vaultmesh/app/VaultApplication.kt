package com.vaultmesh.app

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.util.concurrent.atomic.AtomicInteger

class VaultApplication : Application() {
    internal val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    internal val activeMainActivities = AtomicInteger(0)

    internal val lockController: VaultLockController by lazy {
        VaultLockController(
            clock = { SystemClock.elapsedRealtime() },
            getTimeoutMs = { AutoLockPolicyStore.readTimeout(this).durationMs },
            performLock = {
                AutofillRequests.clear()
                runCatching { VaultNativeBridge.lock() }
            },
        )
    }

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                lockController.onScreenOff()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(screenOffReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(screenOffReceiver, filter)
        }
    }
}

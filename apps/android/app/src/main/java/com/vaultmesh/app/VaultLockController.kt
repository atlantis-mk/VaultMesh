package com.vaultmesh.app

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.concurrent.CopyOnWriteArraySet

enum class AutoLockTimeout(
    val key: String,
    val durationMs: Long,
    val label: String,
) {
    IMMEDIATE("immediate", 0L, "离开后立即"),
    ONE_MINUTE("1m", 60_000L, "1 分钟"),
    TWO_MINUTES("2m", 120_000L, "2 分钟"),
    FIVE_MINUTES("5m", 300_000L, "5 分钟"),
    TEN_MINUTES("10m", 600_000L, "10 分钟");

    companion object {
        val DEFAULT = TWO_MINUTES

        fun fromKey(key: String?): AutoLockTimeout =
            entries.firstOrNull { it.key == key } ?: DEFAULT
    }
}

internal object AutoLockPolicyStore {
    private const val PREFS = "vault-lock-policy"
    private const val KEY_TIMEOUT = "auto_lock_timeout"

    fun readTimeout(context: Context): AutoLockTimeout {
        val key = runCatching {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_TIMEOUT, null)
        }.getOrNull()
        return AutoLockTimeout.fromKey(key)
    }

    fun writeTimeout(context: Context, timeout: AutoLockTimeout) {
        runCatching {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_TIMEOUT, timeout.key)
                .apply()
        }
    }
}

/**
 * Pure-software process-scoped Vault auto-lock controller using a monotonic clock
 * so background freezes cannot bypass lock expiry. Never alters OS screen lock.
 */
internal class VaultLockController(
    private val clock: () -> Long,
    private val getTimeoutMs: () -> Long,
    private val performLock: () -> Unit,
) {
    private val gate = Any()
    private val listeners = CopyOnWriteArraySet<() -> Unit>()
    private var backgroundedAtMs: Long? = null
    private var unfocusedSinceMs: Long? = null
    private var unfocusedGraceLimitMs: Long = 60_000L
    private var screenLockedWhileAway: Boolean = false
    private var backgroundJob: Job? = null
    private var unfocusedJob: Job? = null
    private var lastInteractionMs: Long = clock()

    fun registerListener(listener: () -> Unit) {
        listeners.add(listener)
    }

    fun unregisterListener(listener: () -> Unit) {
        listeners.remove(listener)
    }

    fun lockNow() {
        synchronized(gate) {
            backgroundedAtMs = null
            unfocusedSinceMs = null
            backgroundJob?.cancel()
            backgroundJob = null
            unfocusedJob?.cancel()
            unfocusedJob = null
        }
        performLock()
        for (listener in listeners) {
            listener()
        }
    }

    fun onScreenOff() {
        synchronized(gate) {
            screenLockedWhileAway = true
        }
        lockNow()
    }

    fun onUserInteraction() {
        synchronized(gate) {
            lastInteractionMs = clock()
            if (unfocusedSinceMs != null) {
                unfocusedSinceMs = lastInteractionMs
            }
        }
    }

    fun onActivityBackgrounded(isChangingConfigurations: Boolean, scope: CoroutineScope) {
        if (isChangingConfigurations) return
        val timeoutMs = getTimeoutMs()
        if (timeoutMs <= 0L) {
            lockNow()
            return
        }
        val stamp = clock()
        val job: Job
        synchronized(gate) {
            backgroundJob?.cancel()
            unfocusedJob?.cancel()
            unfocusedJob = null
            unfocusedSinceMs = null
            backgroundedAtMs = stamp
            job = scope.launch {
                delay(timeoutMs)
                val shouldLock = synchronized(gate) {
                    backgroundedAtMs == stamp && (clock() - stamp) >= timeoutMs
                }
                if (shouldLock) {
                    lockNow()
                }
            }
            backgroundJob = job
        }
    }

    fun enforceLockBeforeForeground(isDeviceLocked: Boolean): Boolean {
        val expired = synchronized(gate) {
            backgroundJob?.cancel()
            backgroundJob = null
            val timeoutMs = getTimeoutMs()
            val bgStart = backgroundedAtMs
            val focusStart = unfocusedSinceMs
            val elapsedBg = bgStart?.let { clock() - it }
            val elapsedUnfocused = focusStart?.let { clock() - it }
            val result = screenLockedWhileAway ||
                isDeviceLocked ||
                (elapsedBg != null && (timeoutMs <= 0L || elapsedBg >= timeoutMs)) ||
                (elapsedUnfocused != null && elapsedUnfocused >= unfocusedGraceLimitMs)
            screenLockedWhileAway = false
            backgroundedAtMs = null
            unfocusedSinceMs = null
            unfocusedJob?.cancel()
            unfocusedJob = null
            result
        }
        if (expired) {
            lockNow()
            return true
        }
        synchronized(gate) {
            lastInteractionMs = clock()
        }
        return false
    }

    fun onWindowFocusChanged(
        hasFocus: Boolean,
        isInMultiWindowMode: Boolean,
        hasInAppModal: Boolean,
        scope: CoroutineScope,
    ) {
        if (hasFocus || !isInMultiWindowMode || hasInAppModal) {
            synchronized(gate) {
                unfocusedSinceMs = null
                unfocusedJob?.cancel()
                unfocusedJob = null
            }
            return
        }
        val timeoutMs = getTimeoutMs()
        val effectiveDelay = if (timeoutMs > 0L) timeoutMs else 60_000L
        val start = clock()
        synchronized(gate) {
            unfocusedJob?.cancel()
            unfocusedSinceMs = start
            unfocusedGraceLimitMs = effectiveDelay
            unfocusedJob = scope.launch {
                delay(effectiveDelay)
                val shouldLock = synchronized(gate) {
                    unfocusedSinceMs == start && (clock() - start) >= effectiveDelay
                }
                if (shouldLock) {
                    lockNow()
                }
            }
        }
    }

    fun checkMultiWindowFocusExpiry(
        isInMultiWindowMode: Boolean,
        hasFocus: Boolean,
        hasInAppModal: Boolean,
    ): Boolean {
        if (!isInMultiWindowMode || hasFocus || hasInAppModal) return false
        val expired = synchronized(gate) {
            val start = unfocusedSinceMs ?: return@synchronized false
            (clock() - start) >= unfocusedGraceLimitMs
        }
        if (expired) {
            lockNow()
            return true
        }
        return false
    }

    fun onTaskOrActivityDestroyed(isChangingConfigurations: Boolean) {
        if (!isChangingConfigurations) {
            lockNow()
        }
    }

    fun onColdActivityCreate(activeActivities: Int, savedInstanceNull: Boolean) {
        if (savedInstanceNull && activeActivities <= 1) {
            lockNow()
        }
    }
}

package com.vaultmesh.app

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultLockControllerTest {
    @Test
    fun monotonicClockLocksAfterBackgroundFreezeEvenWhenTimerDoesNotFire() {
        var now = 10_000L
        var timeoutMs = 120_000L
        var locks = 0
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            val controller = VaultLockController(
                clock = { now },
                getTimeoutMs = { timeoutMs },
                performLock = { locks++ },
            )
            var listenerLocks = 0
            controller.registerListener { listenerLocks++ }

            controller.onActivityBackgrounded(isChangingConfigurations = false, scope = scope)
            // Within 2-minute grace -> remains unlocked.
            now += 60_000L
            assertFalse(controller.enforceLockBeforeForeground(isDeviceLocked = false))
            assertEquals(0, locks)

            // Process goes back to background and freezes for 3 hours without running delay().
            controller.onActivityBackgrounded(isChangingConfigurations = false, scope = scope)
            now += 3 * 60 * 60_000L
            assertTrue(controller.enforceLockBeforeForeground(isDeviceLocked = false))
            assertEquals(1, locks)
            assertEquals(1, listenerLocks)

            // Rotation never locks.
            controller.onActivityBackgrounded(isChangingConfigurations = true, scope = scope)
            now += 3 * 60 * 60_000L
            assertFalse(controller.enforceLockBeforeForeground(isDeviceLocked = false))
            assertEquals(1, locks)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun immediateTimeoutLocksSynchronouslyInOnStopAndScreenOffLocksRegardlessOfTimeout() {
        var now = 1_000L
        var timeoutMs = 0L
        var locks = 0
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            val controller = VaultLockController(
                clock = { now },
                getTimeoutMs = { timeoutMs },
                performLock = { locks++ },
            )

            // Immediate timeout locks right inside onActivityBackgrounded() before SAF callbacks run.
            controller.onActivityBackgrounded(isChangingConfigurations = false, scope = scope)
            assertEquals(1, locks)

            // With 5-minute timeout, screen-off still forces immediate software lock.
            timeoutMs = 300_000L
            controller.onScreenOff()
            assertEquals(2, locks)
            assertTrue(controller.enforceLockBeforeForeground(isDeviceLocked = false))
            assertEquals(3, locks)

            // Device locked via keyguard on return also forces lock.
            controller.onActivityBackgrounded(isChangingConfigurations = false, scope = scope)
            now += 1_000L
            assertTrue(controller.enforceLockBeforeForeground(isDeviceLocked = true))
            assertEquals(4, locks)

            // Task/activity destroy always locks when not rotating.
            controller.onTaskOrActivityDestroyed(isChangingConfigurations = true)
            assertEquals(4, locks)
            controller.onTaskOrActivityDestroyed(isChangingConfigurations = false)
            assertEquals(5, locks)

            // Cold launch into a service-kept-alive process locks stale session.
            controller.onColdActivityCreate(activeActivities = 1, savedInstanceNull = true)
            assertEquals(6, locks)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun multiWindowFocusOnlyLocksOutsideDialogsWhenTimeoutElapsed() {
        var now = 5_000L
        var timeoutMs = 0L
        var locks = 0
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            val controller = VaultLockController(
                clock = { now },
                getTimeoutMs = { timeoutMs },
                performLock = { locks++ },
            )

            // Non-multi-window focus loss (permission/dialog) never triggers timer.
            controller.onWindowFocusChanged(
                hasFocus = false,
                isInMultiWindowMode = false,
                hasInAppModal = false,
                scope = scope,
            )
            now += 120_000L
            assertFalse(controller.enforceLockBeforeForeground(isDeviceLocked = false))

            // Multi-window with an active in-app dialog does not lock while typing.
            controller.onWindowFocusChanged(
                hasFocus = false,
                isInMultiWindowMode = true,
                hasInAppModal = true,
                scope = scope,
            )
            now += 120_000L
            assertFalse(controller.checkMultiWindowFocusExpiry(isInMultiWindowMode = true, hasFocus = false, hasInAppModal = true))
            assertEquals(0, locks)

            // Multi-window focus loss with no in-app dialog protects immediate mode with 60s floor.
            controller.onWindowFocusChanged(
                hasFocus = false,
                isInMultiWindowMode = true,
                hasInAppModal = false,
                scope = scope,
            )
            assertFalse(controller.checkMultiWindowFocusExpiry(isInMultiWindowMode = true, hasFocus = false, hasInAppModal = false))
            now += 59_000L
            assertFalse(controller.checkMultiWindowFocusExpiry(isInMultiWindowMode = true, hasFocus = false, hasInAppModal = false))
            now += 2_000L
            assertTrue(controller.checkMultiWindowFocusExpiry(isInMultiWindowMode = true, hasFocus = false, hasInAppModal = false))
            assertEquals(1, locks)
        } finally {
            scope.cancel()
        }
    }
}

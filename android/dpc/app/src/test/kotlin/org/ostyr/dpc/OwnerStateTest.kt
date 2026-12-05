package org.ostyr.dpc

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf

@RunWith(RobolectricTestRunner::class)
class OwnerStateTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val dpm = context.getSystemService(DevicePolicyManager::class.java)
    private val admin = ComponentName(context, OstyrAdminReceiver::class.java)

    @Test
    fun deviceOwnerIsReported() {
        shadowOf(dpm).setDeviceOwner(admin)

        assertEquals(OwnerState.DEVICE_OWNER, ownerState(dpm, admin))
    }

    @Test
    fun activeAdminWithoutOwnershipIsAdminOnly() {
        shadowOf(dpm).setActiveAdmin(admin)

        assertEquals(OwnerState.ADMIN_ONLY, ownerState(dpm, admin))
    }

    @Test
    fun unknownComponentIsNone() {
        assertEquals(OwnerState.NONE, ownerState(dpm, admin))
    }
}

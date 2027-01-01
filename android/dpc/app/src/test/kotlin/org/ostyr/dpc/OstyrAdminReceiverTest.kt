package org.ostyr.dpc

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.util.Log
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowLog

@RunWith(RobolectricTestRunner::class)
class OstyrAdminReceiverTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val admin = ComponentName(context, OstyrAdminReceiver::class.java)

    @Test
    fun enablingLogsTheOwnerStateOnceAtInfo() {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        shadowOf(dpm).setDeviceOwner(admin)

        OstyrAdminReceiver().onEnabled(context, Intent())

        val logs = ShadowLog.getLogsForTag(LOG_TAG)
        assertEquals(1, logs.size)
        assertEquals(Log.INFO, logs.first().type)
        assertEquals("owner state DEVICE_OWNER", logs.first().msg)
    }
}

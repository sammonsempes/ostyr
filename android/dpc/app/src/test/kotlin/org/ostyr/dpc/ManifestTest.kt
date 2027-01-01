package org.ostyr.dpc

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

@RunWith(RobolectricTestRunner::class)
class ManifestTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val flags =
        PackageManager.GET_RECEIVERS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_PROVIDERS or
            PackageManager.GET_PERMISSIONS or
            PackageManager.MATCH_DISABLED_COMPONENTS
    private val packageInfo = context.packageManager.getPackageInfo(context.packageName, flags)

    @Test
    fun theOnlyComponentIsTheBoundAdminReceiver() {
        val receivers = packageInfo.receivers.orEmpty()

        assertEquals(1, receivers.size)
        assertEquals("org.ostyr.dpc.OstyrAdminReceiver", receivers.first().name)
        assertEquals("android.permission.BIND_DEVICE_ADMIN", receivers.first().permission)
        assertTrue(receivers.first().exported)
        assertNull(packageInfo.activities)
        assertNull(packageInfo.services)
        assertNull(packageInfo.providers)
    }

    @Test
    fun theAppRequestsNoPermission() {
        assertNull(packageInfo.requestedPermissions)
    }

    @Test
    fun backupIsDisabled() {
        assertEquals(0, packageInfo.applicationInfo?.flags?.and(ApplicationInfo.FLAG_ALLOW_BACKUP))
    }
}

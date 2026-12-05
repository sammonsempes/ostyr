package org.ostyr.dpc

import android.app.admin.DevicePolicyManager
import android.content.ComponentName

/** What the device policy manager says about this app's admin component. */
enum class OwnerState {
    DEVICE_OWNER,
    ADMIN_ONLY,
    NONE,
}

/** Classifies [admin] as Device Owner, plain active admin, or neither. */
fun ownerState(
    dpm: DevicePolicyManager,
    admin: ComponentName,
): OwnerState =
    when {
        dpm.isDeviceOwnerApp(admin.packageName) -> OwnerState.DEVICE_OWNER
        dpm.isAdminActive(admin) -> OwnerState.ADMIN_ONLY
        else -> OwnerState.NONE
    }

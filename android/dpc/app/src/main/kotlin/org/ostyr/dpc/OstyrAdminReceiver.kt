package org.ostyr.dpc

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.util.Log

const val LOG_TAG = "OstyrDpc"

/** Device admin entry point: logs the owner state once when the admin is enabled. */
class OstyrAdminReceiver : DeviceAdminReceiver() {
    override fun onEnabled(
        context: Context,
        intent: Intent,
    ) {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val state = ownerState(dpm, getWho(context))
        Log.i(LOG_TAG, "owner state $state")
    }
}

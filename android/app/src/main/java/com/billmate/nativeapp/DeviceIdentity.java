package com.billmate.nativeapp;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.UUID;

/** Stable identifier for this BillMate app installation. Survives app updates. */
public final class DeviceIdentity {
    private static final String PREFS = "billmate_device_identity";
    private static final String KEY_DEVICE_ID = "device_id";

    private DeviceIdentity() {}

    public static synchronized String get(Context context) {
        SharedPreferences prefs = context.getApplicationContext()
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String existing = prefs.getString(KEY_DEVICE_ID, null);
        if (existing != null && existing.matches("[0-9a-fA-F-]{36}")) return existing;

        String created = UUID.randomUUID().toString();
        if (!prefs.edit().putString(KEY_DEVICE_ID, created).commit()) {
            throw new IllegalStateException("Could not persist BillMate device identity");
        }
        return created;
    }
}

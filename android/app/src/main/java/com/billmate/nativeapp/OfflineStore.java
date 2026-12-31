package com.billmate.nativeapp;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.UUID;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;

/**
 * Durable private on-device store for offline snapshots and the sync outbox.
 * It never removes an outbox row until the server acknowledges its operation ID.
 */
public final class OfflineStore extends SQLiteOpenHelper {
    private static final String DB_NAME = "billmate_offline.db";
    private static final int DB_VERSION = 2;

    public OfflineStore(Context context) {
        super(context.getApplicationContext(), DB_NAME, null, DB_VERSION);
        setWriteAheadLoggingEnabled(true);
    }

    @Override public void onConfigure(SQLiteDatabase db) {
        super.onConfigure(db);
        db.setForeignKeyConstraintsEnabled(true);
    }

    @Override public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE metadata (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)");
        db.execSQL("CREATE TABLE records (" +
            "entity_type TEXT NOT NULL, local_id TEXT NOT NULL, server_id TEXT, " +
            "payload TEXT NOT NULL, updated_at INTEGER NOT NULL, " +
            "PRIMARY KEY(entity_type, local_id))");
        db.execSQL("CREATE INDEX records_server_id_idx ON records(entity_type, server_id)");
        db.execSQL("CREATE TABLE outbox (" +
            "operation_id TEXT PRIMARY KEY NOT NULL, entity_type TEXT NOT NULL, " +
            "action TEXT NOT NULL, payload TEXT NOT NULL, event_at INTEGER NOT NULL, " +
            "captured_at INTEGER NOT NULL, device_sequence INTEGER NOT NULL, " +
            "state TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0, " +
            "last_error TEXT)");
        db.execSQL("CREATE INDEX outbox_pending_idx ON outbox(state, event_at, device_sequence)");
        db.execSQL("INSERT INTO metadata(key,value) VALUES('schema_version','2')");
    }

    @Override public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        // Version 1 stored JSON as plaintext. Protect existing snapshots and
        // queued operations in place; never discard unsynced work on upgrade.
        if (oldVersion < 2) {
            encryptLegacyPayloads(db, "records");
            encryptLegacyPayloads(db, "outbox");
            db.execSQL("UPDATE metadata SET value='2' WHERE key='schema_version'");
        }
    }

    private void encryptLegacyPayloads(SQLiteDatabase db, String table) {
        try (Cursor cursor = db.query(table, new String[]{"rowid", "payload"},
                null, null, null, null, null)) {
            while (cursor.moveToNext()) {
                long rowId = cursor.getLong(0);
                String payload = cursor.getString(1);
                if (payload != null && !payload.startsWith("enc1:")) {
                    ContentValues values = new ContentValues();
                    values.put("payload", OfflineCrypto.encrypt(payload));
                    db.update(table, values, "rowid=?", new String[]{Long.toString(rowId)});
                }
            }
        } catch (JSONException error) {
            throw new IllegalStateException("Could not encrypt existing offline data", error);
        }
    }

    /** Atomically replace the cached account snapshot while preserving the sync outbox. */
    public synchronized void replaceSnapshot(JSONObject snapshot) throws JSONException {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            db.delete("records", null, null);
            String[] collections = {"categories", "items", "customers", "suppliers",
                "invoices", "purchases", "customer_payments", "supplier_payments"};
            for (String type : collections) {
                JSONArray rows = snapshot.optJSONArray(type);
                if (rows == null) continue;
                for (int i = 0; i < rows.length(); i++) {
                    JSONObject row = rows.optJSONObject(i);
                    if (row == null || row.isNull("id")) continue;
                    String id = String.valueOf(row.get("id"));
                    ContentValues values = new ContentValues();
                    values.put("entity_type", type);
                    values.put("local_id", id);
                    values.put("server_id", id);
                    values.put("payload", OfflineCrypto.encrypt(row.toString()));
                    values.put("updated_at", System.currentTimeMillis());
                    db.insertOrThrow("records", null, values);
                }
            }
            JSONObject settings = snapshot.optJSONObject("settings");
            if (settings != null) {
                ContentValues values = new ContentValues();
                values.put("entity_type", "settings");
                values.put("local_id", "account");
                values.put("server_id", "account");
                values.put("payload", OfflineCrypto.encrypt(settings.toString()));
                values.put("updated_at", System.currentTimeMillis());
                db.insertOrThrow("records", null, values);
            }
            JSONObject numbering = snapshot.optJSONObject("numbering");
            if (numbering != null) {
                putMetadata("last_known_online_sequence",
                    Integer.toString(numbering.optInt("last_known_online_sequence", 0)));
                putMetadata("next_online_invoice_number",
                    numbering.optString("next_online_invoice_number", ""));
            }
            putMetadata("account_id", snapshot.optString("account_id", ""));
            String serverTime = snapshot.optString("server_time", "");
            putMetadata("server_time", serverTime);
            try {
                long serverMillis = OffsetDateTime.parse(serverTime).toInstant().toEpochMilli();
                putMetadata("server_clock_offset_ms",
                    Long.toString(serverMillis - System.currentTimeMillis()));
            } catch (DateTimeParseException ignored) {
                // Keep the previous calibration if a response has an invalid timestamp.
            }
            putMetadata("snapshot_saved_at", Long.toString(System.currentTimeMillis()));
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    public synchronized void putRecord(String type, String localId, String serverId,
                                       JSONObject payload, long updatedAt) throws JSONException {
        ContentValues values = new ContentValues();
        values.put("entity_type", type);
        values.put("local_id", localId);
        values.put("server_id", serverId);
        values.put("payload", OfflineCrypto.encrypt(payload.toString()));
        values.put("updated_at", updatedAt);
        getWritableDatabase().insertWithOnConflict("records", null, values,
            SQLiteDatabase.CONFLICT_REPLACE);
    }

    public synchronized JSONArray getRecords(String type) throws JSONException {
        JSONArray result = new JSONArray();
        try (Cursor cursor = getReadableDatabase().query("records",
                new String[]{"payload"}, "entity_type=?", new String[]{type},
                null, null, "local_id")) {
            while (cursor.moveToNext()) result.put(new JSONObject(OfflineCrypto.decrypt(cursor.getString(0))));
        }
        return result;
    }

    public synchronized String enqueue(String type, String action, JSONObject payload,
                                       long eventAt, long capturedAt, long deviceSequence)
            throws JSONException {
        String operationId = UUID.randomUUID().toString();
        ContentValues values = new ContentValues();
        values.put("operation_id", operationId);
        values.put("entity_type", type);
        values.put("action", action);
        values.put("payload", OfflineCrypto.encrypt(payload.toString()));
        values.put("event_at", eventAt);
        values.put("captured_at", capturedAt);
        values.put("device_sequence", deviceSequence);
        values.put("state", "pending");
        getWritableDatabase().insertOrThrow("outbox", null, values);
        return operationId;
    }

    public synchronized JSONArray getPendingOperations(int limit) throws JSONException {
        JSONArray result = new JSONArray();
        try (Cursor cursor = getReadableDatabase().query("outbox", null,
                "state IN ('pending','retry')", null, null, null,
                "event_at ASC, device_sequence ASC", Integer.toString(Math.max(1, limit)))) {
            while (cursor.moveToNext()) {
                JSONObject row = new JSONObject();
                row.put("operation_id", cursor.getString(cursor.getColumnIndexOrThrow("operation_id")));
                row.put("entity_type", cursor.getString(cursor.getColumnIndexOrThrow("entity_type")));
                row.put("action", cursor.getString(cursor.getColumnIndexOrThrow("action")));
                row.put("payload", new JSONObject(OfflineCrypto.decrypt(cursor.getString(cursor.getColumnIndexOrThrow("payload")))));
                row.put("event_at", cursor.getLong(cursor.getColumnIndexOrThrow("event_at")));
                row.put("captured_at", cursor.getLong(cursor.getColumnIndexOrThrow("captured_at")));
                row.put("device_sequence", cursor.getLong(cursor.getColumnIndexOrThrow("device_sequence")));
                result.put(row);
            }
        }
        return result;
    }


    /** Keep the local invoice and its server reconciliation result for offline history. */
    public synchronized void recordSyncResult(String operationId, JSONObject result)
            throws JSONException {
        try (Cursor cursor = getReadableDatabase().query("records",
                new String[]{"payload"}, "entity_type=? AND local_id=?",
                new String[]{"offline_invoices", operationId}, null, null, null)) {
            if (!cursor.moveToFirst()) return;
            JSONObject invoice = new JSONObject(OfflineCrypto.decrypt(cursor.getString(0)));
            JSONObject serverInvoice = result.optJSONObject("invoice");
            invoice.put("sync_status", result.optString("status", "committed"));
            if (serverInvoice != null) {
                invoice.put("server_invoice_id", serverInvoice.optInt("id", 0));
                invoice.put("server_invoice_number", serverInvoice.optString("invoice_number", ""));
            }
            if (result.has("conflict") && !result.isNull("conflict")) {
                invoice.put("sync_conflict", result.getJSONObject("conflict"));
            }
            ContentValues values = new ContentValues();
            values.put("payload", OfflineCrypto.encrypt(invoice.toString()));
            values.put("updated_at", System.currentTimeMillis());
            getWritableDatabase().update("records", values,
                "entity_type=? AND local_id=?", new String[]{"offline_invoices", operationId});
        }
    }

    public synchronized void markAcknowledged(String operationId) {
        getWritableDatabase().delete("outbox", "operation_id=?",
            new String[]{operationId});
    }


    /** Stop automatic retries for a server-declared conflict; retain the queued payload. */
    public synchronized void markConflict(String operationId, String detail) {
        ContentValues values = new ContentValues();
        values.put("state", "conflict");
        values.put("last_error", detail == null ? "Sync conflict needs review" : detail);
        getWritableDatabase().update("outbox", values, "operation_id=?",
            new String[]{operationId});
        try (Cursor cursor = getReadableDatabase().query("records",
                new String[]{"payload"}, "entity_type=? AND local_id=?",
                new String[]{"offline_invoices", operationId}, null, null, null)) {
            if (cursor.moveToFirst()) {
                try {
                    JSONObject invoice = new JSONObject(OfflineCrypto.decrypt(cursor.getString(0)));
                    invoice.put("sync_status", "conflict");
                    invoice.put("sync_error", detail == null ? "Sync conflict needs review" : detail);
                    ContentValues record = new ContentValues();
                    record.put("payload", OfflineCrypto.encrypt(invoice.toString()));
                    record.put("updated_at", System.currentTimeMillis());
                    getWritableDatabase().update("records", record,
                        "entity_type=? AND local_id=?", new String[]{"offline_invoices", operationId});
                } catch (JSONException error) {
                    throw new IllegalStateException("Could not save offline sync conflict", error);
                }
            }
        }
    }

    public synchronized void markRetry(String operationId, String error) {
        ContentValues values = new ContentValues();
        values.put("state", "retry");
        try (Cursor cursor = getReadableDatabase().query("outbox", new String[]{"attempts"}, "operation_id=?", new String[]{operationId}, null, null, null)) { values.put("attempts", cursor.moveToFirst() ? cursor.getInt(0) + 1 : 1); }
        values.put("last_error", error == null ? "Sync failed" : error);
        getWritableDatabase().update("outbox", values, "operation_id=?",
            new String[]{operationId});
    }

    /** Correct device wall-clock time using the latest server snapshot calibration. */
    public synchronized long calibratedNow() {
        long offset = 0L;
        try { offset = Long.parseLong(getMetadata("server_clock_offset_ms")); }
        catch (Exception ignored) {}
        return System.currentTimeMillis() + offset;
    }

    /** Monotonic sequence persisted per installation for deterministic local ordering. */
    public synchronized long nextDeviceSequence() {
        long next = 1L;
        try { next = Long.parseLong(getMetadata("device_sequence")) + 1L; }
        catch (Exception ignored) {}
        putMetadata("device_sequence", Long.toString(next));
        return next;
    }

    public synchronized String enqueue(String type, String action, JSONObject payload,
                                       long eventAt, long capturedAt) throws JSONException {
        return enqueue(type, action, payload, eventAt, capturedAt, nextDeviceSequence());
    }


    /** Queue a new offline invoice and assign this device's stable M-prefixed number. */
    public synchronized JSONObject enqueueOfflineInvoice(JSONObject invoice, String deviceId)
            throws JSONException {
        long sequence = nextDeviceSequence();
        long lastOnline = 0L;
        try { lastOnline = Long.parseLong(getMetadata("last_known_online_sequence")); }
        catch (Exception ignored) {}
        long number = Math.max(0L, lastOnline) + sequence;
        String invoiceNumber = "M-" + number;
        invoice.put("invoice_number", invoiceNumber);
        long eventAt = calibratedNow();
        JSONObject payload = new JSONObject();
        payload.put("invoice", invoice);
        String operationId = enqueue("invoice", "create", payload, eventAt,
            System.currentTimeMillis(), sequence);
        JSONObject localInvoice = new JSONObject(invoice.toString());
        localInvoice.put("id", "offline:" + operationId);
        localInvoice.put("status", "posted");
        localInvoice.put("offline_operation_id", operationId);
        putRecord("offline_invoices", operationId, null, localInvoice, eventAt);
        JSONObject queued = new JSONObject();
        queued.put("operation_id", operationId);
        queued.put("device_sequence", sequence);
        queued.put("invoice", localInvoice);
        return queued;
    }

    public synchronized int pendingCount() {
        try (Cursor cursor = getReadableDatabase().rawQuery(
                "SELECT COUNT(*) FROM outbox WHERE state IN ('pending','retry')", null)) {
            return cursor.moveToFirst() ? cursor.getInt(0) : 0;
        }
    }

    public synchronized void putMetadata(String key, String value) {
        ContentValues values = new ContentValues();
        values.put("key", key);
        values.put("value", value);
        getWritableDatabase().insertWithOnConflict("metadata", null, values,
            SQLiteDatabase.CONFLICT_REPLACE);
    }

    public synchronized String getMetadata(String key) {
        try (Cursor cursor = getReadableDatabase().query("metadata",
                new String[]{"value"}, "key=?", new String[]{key},
                null, null, null)) {
            return cursor.moveToFirst() ? cursor.getString(0) : null;
        }
    }
}

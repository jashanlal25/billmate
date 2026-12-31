package com.billmate.nativeapp;

import android.annotation.SuppressLint;
import android.app.*;
import android.content.*;
import android.database.Cursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.provider.ContactsContract;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.print.PrintAttributes;
import android.print.PrintDocumentAdapter;
import android.print.PrintDocumentInfo;
import android.print.PrintManager;
import android.webkit.*;
import android.view.*;
import android.widget.*;
import androidx.webkit.WebViewCompat;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebViewFeature;
import androidx.core.content.FileProvider;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.fragment.app.FragmentActivity;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import org.json.*;

public final class MainActivity extends FragmentActivity {
    private static final int PICK_FILE = 10, SAVE_FILE = 11, UPDATE_PERMISSION = 12, PICK_CONTACT = 13, CONTACT_PERMISSION = 14;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    // The update notice is eligible only during the first two minutes of this app launch.
    private final long appOpenedAtElapsedMs = android.os.SystemClock.elapsedRealtime();
    private WebView web;
    private OfflineStore offlineStore;
    private String deviceId;
    private TextView status;
    private LinearLayout toolbar;
    private Button retry;
    private ValueCallback<Uri[]> fileCallback;
    private File pendingShare, pendingDownload, pendingUpdateApk;
    private String pendingName;
    private volatile NativeInventoryFile nativeInventoryFile;

    private static final class NativeInventoryFile {
        final File file;
        final String name;
        final String path = "/share-target/native-file/" + UUID.randomUUID();

        NativeInventoryFile(File file, String name) {
            this.file = file;
            this.name = name;
        }
    }
    private boolean busy;
    private volatile boolean offlineBootstrapInFlight;
    private volatile boolean offlineOutboxSyncInFlight;
    private long lastOfflineBootstrapAttempt;
    private BiometricVault biometricVault;
    private boolean activityResumed;
    private int keyboardGeneration;
    private WebView tehseenCaptureWeb;
    private final Handler tehseenHandler = new Handler(Looper.getMainLooper());
    private final Handler offlineSyncHandler = new Handler(Looper.getMainLooper());
    private final Runnable offlineSnapshotRefresh = new Runnable() {
        @Override public void run() {
            if (activityResumed) {
                maybeRefreshOfflineSnapshot();
                maybeSyncOfflineOutbox();
            }
            offlineSyncHandler.postDelayed(this, 300000L);
        }
    };

    private JavaScriptReplyProxy tehseenReply;
    private String tehseenRequestId;
    private boolean tehseenCaptureBusy;
    private int tehseenGeneration;
    private int tehseenAttempts;
    private Runnable tehseenTimeout;

    @SuppressLint("SetJavaScriptEnabled")
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        offlineStore = new OfflineStore(this);
        deviceId = DeviceIdentity.get(this);
        offlineStore.putMetadata("device_id", deviceId);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.rgb(18, 34, 56));
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            view.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        toolbar = new LinearLayout(this);
        toolbar.setGravity(Gravity.CENTER_VERTICAL);
        status = new TextView(this);
        status.setTextColor(Color.WHITE);
        status.setText("BillMate Native");
        status.setPadding(8, 8, 8, 8);
        toolbar.addView(status, new LinearLayout.LayoutParams(0, -2, 1));
        retry = new Button(this);
        retry.setText("Retry");
        retry.setVisibility(View.GONE);
        retry.setOnClickListener(view -> {
            if (pendingShare != null && pendingShare.exists()) openPending();
            else web.reload();
        });
        toolbar.addView(retry);
        toolbar.setVisibility(View.GONE);

        web = new WebView(this) {
            @Override public boolean onKeyPreIme(int keyCode, KeyEvent event) {
                if (keyCode == KeyEvent.KEYCODE_BACK && event.getAction() == KeyEvent.ACTION_DOWN) {
                    keyboardGeneration++;
                    notifyBillingKeyboard("billmate:keyboard-dismissed");
                }
                return super.onKeyPreIme(keyCode, event);
            }
        };
        web.setId(R.id.billmate_webview);
        web.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_YES);
        biometricVault = new BiometricVault(this);
        web.setBackgroundColor(Color.rgb(18, 34, 56));
        FrameLayout content = new FrameLayout(this);
        content.addView(web, new FrameLayout.LayoutParams(-1, -1));
        setupTehseenCaptureWeb(content);
        int unit = Math.max(1, Math.round(getResources().getDisplayMetrics().density));
        ProgressBar spinner = new ProgressBar(this);
        toolbar.addView(spinner, 0, new LinearLayout.LayoutParams(24 * unit, 24 * unit));
        toolbar.setPadding(12 * unit, 4 * unit, 12 * unit, 4 * unit);
        toolbar.setBackgroundColor(Color.rgb(25, 43, 67));
        status.setTextSize(13);
        status.setMaxLines(2);
        FrameLayout.LayoutParams floating = new FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        floating.setMargins(16 * unit, 0, 16 * unit, 16 * unit);
        content.addView(toolbar, floating);
        root.addView(content, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(root);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        // The Android WebView does not expose navigator.contacts. Bridge the
        // app's contact button to the real Android contact picker instead.
        web.addJavascriptInterface(new NativeContactsBridge(), "BillMateNative");
        settings.setUserAgentString(settings.getUserAgentString() + " BillMateNative/" + BuildConfig.VERSION_NAME);
        // The existing website gates its persistent file batch on standalone mode.
        // Set this before page scripts run, only on the exact BillMate origin.
        if (WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
            WebViewCompat.addDocumentStartJavaScript(web,
                "window.__BILLMATE_NATIVE__=true;window.__BILLMATE_IMAGE_SHARE__=true;Object.defineProperty(navigator,'standalone',{get:()=>true});",
                Collections.singleton(ShareUpload.ORIGIN));
        } else {
            new AlertDialog.Builder(this).setTitle("Update Android System WebView")
                .setMessage("Update Android System WebView in the Play Store to enable shared-file processing in this app.")
                .setPositiveButton("OK", null).show();
        }
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(web, "BillMateNativeKeyboard",
                Collections.singleton(ShareUpload.ORIGIN), (view, message, origin, mainFrame, reply) -> {
                    if (!mainFrame || !ShareUpload.isTrusted(origin.toString()) || !"show".equals(message.getData())) return;
                    showBillingKeyboard();
                });
            WebViewCompat.addWebMessageListener(web, "BillMateNativeContacts",
                Collections.singleton(ShareUpload.ORIGIN), (view, message, origin, mainFrame, reply) -> {
                    if (!mainFrame || !ShareUpload.isTrusted(origin.toString())) return;
                    if ("pick".equals(message.getData())) requestContactPicker();
                });
            WebViewCompat.addWebMessageListener(web, "BillMateNativeAuth",
                Collections.singleton(ShareUpload.ORIGIN), (view, message, origin, mainFrame, reply) -> {
                    if (!mainFrame || !ShareUpload.isTrusted(origin.toString()) || message.getData() == null) return;
                    biometricVault.receive(message.getData(), reply);
                });
            WebViewCompat.addWebMessageListener(web, "BillMateNativeShare",
                Collections.singleton(ShareUpload.ORIGIN), (view, message, origin, mainFrame, reply) -> {
                    if (!mainFrame || !ShareUpload.isTrusted(origin.toString()) || message.getData() == null) return;
                    receiveGeneratedFile(message.getData());
                });

            WebViewCompat.addWebMessageListener(web, "BillMateNativeOffline",
                Collections.singleton(ShareUpload.ORIGIN), (view, message, origin, mainFrame, reply) -> {
                    if (!mainFrame || !ShareUpload.isTrusted(origin.toString()) || message.getData() == null) return;
                    try {
                        JSONObject request = new JSONObject(message.getData());
                        String action = request.optString("action");
                        if ("get_snapshot".equals(action)) {
                            JSONObject snapshot = new JSONObject();
                            String[] types = {"categories", "items", "customers", "suppliers",
                                "invoices", "purchases", "customer_payments", "supplier_payments",
                                "offline_invoices"};
                            for (String type : types) snapshot.put(type, offlineStore.getRecords(type));
                            JSONObject settings = new JSONObject();
                            String rawSettings = offlineStore.getRecords("settings").optJSONObject(0) == null
                                ? null : offlineStore.getRecords("settings").optJSONObject(0).toString();
                            if (rawSettings != null) snapshot.put("settings", new JSONObject(rawSettings));
                            snapshot.put("account_id", offlineStore.getMetadata("account_id") == null
                                ? "" : offlineStore.getMetadata("account_id"));
                            reply.postMessage(new JSONObject().put("ok", true)
                                .put("snapshot", snapshot).toString());
                            return;
                        }
                        if (!"queue_invoice".equals(action)) return;
                        JSONObject invoice = request.optJSONObject("invoice");
                        if (invoice == null || invoice.optJSONArray("lines") == null
                                || invoice.optJSONArray("lines").length() == 0) {
                            reply.postMessage(new JSONObject().put("ok", false)
                                .put("error", "Invoice data is incomplete").toString());
                            return;
                        }
                        JSONObject queued = offlineStore.enqueueOfflineInvoice(invoice, deviceId);
                        JSONObject response = new JSONObject();
                        response.put("ok", true);
                        response.put("operation_id", queued.optString("operation_id"));
                        response.put("device_sequence", queued.optLong("device_sequence"));
                        response.put("invoice", queued.optJSONObject("invoice"));
                        reply.postMessage(response.toString());
                        maybeSyncOfflineOutbox();
                    } catch (Exception error) {
                        try {
                            reply.postMessage(new JSONObject().put("ok", false)
                                .put("error", "Could not save offline invoice locally").toString());
                        } catch (JSONException ignored) {}
                    }
                });
            WebViewCompat.addWebMessageListener(web, "BillMateNativeTehseen",
                Collections.singleton(ShareUpload.ORIGIN), (view, message, origin, mainFrame, reply) -> {
                    if (!mainFrame || !ShareUpload.isTrusted(origin.toString()) || message.getData() == null) return;
                    try {
                        JSONObject request = new JSONObject(message.getData());
                        if (!"capture".equals(request.optString("action"))) return;
                        String id = request.optString("id");
                        if (!id.matches("[A-Za-z0-9._-]{1,80}")) return;
                        beginTehseenCapture(request.optString("url"), id, reply);
                    } catch (JSONException ignored) {
                        // Invalid page messages are ignored; no URL is loaded.
                    }
                });
        }
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, false);
        web.setWebViewClient(new WebViewClient() {
            @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                NativeInventoryFile local = nativeInventoryFile;
                Uri url = request.getUrl();
                if (local == null || request.isForMainFrame() || !"GET".equals(request.getMethod())
                        || !ShareUpload.isTrusted(url.toString()) || !local.path.equals(url.getEncodedPath())) {
                    return null;
                }
                try {
                    Map<String, String> headers = new HashMap<>();
                    headers.put("Cache-Control", "no-store");
                    headers.put("Content-Disposition", "attachment");
                    headers.put("X-Content-Type-Options", "nosniff");
                    headers.put("X-BillMate-Filename", Uri.encode(local.name));
                    return new WebResourceResponse("application/octet-stream", null, 200, "OK",
                        headers, new FileInputStream(local.file));
                } catch (IOException e) {
                    return new WebResourceResponse("text/plain", "UTF-8", 404, "File unavailable",
                        Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
                }
            }

            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                if (ShareUpload.isTrusted(request.getUrl().toString())) return false;
                if (request.isForMainFrame()) openExternal(request.getUrl());
                return true;
            }
            @Override public void onPageStarted(WebView view, String url, android.graphics.Bitmap favicon) {
                keyboardGeneration++;
                biometricVault.cancel();
                // Reverification belongs to fingerprint setup, not password saving.
                boolean setup = ShareUpload.isTrusted(url) && Uri.parse(url).getPath().equals("/auth/fingerprint/setup");
                web.setImportantForAutofill(setup ? View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS : View.IMPORTANT_FOR_AUTOFILL_YES);
                if (setup) {
                    android.view.autofill.AutofillManager manager = getSystemService(android.view.autofill.AutofillManager.class);
                    if (manager != null) manager.cancel();
                }
                if (!busy) { toolbar.setVisibility(View.VISIBLE); status.setText("Opening…"); }
            }
            @Override public void onPageFinished(WebView view, String url) {
                // Persist the authenticated WebView cookie after navigation/login so
                // closing or backgrounding the APK does not behave like Logout.
                if (ShareUpload.isTrusted(url)) {
                    CookieManager.getInstance().flush();
                    maybeRefreshOfflineSnapshot();
                    maybeSyncOfflineOutbox();
                    long remaining = Math.max(0L, 120000L - (android.os.SystemClock.elapsedRealtime() - appOpenedAtElapsedMs));
                    String noticeInit = "if(window.BillMateUpdateNoticeInit)window.BillMateUpdateNoticeInit("
                        + org.json.JSONObject.quote(BuildConfig.VERSION_NAME) + "," + BuildConfig.VERSION_CODE + "," + remaining + ");";
                    view.evaluateJavascript(noticeInit, null);
                }
                if (!busy && retry.getVisibility() != View.VISIBLE) toolbar.setVisibility(View.GONE);
            }
            @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame() && !busy) showError("Page could not load. Check your connection.");
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (!ShareUpload.isTrusted(view.getUrl())) return false;
                if (fileCallback != null) fileCallback.onReceiveValue(null);
                fileCallback = callback;
                Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                pick.addCategory(Intent.CATEGORY_OPENABLE);
                pick.setType("*/*");
                pick.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, params.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE);
                try { startActivityForResult(pick, PICK_FILE); }
                catch (ActivityNotFoundException e) { fileCallback.onReceiveValue(null); fileCallback = null; }
                return true;
            }
        });
        web.setDownloadListener((url, agent, disposition, mime, size) -> {
            if (busy || pendingDownload != null) { toast("Finish the current transfer first."); return; }
            if (!ShareUpload.isTrusted(web.getUrl())) return;
            String name = ShareUpload.safeName(URLUtil.guessFileName(url, disposition, mime));
            if (url.startsWith("blob:" + ShareUpload.ORIGIN + "/")) downloadBlob(url, name, mime);
            else if (ShareUpload.isTrusted(url)) downloadFile(url, name, mime);
        });
        // Saved WebView state avoids reposting a share when Android recreates this activity.
        if (state != null && web.restoreState(state) != null) {
            String cached = state.getString("pendingShare");
            if (cached != null) {
                File file = new File(getCacheDir(), cached);
                if (file.exists()) { pendingShare = file; pendingName = state.getString("pendingName", "shared_document");
                    showError("Tap Retry to reopen the saved attachment."); }
            }
        } else {
            if (IncomingShare.isShare(getIntent())) handleShare(getIntent());
            else web.loadUrl(ShareUpload.ORIGIN + "/");
        }
        // Cache is private and excluded from backups; expire abandoned transfer files.
        File[] old = getCacheDir().listFiles();
        if (old != null) for (File file : old)
            if (file.getName().startsWith("billmate-") && System.currentTimeMillis() - file.lastModified() > 86400000L) file.delete();
        File shareRoot = new File(getCacheDir(), "shares");
        File[] oldShares = shareRoot.listFiles();
        if (oldShares != null) for (File folder : oldShares)
            if (System.currentTimeMillis() - folder.lastModified() > 86400000L) {
                File[] files = folder.listFiles();
                if (files != null) for (File item : files) item.delete();
                folder.delete();
            }
    }


    /**
     * Refresh the encrypted local snapshot after an authenticated page load.
     * A failed/offline request leaves the last good snapshot and outbox untouched.
     */
    private void maybeRefreshOfflineSnapshot() {
        if (offlineBootstrapInFlight) return;
        long now = android.os.SystemClock.elapsedRealtime();
        if (now - lastOfflineBootstrapAttempt < 300000L) return;
        String cookie = CookieManager.getInstance().getCookie(ShareUpload.ORIGIN);
        if (cookie == null || cookie.trim().isEmpty()) return;
        lastOfflineBootstrapAttempt = now;
        offlineBootstrapInFlight = true;
        worker.execute(() -> {
            HttpURLConnection connection = null;
            try {
                URL url = new URL(ShareUpload.ORIGIN + "/api/mobile-sync/bootstrap");
                connection = (HttpURLConnection) url.openConnection();
                connection.setRequestMethod("GET");
                connection.setConnectTimeout(12000);
                connection.setReadTimeout(30000);
                connection.setRequestProperty("Accept", "application/json");
                connection.setRequestProperty("Cookie", cookie);
                int code = connection.getResponseCode();
                if (code != HttpURLConnection.HTTP_OK) return;
                try (InputStream input = connection.getInputStream();
                     ByteArrayOutputStream output = new ByteArrayOutputStream()) {
                    byte[] buffer = new byte[16384];
                    int count;
                    while ((count = input.read(buffer)) != -1) {
                        output.write(buffer, 0, count);
                        if (output.size() > 32 * 1024 * 1024) {
                            throw new IOException("Offline snapshot is too large");
                        }
                    }
                    JSONObject snapshot = new JSONObject(output.toString("UTF-8"));
                    if (snapshot.optInt("schema_version", 0) != 1) {
                        throw new IOException("Unsupported offline snapshot version");
                    }
                    OfflineStore snapshotStore = new OfflineStore(getApplicationContext());
                    try {
                        snapshotStore.replaceSnapshot(snapshot);
                    } finally {
                        snapshotStore.close();
                    }
                }
            } catch (Exception ignored) {
                // Keep the previous complete snapshot; a later online page load retries.
            } finally {
                if (connection != null) connection.disconnect();
                offlineBootstrapInFlight = false;
            }
        });
    }


    /** Upload queued offline invoice operations. The server owns idempotency and conflict decisions. */
    private void maybeSyncOfflineOutbox() {
        if (offlineOutboxSyncInFlight || offlineStore == null || offlineStore.pendingCount() == 0) return;
        String cookie = CookieManager.getInstance().getCookie(ShareUpload.ORIGIN);
        if (cookie == null || cookie.trim().isEmpty()) return;
        offlineOutboxSyncInFlight = true;
        worker.execute(() -> {
            try {
                JSONArray pending = offlineStore.getPendingOperations(25);
                for (int i = 0; i < pending.length(); i++) {
                    JSONObject queued = pending.optJSONObject(i);
                    if (queued == null) continue;
                    String operationId = queued.optString("operation_id", "");
                    HttpURLConnection connection = null;
                    try {
                        if (!"invoice".equals(queued.optString("entity_type"))
                                || !"create".equals(queued.optString("action"))) {
                            offlineStore.markRetry(operationId, "Unsupported offline operation type");
                            continue;
                        }
                        long eventMillis = queued.optLong("event_at", 0L);
                        if (eventMillis <= 0L) {
                            offlineStore.markRetry(operationId, "Offline event timestamp is missing");
                            continue;
                        }
                        JSONObject requestBody = new JSONObject();
                        requestBody.put("operation_id", operationId);
                        requestBody.put("device_id", deviceId);
                        requestBody.put("device_sequence", queued.optLong("device_sequence"));
                        requestBody.put("operation_type", "invoice.create");
                        requestBody.put("event_at", new java.text.SimpleDateFormat(
                            "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", java.util.Locale.US) {{
                                setTimeZone(java.util.TimeZone.getTimeZone("UTC"));
                            }}.format(new java.util.Date(eventMillis)));
                        requestBody.put("payload", queued.optJSONObject("payload"));

                        URL url = new URL(ShareUpload.ORIGIN + "/api/mobile-sync/operations");
                        connection = (HttpURLConnection) url.openConnection();
                        connection.setRequestMethod("POST");
                        connection.setConnectTimeout(12000);
                        connection.setReadTimeout(30000);
                        connection.setDoOutput(true);
                        connection.setRequestProperty("Accept", "application/json");
                        connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                        connection.setRequestProperty("Cookie", cookie);
                        byte[] bytes = requestBody.toString().getBytes(StandardCharsets.UTF_8);
                        try (OutputStream output = connection.getOutputStream()) {
                            output.write(bytes);
                        }
                        int code = connection.getResponseCode();
                        InputStream response = code >= 200 && code < 400
                            ? connection.getInputStream() : connection.getErrorStream();
                        String responseText = "";
                        if (response != null) {
                            try (InputStream input = response;
                                 ByteArrayOutputStream output = new ByteArrayOutputStream()) {
                                byte[] buffer = new byte[4096];
                                int count;
                                while ((count = input.read(buffer)) != -1) {
                                    output.write(buffer, 0, count);
                                    if (output.size() > 2 * 1024 * 1024) break;
                                }
                                responseText = output.toString("UTF-8");
                            }
                        }
                        if (code == HttpURLConnection.HTTP_CREATED || code == HttpURLConnection.HTTP_OK) {
                            JSONObject result = new JSONObject(responseText);
                            String state = result.optString("status", "");
                            if ("committed".equals(state) || "conflict".equals(state)) {
                                offlineStore.recordSyncResult(operationId, result);
                                if ("conflict".equals(state)) {
                                    offlineStore.putMetadata("last_sync_conflict", result.toString());
                                }
                                offlineStore.markAcknowledged(operationId);
                            } else {
                                offlineStore.markRetry(operationId, "Server did not confirm operation");
                            }
                        } else if (code == HttpURLConnection.HTTP_CONFLICT) {
                            // A 409 is a durable conflict, not a transient network failure.
                            // Keep the encrypted payload but stop retrying it automatically.
                            offlineStore.markConflict(operationId,
                                responseText.isEmpty() ? "Server reported an offline invoice conflict"
                                    : responseText.substring(0, Math.min(500, responseText.length())));
                            offlineStore.putMetadata("last_sync_conflict", responseText);
                        } else {
                            offlineStore.markRetry(operationId,
                                "Server sync returned HTTP " + code + (responseText.isEmpty() ? "" : ": " + responseText.substring(0, Math.min(300, responseText.length()))));
                        }
                    } catch (Exception error) {
                        offlineStore.markRetry(operationId, "Sync will retry: " + error.getClass().getSimpleName());
                        break;
                    } finally {
                        if (connection != null) connection.disconnect();
                    }
                }
            } catch (Exception ignored) {
                // Pending rows remain durable and are retried on the next foreground cycle.
            } finally {
                offlineOutboxSyncInFlight = false;
            }
        });
    }

    private void setupTehseenCaptureWeb(FrameLayout parent) {
        // A separate, hidden WebView lets the supplier page render on the phone's
        // network without navigating away from the authenticated BillMate screen.
        // No JavaScript interface or credentials are exposed to the supplier page.
        tehseenCaptureWeb = new WebView(this);
        WebSettings settings = tehseenCaptureWeb.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(tehseenCaptureWeb, false);
        // Keep the supplier page at the real phone viewport so responsive
        // layouts do not hide the offer table as they would in a 1px WebView.
        // It is transparent and non-interactive; taps continue to the BillMate view.
        tehseenCaptureWeb.setAlpha(0f);
        tehseenCaptureWeb.setClickable(false);
        tehseenCaptureWeb.setLongClickable(false);
        tehseenCaptureWeb.setFocusable(false);
        tehseenCaptureWeb.setFocusableInTouchMode(false);
        tehseenCaptureWeb.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
        // A transparent VISIBLE WebView can still participate in hit testing.
        // Keep it out of the touch hierarchy except while loading Tehseen.
        tehseenCaptureWeb.setVisibility(View.INVISIBLE);
        parent.addView(tehseenCaptureWeb,
            new FrameLayout.LayoutParams(-1, -1));
        tehseenCaptureWeb.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                if (!request.isForMainFrame()) return false;
                return !TehseenOfferCapture.isAllowedUrl(request.getUrl().toString());
            }

            @Override public void onPageStarted(WebView view, String url, android.graphics.Bitmap favicon) {
                if (!tehseenCaptureBusy) return;
                if (!TehseenOfferCapture.isAllowedUrl(url)) {
                    finishTehseenCapture(null, 0, "Tehseen redirected to an unsupported page. Check the offer link.");
                    return;
                }
                tehseenGeneration++;
            }

            @Override public void onPageFinished(WebView view, String url) {
                if (!tehseenCaptureBusy || !TehseenOfferCapture.isAllowedUrl(url)) return;
                final int generation = tehseenGeneration;
                tehseenHandler.postDelayed(() -> inspectTehseenPage(generation), 900);
            }

            @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (tehseenCaptureBusy && request.isForMainFrame()) {
                    finishTehseenCapture(null, 0, "Could not open the Tehseen offer page on this phone. Check your connection and link.");
                }
            }
        });
    }

    private void beginTehseenCapture(String url, String id, JavaScriptReplyProxy reply) {
        if (tehseenCaptureBusy) {
            postTehseenReply(reply, id, null, 0, "Another supplier link is already being read. Try again.");
            return;
        }
        if (!TehseenOfferCapture.isAllowedUrl(url)) {
            postTehseenReply(reply, id, null, 0, "Only Tehseen offer-upload links are supported.");
            return;
        }
        tehseenCaptureBusy = true;
        tehseenReply = reply;
        tehseenRequestId = id;
        tehseenAttempts = 0;
        tehseenCaptureWeb.setVisibility(View.VISIBLE);
        tehseenTimeout = () -> finishTehseenCapture(null, 0,
            "Tehseen did not finish loading the offer list. Open the link in Chrome once to check that it is available.");
        tehseenHandler.postDelayed(tehseenTimeout, 40000);
        tehseenCaptureWeb.loadUrl(url);
    }

    private void inspectTehseenPage(int generation) {
        if (!tehseenCaptureBusy || generation != tehseenGeneration) return;
        tehseenCaptureWeb.evaluateJavascript(TehseenOfferCapture.INSPECT_SCRIPT, value -> {
            if (!tehseenCaptureBusy || generation != tehseenGeneration) return;
            try {
                JSONObject result = new JSONObject(value == null ? "{}" : value);
                if (result.has("html")) {
                    String html = result.getString("html");
                    int count = result.optInt("count", 0);
                    if (count < 1 || html.isEmpty()) {
                        finishTehseenCapture(null, 0, "The Tehseen page opened, but no medicine rows were found.");
                    } else if (html.length() > 3 * 1024 * 1024) {
                        finishTehseenCapture(null, 0, "The Tehseen offer page is larger than BillMate's supported import size.");
                    } else {
                        finishTehseenCapture(html, count, null);
                    }
                    return;
                }
                if (result.has("follow")) {
                    String next = result.optString("follow");
                    if (!TehseenOfferCapture.isAllowedUrl(next)) {
                        finishTehseenCapture(null, 0, "Tehseen's OfferList link points outside the supported offer page.");
                    } else {
                        tehseenCaptureWeb.loadUrl(next);
                    }
                    return;
                }
            } catch (Exception ignored) {
                // Dynamic supplier pages can take several seconds to populate.
            }
            if (tehseenAttempts++ < 18) {
                tehseenHandler.postDelayed(() -> inspectTehseenPage(generation), 1000);
            } else {
                finishTehseenCapture(null, 0,
                    "Tehseen opened, but its OfferList table was not available to BillMate. Check that the offer link displays the medicine rows in Chrome.");
            }
        });
    }

    private void finishTehseenCapture(String html, int count, String error) {
        if (!tehseenCaptureBusy) return;
        tehseenCaptureBusy = false;
        // Release the full-screen capture surface before returning control to
        // the BillMate import dialog; INVISIBLE views cannot intercept taps.
        if (tehseenCaptureWeb != null) tehseenCaptureWeb.setVisibility(View.INVISIBLE);
        if (tehseenTimeout != null) tehseenHandler.removeCallbacks(tehseenTimeout);
        JavaScriptReplyProxy reply = tehseenReply;
        String id = tehseenRequestId;
        tehseenReply = null;
        tehseenRequestId = null;
        postTehseenReply(reply, id, html, count, error);
        if (tehseenCaptureWeb != null) {
            tehseenCaptureWeb.stopLoading();
            tehseenCaptureWeb.postDelayed(() -> {
                if (tehseenCaptureWeb != null) tehseenCaptureWeb.loadUrl("about:blank");
            }, 100);
        }
    }

    private void postTehseenReply(JavaScriptReplyProxy reply, String id, String html, int count, String error) {
        if (reply == null) return;
        try {
            JSONObject response = new JSONObject().put("id", id == null ? "" : id);
            if (error != null) response.put("error", error);
            else response.put("html", html).put("count", count);
            reply.postMessage(response.toString());
        } catch (Exception ignored) {
            // The originating BillMate page may have navigated away.
        }
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShare(intent);
    }

    private void handleShare(Intent intent) {
        if (!IncomingShare.isShare(intent)) return;
        if (busy) { toast("A file is already transferring. Share the next file after it finishes."); return; }
        List<Uri> uris;
        try { uris = IncomingShare.files(intent); }
        catch (RuntimeException e) { showError("Android could not read this share. Send it again from Files."); return; }
        if (uris.isEmpty()) { showError("No attachment was supplied to the native app. Share the document itself."); return; }
        if (uris.size() != 1) { showError("Please share one document at a time; no files were uploaded."); return; }
        busy = true;
        retry.setVisibility(View.GONE);
        web.stopLoading();
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Preparing file…");
        Uri uri = uris.get(0);
        worker.execute(() -> {
            File staged = null;
            try {
                String name = "shared_document";
                try (Cursor cursor = getContentResolver().query(uri,
                    new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
                    if (cursor != null && cursor.moveToFirst()) name = cursor.getString(0);
                } catch (RuntimeException ignored) { /* Content can still be readable without metadata. */ }
                staged = File.createTempFile("billmate-share-", ".tmp", getCacheDir());
                try (InputStream input = getContentResolver().openInputStream(uri);
                     OutputStream output = new FileOutputStream(staged)) {
                    if (input == null) throw new IOException("The sending app did not grant access to this file.");
                    if (ShareUpload.copyLimited(input, output, ShareUpload.MAX_FILE_BYTES) == 0)
                        throw new IOException("The shared document is empty.");
                }
                File ready = staged;
                String filename = ShareUpload.safeName(name);
                runOnUiThread(() -> {
                    if (isDestroyed()) { ready.delete(); return; }
                    // POS backups are handled locally by the POS Import page. Do not
                    // send ZIP bytes through /share-target or route them to Inventory/Demand.
                    if (filename.toLowerCase(Locale.ROOT).endsWith(".zip")) {
                        nativeInventoryFile = null;
                        if (pendingShare != null) pendingShare.delete();
                        pendingShare = null;
                        pendingName = null;
                        busy = false;
                        toolbar.setVisibility(View.GONE);
                        web.loadUrl(ShareUpload.ORIGIN + "/pos-import");
                        web.postDelayed(() -> {
                            if (!ready.exists()) return;
                            Uri local = FileProvider.getUriForFile(this, getPackageName() + ".files", ready);
                            // The page will ask the user to select the shared ZIP if WebView cannot
                            // directly receive this private cache URI.
                            toast("POS ZIP received. POS Import opened.");
                        }, 300);
                        return;
                    }
                    nativeInventoryFile = null;
                    if (pendingShare != null) pendingShare.delete();
                    pendingShare = ready;
                    pendingName = filename;
                    busy = false;
                    openPending();
                });
            } catch (Exception e) {
                if (staged != null) staged.delete();
                fail(e instanceof SecurityException ? "Android denied access to the attachment. Share it again from Files."
                    : "Could not read attachment: " + safeMessage(e));
            }
        });
    }

    private void openPending() {
        if (busy || pendingShare == null) return;
        if (ShareUpload.useLocalInventoryBridge(pendingShare.length(), pendingName)) {
            NativeInventoryFile local = new NativeInventoryFile(pendingShare, pendingName);
            nativeInventoryFile = local;
            retry.setVisibility(View.GONE);
            web.loadUrl(ShareUpload.ORIGIN + "/share-target?native=1&t=" + System.nanoTime() + "#" +
                local.path.substring(local.path.lastIndexOf('/') + 1));
            return;
        }
        busy = true;
        retry.setVisibility(View.GONE);
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Sending to BillMate inventory…");
        File file = pendingShare;
        String name = pendingName;
        String cookie = CookieManager.getInstance().getCookie(ShareUpload.ORIGIN);
        worker.execute(() -> {
            try {
                ShareUpload.Response response = ShareUpload.upload(file, name, cookie);
                for (String setCookie : response.cookies) {
                    CookieManager.getInstance().setCookie(ShareUpload.ORIGIN, setCookie);
                }
                CookieManager.getInstance().flush();
                runOnUiThread(() -> {
                    if (isDestroyed()) return;
                    busy = false;
                    toolbar.setVisibility(View.GONE);
                    web.loadDataWithBaseURL(ShareUpload.ORIGIN + "/share-target", response.html,
                        "text/html", "UTF-8", ShareUpload.ORIGIN + "/share-target");
                });
            } catch (Exception e) {
                fail("Could not send file to BillMate: " + safeMessage(e) + " Tap Retry.");
            }
        });
    }

    private void receiveGeneratedFile(String data) {
        try {
            JSONObject quick = new JSONObject(data);
            if ("check_update".equals(quick.optString("action"))) {
                checkForUpdate(true);
                return;
            }
        } catch (JSONException ignored) {}
        if (busy || pendingDownload != null) { toast("Finish the current transfer first."); return; }
        if (data.length() > 30 * 1024 * 1024) { toast("Generated file is too large to share."); return; }
        busy = true;
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Preparing file…");
        worker.execute(() -> {
            try {
                JSONObject request = new JSONObject(data);
                String action = request.getString("action");
                if ("share_images".equals(action)) {
                    JSONArray images = request.getJSONArray("files");
                    InvoiceImageShare.validateTotal(images.length(), 0);
                    File folder = new File(getCacheDir(), "shares/" + UUID.randomUUID());
                    if (!folder.mkdirs()) throw new IOException("Could not prepare bill images.");
                    ArrayList<File> outputs = new ArrayList<>();
                    long totalBytes = 0;
                    for (int i = 0; i < images.length(); i++) {
                        JSONObject image = images.getJSONObject(i);
                        String filename = ShareUpload.safeName(image.getString("filename"));
                        byte[] bytes = android.util.Base64.decode(image.getString("data_b64"), android.util.Base64.DEFAULT);
                        InvoiceImageShare.validateImage(filename, image.getString("mime"), bytes);
                        totalBytes += bytes.length;
                        InvoiceImageShare.validateTotal(images.length(), totalBytes);
                        File output = new File(folder, (i + 1) + "-" + filename);
                        try (OutputStream out = new FileOutputStream(output)) { out.write(bytes); }
                        outputs.add(output);
                    }
                    runOnUiThread(() -> {
                        if (isDestroyed()) return;
                        busy = false;
                        toolbar.setVisibility(View.GONE);
                        shareImages(outputs);
                    });
                    return;
                }
                if ("print_html".equals(action) || "share_pdf_html".equals(action)) {
                    String html = request.getString("html");
                    String title = ShareUpload.safeName(request.optString("filename", "BillMate Invoice.pdf"));
                    if (html.length() > 2 * 1024 * 1024) throw new IOException("Invoice is too large.");
                    if ("print_html".equals(action)) runOnUiThread(() -> printHtml(html, title));
                    else runOnUiThread(() -> shareHtmlAsPdf(html, title));
                    return;
                }
                String filename = ShareUpload.safeName(request.getString("filename"));
                String mime = request.optString("mime", "text/html");
                byte[] bytes = android.util.Base64.decode(request.getString("data_b64"), android.util.Base64.DEFAULT);
                if (bytes.length == 0 || bytes.length > ShareUpload.MAX_RESPONSE_BYTES)
                    throw new IOException("Generated file exceeds the file size limit.");

                if ("share_pdf".equals(action) || "print_pdf".equals(action)) {
                    if (!filename.toLowerCase(Locale.ROOT).endsWith(".pdf") || !"application/pdf".equals(mime))
                        throw new IOException("Invalid PDF request.");
                    File folder = new File(getCacheDir(), "shares/" + UUID.randomUUID());
                    if (!folder.mkdirs()) throw new IOException("Could not prepare the PDF.");
                    File output = new File(folder, filename);
                    try (OutputStream out = new FileOutputStream(output)) { out.write(bytes); }
                    runOnUiThread(() -> {
                        if (isDestroyed()) { output.delete(); return; }
                        busy = false;
                        toolbar.setVisibility(View.GONE);
                        if ("print_pdf".equals(action)) printPdf(output, filename);
                        else sharePdf(output, filename);
                    });
                    return;
                }

                if (!"share".equals(action) && !"save".equals(action)) throw new IOException("Unknown action");
                if (!filename.toLowerCase(Locale.ROOT).endsWith(".htm") &&
                    !filename.toLowerCase(Locale.ROOT).endsWith(".html")) throw new IOException("Only HTML files can be shared.");
                if ("save".equals(action)) {
                    File staged = File.createTempFile("billmate-download-", ".htm", getCacheDir());
                    try (OutputStream out = new FileOutputStream(staged)) { out.write(bytes); }
                    runOnUiThread(() -> offerSave(staged, filename, "text/html"));
                } else {
                    File folder = new File(getCacheDir(), "shares/" + UUID.randomUUID());
                    if (!folder.mkdirs()) throw new IOException("Could not prepare the shared file.");
                    File output = new File(folder, filename);
                    try (OutputStream out = new FileOutputStream(output)) { out.write(bytes); }
                    runOnUiThread(() -> {
                        if (isDestroyed()) return;
                        busy = false;
                        toolbar.setVisibility(View.GONE);
                        Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".files", output);
                        Intent send = new Intent(Intent.ACTION_SEND);
                        send.setType("text/html");
                        send.putExtra(Intent.EXTRA_STREAM, uri);
                        send.setClipData(ClipData.newRawUri(filename, uri));
                        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        try { startActivity(Intent.createChooser(send, "Share HTML file")); }
                        catch (ActivityNotFoundException e) { toast("No app can share this file."); }
                    });
                }
            } catch (Exception e) { fail("Could not prepare file: " + safeMessage(e)); }
        });
    }

    private void printHtml(String html, String filename) {
        busy = true;
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Opening Android print…");
        WebView printView = new WebView(this);
        printView.getSettings().setJavaScriptEnabled(false);
        printView.setWebViewClient(new WebViewClient() {
            @Override public void onPageFinished(WebView view, String url) {
                PrintManager manager = (PrintManager) getSystemService(Context.PRINT_SERVICE);
                if (manager == null) {
                    busy = false; toolbar.setVisibility(View.GONE); printView.destroy();
                    toast("Android print service is unavailable."); return;
                }
                manager.print(filename, printView.createPrintDocumentAdapter(filename),
                    new PrintAttributes.Builder().setMediaSize(PrintAttributes.MediaSize.ISO_A4).build());
                busy = false; toolbar.setVisibility(View.GONE);
                web.postDelayed(printView::destroy, 120000);
            }
        });
        printView.loadDataWithBaseURL(ShareUpload.ORIGIN + "/", html, "text/html", "UTF-8", null);
    }

    private void shareHtmlAsPdf(String html, String filename) {
        // Android's WebView print callbacks cannot be instantiated directly from an app
        // on all supported SDKs. Use the system print pipeline for HTML-to-PDF instead.
        // This path always clears BillMate's transfer state so it cannot remain stuck.
        busy = true;
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Opening PDF…");
        WebView printView = new WebView(this);
        printView.getSettings().setJavaScriptEnabled(false);
        printView.setWebViewClient(new WebViewClient() {
            @Override public void onPageFinished(WebView view, String url) {
                PrintManager manager = (PrintManager) getSystemService(Context.PRINT_SERVICE);
                if (manager == null) {
                    busy = false;
                    toolbar.setVisibility(View.GONE);
                    printView.destroy();
                    toast("Android PDF service is unavailable.");
                    return;
                }
                String safe = filename.toLowerCase(Locale.ROOT).endsWith(".pdf")
                    ? filename.substring(0, filename.length() - 4) : filename;
                manager.print(safe, printView.createPrintDocumentAdapter(safe),
                    new PrintAttributes.Builder().setMediaSize(PrintAttributes.MediaSize.ISO_A4).build());
                busy = false;
                toolbar.setVisibility(View.GONE);
                web.postDelayed(printView::destroy, 120000);
            }
        });
        printView.loadDataWithBaseURL(ShareUpload.ORIGIN + "/", html, "text/html", "UTF-8", null);
    }

    private String getInstalledVersionName() {
        try {
            android.content.pm.PackageInfo pkg = getPackageManager().getPackageInfo(getPackageName(), 0);
            return pkg.versionName != null ? pkg.versionName : "unknown";
        } catch (Exception ignored) {
            return "unknown";
        }
    }

    private void checkForUpdate(boolean userInitiated) {
        if (busy) { if (userInitiated) toast("Finish the current transfer first."); return; }
        busy = true;
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Checking for update…");
        worker.execute(() -> {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(ShareUpload.ORIGIN + "/api/android/latest");
                conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(10000);
                conn.setReadTimeout(10000);
                conn.setRequestProperty("User-Agent", "BillMateNative/" + getInstalledVersionName());
                if (conn.getResponseCode() != 200) throw new IOException("Update check failed");
                String body;
                try (InputStream in = conn.getInputStream()) {
                    ByteArrayOutputStream responseBytes = new ByteArrayOutputStream();
                byte[] responseBuffer = new byte[4096];
                int responseCount;
                while ((responseCount = in.read(responseBuffer)) != -1) responseBytes.write(responseBuffer, 0, responseCount);
                body = new String(responseBytes.toByteArray(), StandardCharsets.UTF_8);
                }
                JSONObject meta = new JSONObject(body);
                int latestCode = meta.getInt("version_code");
                String latestVersion = meta.getString("version");
                String path = meta.optString("download_url", "/download/android");
                int installedCode;
                String installedVersion;
                try {
                    android.content.pm.PackageInfo pkg = getPackageManager().getPackageInfo(getPackageName(), 0);
                    installedCode = android.os.Build.VERSION.SDK_INT >= 28 ? (int) pkg.getLongVersionCode() : pkg.versionCode;
                    installedVersion = pkg.versionName != null ? pkg.versionName : String.valueOf(installedCode);
                } catch (Exception ignored) {
                    installedCode = 0;
                    installedVersion = "unknown";
                }
                final int currentCode = installedCode;
                final String currentVersion = installedVersion;
                runOnUiThread(() -> {
                    busy = false; toolbar.setVisibility(View.GONE);
                    if (latestCode <= currentCode) {
                        if (userInitiated) toast("BillMate v" + currentVersion + " is up to date.");
                        return;
                    }
                    new AlertDialog.Builder(this)
                        .setTitle("BillMate update available")
                        .setMessage("Installed: v" + currentVersion + "\nAvailable: v" + latestVersion)
                        .setPositiveButton("Update", (d,w) -> downloadAndInstallUpdate(path, latestVersion))
                        .setNegativeButton("Later", null).show();
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    busy = false; toolbar.setVisibility(View.GONE);
                    if (userInitiated) toast("Could not check for updates.");
                });
            } finally { if (conn != null) conn.disconnect(); }
        });
    }

    private void downloadAndInstallUpdate(String path, String version) {
        if (busy) return;
        busy = true;
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Downloading v" + version + "…");
        worker.execute(() -> {
            HttpURLConnection conn = null;
            File output = null;
            try {
                URL url = new URL(path.startsWith("http") ? path : ShareUpload.ORIGIN + path);
                conn = (HttpURLConnection) url.openConnection();
                conn.setInstanceFollowRedirects(true);
                conn.setConnectTimeout(15000);
                conn.setReadTimeout(60000);
                conn.setRequestProperty("User-Agent", "BillMateNative/" + getInstalledVersionName());
                if (conn.getResponseCode() != 200) throw new IOException("Download failed");
                File folder = new File(getCacheDir(), "updates");
                if (!folder.exists() && !folder.mkdirs()) throw new IOException("Could not prepare update");
                output = new File(folder, "BillMate-v" + version + ".apk");
                long total = 0;
                try (InputStream in = conn.getInputStream(); OutputStream out = new FileOutputStream(output)) {
                    byte[] buffer = new byte[16384];
                    int n;
                    while ((n = in.read(buffer)) != -1) {
                        total += n;
                        if (total > 80L * 1024L * 1024L) throw new IOException("Update is too large");
                        out.write(buffer, 0, n);
                    }
                }
                if (total < 1024) throw new IOException("Invalid update");
                File ready = output;
                runOnUiThread(() -> {
                    busy = false; toolbar.setVisibility(View.GONE);
                    installUpdate(ready);
                });
            } catch (Exception e) {
                if (output != null) output.delete();
                runOnUiThread(() -> { busy = false; toolbar.setVisibility(View.GONE); toast("Update download failed."); });
            } finally { if (conn != null) conn.disconnect(); }
        });
    }

    private void installUpdate(File apk) {
        if (android.os.Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            pendingUpdateApk = apk;
            try {
                Intent settings = new Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + getPackageName()));
                startActivityForResult(settings, UPDATE_PERMISSION);
                toast("Allow BillMate to install updates, then return.");
            } catch (ActivityNotFoundException e) { toast("Allow app installs for BillMate in Android settings."); }
            return;
        }
        pendingUpdateApk = null;
        Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".files", apk);
        Intent install = new Intent(Intent.ACTION_VIEW);
        install.setDataAndType(uri, "application/vnd.android.package-archive");
        install.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try { startActivity(install); }
        catch (ActivityNotFoundException e) { toast("Android installer is unavailable."); }
    }

    private void shareImages(ArrayList<File> outputs) {
        ArrayList<Uri> uris = new ArrayList<>();
        for (File output : outputs) {
            uris.add(FileProvider.getUriForFile(this, getPackageName() + ".files", output));
        }
        Intent send = new Intent(uris.size() == 1 ? Intent.ACTION_SEND : Intent.ACTION_SEND_MULTIPLE);
        send.setType("image/jpeg");
        if (uris.size() == 1) send.putExtra(Intent.EXTRA_STREAM, uris.get(0));
        else send.putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris);
        ClipData clips = ClipData.newRawUri("Bill images", uris.get(0));
        for (int i = 1; i < uris.size(); i++) clips.addItem(new ClipData.Item(uris.get(i)));
        send.setClipData(clips);
        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try { startActivity(Intent.createChooser(send, "Share bill images")); }
        catch (ActivityNotFoundException e) { toast("No app can share images."); }
    }

    private void sharePdf(File output, String filename) {
        Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".files", output);
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("application/pdf");
        send.putExtra(Intent.EXTRA_STREAM, uri);
        send.setClipData(ClipData.newRawUri(filename, uri));
        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try { startActivity(Intent.createChooser(send, "Share invoice PDF")); }
        catch (ActivityNotFoundException e) { toast("No app can share PDF files."); }
    }

    private void printPdf(File pdf, String filename) {
        PrintManager manager = (PrintManager) getSystemService(Context.PRINT_SERVICE);
        if (manager == null) { toast("Android print service is unavailable."); return; }
        PrintDocumentAdapter adapter = new PrintDocumentAdapter() {
            @Override public void onLayout(PrintAttributes oldAttributes, PrintAttributes newAttributes,
                    CancellationSignal cancellationSignal, LayoutResultCallback callback, Bundle extras) {
                if (cancellationSignal.isCanceled()) { callback.onLayoutCancelled(); return; }
                PrintDocumentInfo info = new PrintDocumentInfo.Builder(filename)
                    .setContentType(PrintDocumentInfo.CONTENT_TYPE_DOCUMENT)
                    .setPageCount(PrintDocumentInfo.PAGE_COUNT_UNKNOWN).build();
                callback.onLayoutFinished(info, true);
            }
            @Override public void onWrite(android.print.PageRange[] pages, ParcelFileDescriptor destination,
                    CancellationSignal cancellationSignal, WriteResultCallback callback) {
                try (InputStream in = new FileInputStream(pdf);
                     OutputStream out = new FileOutputStream(destination.getFileDescriptor())) {
                    byte[] buffer = new byte[8192];
                    int count;
                    while ((count = in.read(buffer)) != -1) {
                        if (cancellationSignal.isCanceled()) { callback.onWriteCancelled(); return; }
                        out.write(buffer, 0, count);
                    }
                    callback.onWriteFinished(new android.print.PageRange[]{android.print.PageRange.ALL_PAGES});
                } catch (IOException e) { callback.onWriteFailed("Could not send invoice to printer."); }
            }
            @Override public void onFinish() {
                pdf.delete();
                File parent = pdf.getParentFile();
                if (parent != null) parent.delete();
            }
        };
        manager.print("BillMate " + filename, adapter, new PrintAttributes.Builder().build());
    }

    private void downloadAppUpdate() {
        if (busy) { toast("Finish the current transfer first."); return; }
        if (android.os.Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            toast("Allow BillMate to install updates, then tap Update again.");
            Intent settings = new Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:" + getPackageName()));
            try { startActivity(settings); } catch (ActivityNotFoundException e) { toast("Open Android settings and allow installs from BillMate."); }
            return;
        }
        busy = true;
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Downloading BillMate update…");
        worker.execute(() -> {
            HttpURLConnection connection = null;
            File apk = null;
            try {
                connection = (HttpURLConnection) new URL(ShareUpload.ORIGIN + "/download/android").openConnection();
                connection.setInstanceFollowRedirects(true);
                connection.setConnectTimeout(20000);
                connection.setReadTimeout(120000);
                if (connection.getResponseCode() != 200) throw new IOException("Server returned HTTP " + connection.getResponseCode());
                File folder = new File(getCacheDir(), "updates");
                if (!folder.exists() && !folder.mkdirs()) throw new IOException("Could not prepare update storage.");
                apk = new File(folder, "BillMate-update.apk");
                try (InputStream input = connection.getInputStream(); OutputStream output = new FileOutputStream(apk)) {
                    byte[] buffer = new byte[16384]; int count; long total = 0;
                    while ((count = input.read(buffer)) != -1) {
                        total += count;
                        if (total > 100L * 1024L * 1024L) throw new IOException("Update file is unexpectedly large.");
                        output.write(buffer, 0, count);
                    }
                }
                if (apk.length() < 100000) throw new IOException("Downloaded update is incomplete.");
                File ready = apk;
                runOnUiThread(() -> {
                    busy = false; toolbar.setVisibility(View.GONE);
                    Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".files", ready);
                    Intent install = new Intent(Intent.ACTION_VIEW);
                    install.setDataAndType(uri, "application/vnd.android.package-archive");
                    install.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                    try { startActivity(install); } catch (ActivityNotFoundException e) { toast("Android could not open the update installer."); }
                });
            } catch (Exception e) {
                if (apk != null) apk.delete();
                fail("Update failed: " + safeMessage(e));
            } finally { if (connection != null) connection.disconnect(); }
        });
    }

    private void downloadFile(String url, String name, String mime) {
        busy = true;
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Preparing download…");
        String cookie = CookieManager.getInstance().getCookie(ShareUpload.ORIGIN);
        worker.execute(() -> {
            File staged = null;
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new URL(url).openConnection();
                connection.setInstanceFollowRedirects(false);
                connection.setConnectTimeout(20000);
                connection.setReadTimeout(90000);
                if (cookie != null) connection.setRequestProperty("Cookie", cookie);
                if (connection.getResponseCode() != 200) throw new IOException("Server returned HTTP " + connection.getResponseCode());
                staged = File.createTempFile("billmate-download-", ".tmp", getCacheDir());
                try (InputStream input = connection.getInputStream(); OutputStream output = new FileOutputStream(staged)) {
                    ShareUpload.copyLimited(input, output, ShareUpload.MAX_RESPONSE_BYTES);
                }
                File ready = staged;
                runOnUiThread(() -> offerSave(ready, name, mime));
            } catch (Exception e) {
                if (staged != null) staged.delete();
                fail("Download failed: " + safeMessage(e));
            } finally { if (connection != null) connection.disconnect(); }
        });
    }

    private void downloadBlob(String url, String name, String mime) {
        busy = true;
        toolbar.setVisibility(View.VISIBLE);
        status.setText("Preparing download…");
        // Read only the requested same-origin blob; no persistent JavaScript-to-native bridge.
        String token = "__billmateDownload" + UUID.randomUUID().toString().replace("-", "");
        String script = "(async()=>{try{const b=await(await fetch(" + JSONObject.quote(url)
            + ")).blob();if(b.size>15728640)throw Error('File too large');const r=new FileReader();"
            + "r.onload=()=>window['" + token + "']={data:r.result};r.onerror=()=>window['" + token
            + "']={error:true};r.readAsDataURL(b);}catch(e){window['" + token + "']={error:true};}})();";
        web.evaluateJavascript(script, ignored -> pollBlob(token, name, mime, 0));
    }

    private void pollBlob(String token, String name, String mime, int attempt) {
        if (isDestroyed()) return;
        if (!ShareUpload.isTrusted(web.getUrl()) || attempt > 60) { fail("Download interrupted. Please try again."); return; }
        web.evaluateJavascript("window['" + token + "']||null", result -> {
            if ("null".equals(result)) {
                web.postDelayed(() -> pollBlob(token, name, mime, attempt + 1), 250);
                return;
            }
            web.evaluateJavascript("delete window['" + token + "']", null);
            worker.execute(() -> {
                File staged = null;
                try {
                    JSONObject value = new JSONObject(result);
                    String data = value.getString("data");
                    int split = data.indexOf(',');
                    if (split < 0 || data.length() > 22 * 1024 * 1024) throw new IOException("Invalid download");
                    byte[] bytes = android.util.Base64.decode(data.substring(split + 1), android.util.Base64.DEFAULT);
                    staged = File.createTempFile("billmate-download-", ".tmp", getCacheDir());
                    try (OutputStream output = new FileOutputStream(staged)) { output.write(bytes); }
                    File ready = staged;
                    runOnUiThread(() -> offerSave(ready, name, mime));
                } catch (Exception e) { if (staged != null) staged.delete(); fail("Could not save the generated download. Try again."); }
            });
        });
    }

    private void offerSave(File file, String name, String mime) {
        if (isDestroyed()) { file.delete(); return; }
        busy = false;
        toolbar.setVisibility(View.GONE);
        pendingDownload = file;
        Intent save = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        save.addCategory(Intent.CATEGORY_OPENABLE);
        save.setType(mime == null || mime.isEmpty() ? "application/octet-stream" : mime);
        save.putExtra(Intent.EXTRA_TITLE, name);
        try { startActivityForResult(save, SAVE_FILE); }
        catch (ActivityNotFoundException e) { file.delete(); pendingDownload = null; showError("No document saver is installed."); }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == PICK_CONTACT) {
            if (result == RESULT_OK && data != null && data.getData() != null) {
                fillContactFromUri(data.getData());
            }
        }
        if (request == PICK_FILE && fileCallback != null) {
            List<Uri> uris = new ArrayList<>();
            if (result == RESULT_OK && data != null) {
                if (data.getClipData() != null) for (int i = 0; i < data.getClipData().getItemCount(); i++)
                    uris.add(data.getClipData().getItemAt(i).getUri());
                else if (data.getData() != null) uris.add(data.getData());
            }
            fileCallback.onReceiveValue(uris.isEmpty() ? null : uris.toArray(new Uri[0]));
            fileCallback = null;
        }
        if (request == SAVE_FILE && pendingDownload != null) {
            File file = pendingDownload;
            pendingDownload = null;
            if (result != RESULT_OK || data == null || data.getData() == null) { file.delete(); status.setText("Save cancelled"); return; }
            Uri uri = data.getData();
            busy = true;
            worker.execute(() -> {
                try (InputStream input = new FileInputStream(file); OutputStream output = getContentResolver().openOutputStream(uri)) {
                    if (output == null) throw new IOException("Cannot open save location");
                    ShareUpload.copyLimited(input, output, ShareUpload.MAX_RESPONSE_BYTES);
                    runOnUiThread(() -> { busy = false; status.setText("File saved"); });
                } catch (Exception e) { fail("Save failed: " + safeMessage(e)); }
                finally { file.delete(); }
            });
        }
        if (request == UPDATE_PERMISSION && pendingUpdateApk != null) {
            File apk = pendingUpdateApk;
            if (android.os.Build.VERSION.SDK_INT < 26 || getPackageManager().canRequestPackageInstalls()) installUpdate(apk);
            else toast("Update permission was not enabled.");
        }

    }

    private final class NativeContactsBridge {
        @android.webkit.JavascriptInterface
        public void pickContact() {
            runOnUiThread(() -> requestContactPicker());
        }
    }

    private void requestContactPicker() {
        if (!ShareUpload.isTrusted(web.getUrl())) return;
        if (android.os.Build.VERSION.SDK_INT >= 23 &&
                checkSelfPermission(android.Manifest.permission.READ_CONTACTS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{android.Manifest.permission.READ_CONTACTS}, CONTACT_PERMISSION);
            return;
        }
        Intent pick = new Intent(Intent.ACTION_PICK, ContactsContract.CommonDataKinds.Phone.CONTENT_URI);
        pick.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivityForResult(pick, PICK_CONTACT);
        } catch (ActivityNotFoundException e) {
            toast("No phone contact picker is available.");
        }
    }

    @Override public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == CONTACT_PERMISSION) {
            if (grantResults.length > 0 && grantResults[0] == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                requestContactPicker();
            } else {
                toast("Contact permission is required to choose a phone contact.");
            }
        }
    }

    private void fillContactFromUri(Uri uri) {
        Cursor cursor = null;
        try {
            cursor = getContentResolver().query(uri,
                new String[] {
                    ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME,
                    ContactsContract.CommonDataKinds.Phone.NUMBER
                }, null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                String name = cursor.getString(0);
                String phone = cursor.getString(1);
                String nameJson = org.json.JSONObject.quote(name == null ? "" : name);
                String phoneJson = org.json.JSONObject.quote(phone == null ? "" : phone);
                String script = "window.BillMateContacts&&window.BillMateContacts.nativeFill(" + nameJson + "," + phoneJson + ");";
                web.evaluateJavascript(script, null);
            }
        } catch (Exception e) {
            toast("Could not read the selected contact.");
        } finally {
            if (cursor != null) cursor.close();
        }
    }

    private void openExternal(Uri uri) {
        String scheme = uri.getScheme();
        if (!"https".equals(scheme) && !"http".equals(scheme) && !"mailto".equals(scheme) && !"tel".equals(scheme)) return;
        try { startActivity(new Intent(Intent.ACTION_VIEW, uri)); }
        catch (ActivityNotFoundException e) { toast("No app can open this link."); }
    }
    private static String safeMessage(Exception e) {
        // Do not display provider paths, tokens, filenames or private server responses.
        if (e.getClass() == IOException.class && e.getMessage() != null) return e.getMessage();
        return "Connection or file access was interrupted.";
    }
    private void fail(String message) { runOnUiThread(() -> { if (!isDestroyed()) { busy = false; showError(message); } }); }
    private void showError(String message) {
        toolbar.setVisibility(View.GONE);
        new AlertDialog.Builder(this).setTitle("BillMate").setMessage(message)
            .setPositiveButton("Retry", (dialog, which) -> {
                if (pendingShare != null && pendingShare.exists()) openPending(); else web.reload();
            }).setNegativeButton("Close", null).show();
    }
    private void toast(String message) { Toast.makeText(this, message, Toast.LENGTH_LONG).show(); }
    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        web.saveState(state);
        if (pendingShare != null && (busy || (ShareUpload.ORIGIN + "/native-share").equals(web.getUrl()))) { state.putString("pendingShare", pendingShare.getName()); state.putString("pendingName", pendingName); }
    }
    @SuppressWarnings("deprecation")
    @Override public void onBackPressed() {
        if (busy) { toast("Please wait for the transfer to finish."); return; }
        if (web.canGoBack()) { web.goBack(); return; }
        // Keep BillMate open at its home page instead of closing the APK.
        String current = web.getUrl();
        if (current != null && !current.equals(ShareUpload.ORIGIN + "/") && !current.equals(ShareUpload.ORIGIN)) {
            web.loadUrl(ShareUpload.ORIGIN + "/");
        } else {
            toast("Already at BillMate home.");
        }
    }
    private void notifyBillingKeyboard(String event) {
        if (web == null || !BillingKeyboardScope.isBilling(web.getUrl())) return;
        web.evaluateJavascript("window.dispatchEvent(new Event(" + JSONObject.quote(event) + "))", null);
    }

    private void showBillingKeyboard() {
        if (web == null || !BillingKeyboardScope.canShow(web.getUrl(), activityResumed, hasWindowFocus())) return;
        final int generation = keyboardGeneration;
        // Recheck the actual DOM editor before using Android's IME API. A
        // delayed message must not move focus from a dialog or another field.
        String editorCheck = "(()=>{const e=document.activeElement;return !!(e&&e.id==='itemSearch'&&e.isConnected&&!e.disabled&&!e.readOnly&&e.getClientRects().length&&!document.querySelector('.overlay.open,.sum-overlay.open,dialog[open],[aria-modal=\"true\"]'));})()";
        web.evaluateJavascript(editorCheck, result -> {
            if (!"true".equals(result) || generation != keyboardGeneration ||
                !BillingKeyboardScope.canShow(web.getUrl(), activityResumed, hasWindowFocus())) return;
            web.requestFocus();
            // Post after WebView has connected the restored HTML editor. Never
            // force the IME globally: manual Back dismissal stays respected.
            web.post(() -> {
                if (generation == keyboardGeneration && BillingKeyboardScope.canShow(web.getUrl(), activityResumed, hasWindowFocus())) {
                    WindowCompat.getInsetsController(getWindow(), web).show(WindowInsetsCompat.Type.ime());
                }
            });
        });
    }

    @Override public void onWindowFocusChanged(boolean focused) {
        super.onWindowFocusChanged(focused);
        if (!focused) {
            keyboardGeneration++;
            notifyBillingKeyboard("billmate:app-pause");
        } else if (activityResumed) {
            notifyBillingKeyboard("billmate:app-resume");
        }
    }

    @Override protected void onResume() {
        super.onResume();
        activityResumed = true;
        offlineSyncHandler.removeCallbacks(offlineSnapshotRefresh);
        maybeRefreshOfflineSnapshot();
        maybeSyncOfflineOutbox();
        offlineSyncHandler.postDelayed(offlineSnapshotRefresh, 300000L);
        if (hasWindowFocus()) notifyBillingKeyboard("billmate:app-resume");
    }

    @Override protected void onPause() {
        keyboardGeneration++;
        notifyBillingKeyboard("billmate:app-pause");
        activityResumed = false;
        offlineSyncHandler.removeCallbacks(offlineSnapshotRefresh);
        // WebView may keep cookies in memory for a short time. Flush them before
        // the app leaves the foreground so a recent login survives app close.
        CookieManager.getInstance().flush();
        super.onPause();
    }

    @Override protected void onDestroy() {
        if (biometricVault != null) biometricVault.cancel();
        offlineSyncHandler.removeCallbacks(offlineSnapshotRefresh);
        CookieManager.getInstance().flush();
        if (fileCallback != null) fileCallback.onReceiveValue(null);
        worker.shutdown();
        if (offlineStore != null) offlineStore.close();
        web.destroy();
        if (tehseenTimeout != null) tehseenHandler.removeCallbacks(tehseenTimeout);
        if (tehseenCaptureWeb != null) {
            tehseenCaptureWeb.stopLoading();
            tehseenCaptureWeb.destroy();
            tehseenCaptureWeb = null;
        }
        super.onDestroy();
    }
}


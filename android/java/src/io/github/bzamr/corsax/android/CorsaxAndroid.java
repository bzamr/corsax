package io.github.bzamr.corsax.android;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.RemoteException;

import java.io.File;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Main-APK Java glue for plugin APK discovery/binding and VpnService establishment.
 *
 * <p>Only main-app glue lives here; plugin code stays in separate APKs. All public methods avoid
 * throwing: failures return null/false/-1 (or an error string where null means success) and are
 * reported through {@link #lastError()}.
 */
public final class CorsaxAndroid {
    private static final String PLUGIN_SERVICE_ACTION = "dev.corsax.PLUGIN_SERVICE";
    private static final String JSON_KEY = "json";
    private static final String DISCONNECT_SENTINEL = "";
    private static final long VPN_ESTABLISH_TIMEOUT_MS = 10_000L;

    private static final Object PLUGIN_LOCK = new Object();
    private static final Object VPN_LOCK = new Object();
    private static final BlockingQueue<String> sIncoming = new LinkedBlockingQueue<>();

    private static volatile String sLastError;

    private static boolean sPluginConnected;
    private static boolean sPluginDisconnected = true;
    private static BindingSession sBindingSession;
    private static Messenger sServiceMessenger;
    private static Messenger sClientMessenger;

    private static long sNextVpnAttemptId = 1L;
    private static VpnAttempt sVpnAttempt;

    private CorsaxAndroid() {}

    private static final class BindingSession {
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicReference<String> error = new AtomicReference<>();
        volatile boolean connected;
        volatile boolean cancelled;
        Context context;
        ServiceConnection connection;
        HandlerThread thread;
    }

    private static final class VpnAttempt {
        final long id;
        final CountDownLatch latch = new CountDownLatch(1);
        int fd = -1;
        String error;
        boolean completed;

        VpnAttempt(long id) {
            this.id = id;
        }
    }

    private static final class IncomingHandler extends Handler {
        IncomingHandler(Looper looper) {
            super(looper);
        }

        @Override
        public void handleMessage(Message msg) {
            if (msg == null) {
                return;
            }
            try {
                Bundle data = msg.getData();
                if (data == null) {
                    return;
                }
                String json = data.getString(JSON_KEY);
                if (json != null) {
                    sIncoming.offer(json);
                }
            } catch (RuntimeException ignored) {
                // Ignore malformed or unknown messages safely.
            }
        }
    }

    private static void clearLastError() {
        sLastError = null;
    }

    private static String failString(String message) {
        sLastError = message;
        return message;
    }

    private static <T> T failNull(String message) {
        sLastError = message;
        return null;
    }

    private static String describe(Throwable throwable) {
        if (throwable == null) {
            return "unknown error";
        }
        String name = throwable.getClass().getSimpleName();
        String message = throwable.getMessage();
        if (message == null || message.isEmpty()) {
            return name;
        }
        return name + ": " + message;
    }

    public static String filesDir(Context ctx) {
        clearLastError();
        if (ctx == null) {
            return failNull("context is null");
        }
        try {
            File dir = ctx.getFilesDir();
            if (dir == null) {
                return failNull("filesDir is unavailable");
            }
            return dir.getAbsolutePath();
        } catch (Exception e) {
            return failNull("failed to get filesDir: " + describe(e));
        }
    }

    @SuppressWarnings("deprecation")
    public static String[] queryPluginServices(Context ctx) {
        clearLastError();
        if (ctx == null) {
            return failNull("context is null");
        }
        try {
            PackageManager packageManager = ctx.getPackageManager();
            if (packageManager == null) {
                return failNull("package manager is unavailable");
            }
            String ownPackage = ctx.getPackageName();
            List<ResolveInfo> resolved =
                    packageManager.queryIntentServices(new Intent(PLUGIN_SERVICE_ACTION), 0);
            Set<String> entries = new LinkedHashSet<>();
            if (resolved != null) {
                for (ResolveInfo resolveInfo : resolved) {
                    if (resolveInfo == null) {
                        continue;
                    }
                    ServiceInfo serviceInfo = resolveInfo.serviceInfo;
                    if (serviceInfo == null) {
                        continue;
                    }
                    String packageName = serviceInfo.packageName;
                    String serviceClassName = serviceInfo.name;
                    if (packageName == null || packageName.isEmpty()) {
                        continue;
                    }
                    if (serviceClassName == null || serviceClassName.isEmpty()) {
                        continue;
                    }
                    if (packageName.equals(ownPackage)) {
                        continue;
                    }
                    entries.add(packageName + "|" + serviceClassName);
                }
            }
            String[] result = entries.toArray(new String[0]);
            Arrays.sort(result);
            return result;
        } catch (Exception e) {
            return failNull("failed to query plugin services: " + describe(e));
        }
    }

    public static String bindPlugin(
            Context ctx, String packageName, String serviceClassName, long timeoutMs) {
        clearLastError();
        if (ctx == null) {
            return failString("context is null");
        }
        if (packageName == null || packageName.isEmpty()) {
            return failString("packageName is empty");
        }
        if (serviceClassName == null || serviceClassName.isEmpty()) {
            return failString("serviceClassName is empty");
        }
        if (timeoutMs <= 0L) {
            return failString("timeoutMs must be positive");
        }

        unbindPluginInternal();

        Context appCtx;
        try {
            appCtx = ctx.getApplicationContext();
            if (appCtx == null) {
                appCtx = ctx;
            }
        } catch (Exception e) {
            return failString("failed to get application context: " + describe(e));
        }

        HandlerThread thread = null;
        BindingSession session = null;
        ServiceConnection connection = null;
        try {
            thread = new HandlerThread("corsax-plugin-client");
            thread.start();
            Looper looper = thread.getLooper();
            if (looper == null) {
                thread.quit();
                return failString("failed to start plugin client looper");
            }
            Handler clientHandler = new IncomingHandler(looper);
            Messenger clientMessenger = new Messenger(clientHandler);

            final BindingSession activeSession = new BindingSession();
            activeSession.context = appCtx;
            activeSession.thread = thread;
            session = activeSession;

            connection = new ServiceConnection() {
                @Override
                public void onServiceConnected(ComponentName name, IBinder service) {
                    try {
                        if (service == null) {
                            failSession(activeSession, "plugin service binder is null");
                            return;
                        }
                        Messenger serviceMessenger = new Messenger(service);
                        synchronized (PLUGIN_LOCK) {
                            if (activeSession.cancelled || sBindingSession != activeSession) {
                                return;
                            }
                            sServiceMessenger = serviceMessenger;
                            sPluginConnected = true;
                            sPluginDisconnected = false;
                            activeSession.connected = true;
                        }
                        activeSession.latch.countDown();
                    } catch (Exception e) {
                        failSession(
                                activeSession,
                                "failed to create plugin messenger: " + describe(e));
                    }
                }

                @Override
                public void onServiceDisconnected(ComponentName name) {
                    markDisconnected(activeSession, "plugin service disconnected");
                }

                @Override
                public void onBindingDied(ComponentName name) {
                    markDisconnected(activeSession, "plugin service binding died");
                }

                @Override
                public void onNullBinding(ComponentName name) {
                    markDisconnected(activeSession, "plugin service returned null binding");
                }
            };
            session.connection = connection;

            synchronized (PLUGIN_LOCK) {
                sBindingSession = session;
                sClientMessenger = clientMessenger;
                sServiceMessenger = null;
                sPluginConnected = false;
                sPluginDisconnected = false;
                sIncoming.clear();
            }

            Intent intent = new Intent(PLUGIN_SERVICE_ACTION);
            intent.setComponent(new ComponentName(packageName, serviceClassName));
            boolean bound;
            try {
                bound = appCtx.bindService(intent, connection, Context.BIND_AUTO_CREATE);
            } catch (Exception e) {
                cleanupBinding(session);
                return failString(
                        "bindService failed for "
                                + packageName
                                + "/"
                                + serviceClassName
                                + ": "
                                + describe(e));
            }
            if (!bound) {
                cleanupBinding(session);
                return failString(
                        "bindService returned false for " + packageName + "/" + serviceClassName);
            }

            boolean done;
            try {
                done = session.latch.await(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                cleanupBinding(session);
                return failString(
                        "interrupted while binding " + packageName + "/" + serviceClassName);
            }
            if (!done) {
                cleanupBinding(session);
                return failString("timed out binding " + packageName + "/" + serviceClassName);
            }
            String error = session.error.get();
            if (error != null || !session.connected) {
                if (error == null) {
                    error = "plugin service connection failed";
                }
                cleanupBinding(session);
                return failString(error);
            }
            return null;
        } catch (Exception e) {
            if (session != null) {
                cleanupBinding(session);
            } else {
                if (connection != null) {
                    try {
                        appCtx.unbindService(connection);
                    } catch (Exception ignored) {
                        // Best-effort cleanup.
                    }
                }
                if (thread != null) {
                    try {
                        thread.quit();
                    } catch (Exception ignored) {
                        // Best-effort cleanup.
                    }
                }
            }
            return failString(
                    "failed to bind "
                            + packageName
                            + "/"
                            + serviceClassName
                            + ": "
                            + describe(e));
        }
    }

    public static String sendPluginMessage(String json) {
        clearLastError();
        if (json == null) {
            return failString("json is null");
        }
        Messenger serviceMessenger;
        Messenger clientMessenger;
        synchronized (PLUGIN_LOCK) {
            if (!sPluginConnected || sServiceMessenger == null || sClientMessenger == null) {
                return failString("plugin service is not connected");
            }
            serviceMessenger = sServiceMessenger;
            clientMessenger = sClientMessenger;
        }
        try {
            Message message = Message.obtain(null, 0);
            if (message == null) {
                return failString("failed to obtain Messenger message");
            }
            Bundle data = new Bundle();
            data.putString(JSON_KEY, json);
            message.setData(data);
            message.replyTo = clientMessenger;
            serviceMessenger.send(message);
            return null;
        } catch (RemoteException e) {
            String error = "failed to send plugin message: " + describe(e);
            markTransportDisconnected(error);
            return failString(error);
        } catch (Exception e) {
            return failString("failed to send plugin message: " + describe(e));
        }
    }

    public static String receivePluginMessage(long timeoutMs) {
        clearLastError();
        if (timeoutMs < 0L) {
            return failNull("timeoutMs must not be negative");
        }
        synchronized (PLUGIN_LOCK) {
            if (sPluginDisconnected && sIncoming.isEmpty()) {
                return DISCONNECT_SENTINEL;
            }
        }
        try {
            String message;
            if (timeoutMs == 0L) {
                message = sIncoming.poll();
            } else {
                message = sIncoming.poll(timeoutMs, TimeUnit.MILLISECONDS);
            }
            if (message != null) {
                return message;
            }
            synchronized (PLUGIN_LOCK) {
                if (sPluginDisconnected && sIncoming.isEmpty()) {
                    return DISCONNECT_SENTINEL;
                }
            }
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failNull("interrupted while receiving plugin message");
        } catch (Exception e) {
            return failNull("failed to receive plugin message: " + describe(e));
        }
    }

    public static boolean isPluginConnected() {
        clearLastError();
        synchronized (PLUGIN_LOCK) {
            Messenger messenger = sServiceMessenger;
            if (!sPluginConnected || messenger == null) {
                return false;
            }
            IBinder binder = messenger.getBinder();
            return binder != null && binder.isBinderAlive();
        }
    }

    public static String unbindPlugin() {
        clearLastError();
        String error = unbindPluginInternal();
        if (error != null) {
            return failString(error);
        }
        return null;
    }

    public static String lastError() {
        return sLastError;
    }

    public static int establishVpn(Context ctx, String activePluginPackage) {
        clearLastError();
        if (ctx == null) {
            sLastError = "context is null";
            return -1;
        }
        if (activePluginPackage == null || activePluginPackage.isEmpty()) {
            sLastError = "activePluginPackage is empty";
            return -1;
        }
        Context appCtx;
        try {
            appCtx = ctx.getApplicationContext();
            if (appCtx == null) {
                appCtx = ctx;
            }
        } catch (Exception e) {
            sLastError = "failed to get application context: " + describe(e);
            return -1;
        }

        VpnAttempt attempt;
        synchronized (VPN_LOCK) {
            VpnAttempt previous = sVpnAttempt;
            attempt = new VpnAttempt(sNextVpnAttemptId++);
            sVpnAttempt = attempt;
            if (previous != null && !previous.completed) {
                previous.completed = true;
                previous.fd = -1;
                previous.error = "superseded by a new VPN attempt";
                previous.latch.countDown();
            }
        }

        Intent intent = new Intent(appCtx, CorsaxVpnService.class);
        intent.setAction(CorsaxVpnService.ACTION_START);
        intent.putExtra(CorsaxVpnService.EXTRA_ACTIVE_PLUGIN_PACKAGE, activePluginPackage);
        intent.putExtra(CorsaxVpnService.EXTRA_ATTEMPT_ID, attempt.id);
        try {
            appCtx.startService(intent);
        } catch (Exception e) {
            String message = "failed to start CorsaxVpnService: " + describe(e);
            synchronized (VPN_LOCK) {
                attempt.completed = true;
                attempt.fd = -1;
                attempt.error = message;
                if (sVpnAttempt == attempt) {
                    sVpnAttempt = null;
                }
            }
            attempt.latch.countDown();
            sLastError = message;
            return -1;
        }

        boolean done;
        try {
            done = attempt.latch.await(VPN_ESTABLISH_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            done = false;
        }

        int resultFd;
        String resultError;
        boolean stopService = false;
        synchronized (VPN_LOCK) {
            if (sVpnAttempt == attempt) {
                sVpnAttempt = null;
            }
            if (!attempt.completed) {
                attempt.completed = true;
                attempt.fd = -1;
                attempt.error =
                        done
                                ? "VPN setup did not complete"
                                : "timed out waiting for CorsaxVpnService";
                stopService = true;
            }
            resultFd = attempt.fd;
            resultError = attempt.error;
        }
        if (resultError != null || resultFd < 0) {
            if (resultError == null) {
                resultError = "VPN setup failed";
            }
            sLastError = resultError;
            if (stopService) {
                try {
                    appCtx.stopService(new Intent(appCtx, CorsaxVpnService.class));
                } catch (Exception ignored) {
                    // Best-effort cleanup after a failed or timed-out attempt.
                }
            }
            return -1;
        }
        return resultFd;
    }

    public static String stopVpn(Context ctx) {
        clearLastError();
        if (ctx == null) {
            return failString("context is null");
        }
        releasePendingVpn("VPN stopped");
        Context appCtx;
        try {
            appCtx = ctx.getApplicationContext();
            if (appCtx == null) {
                appCtx = ctx;
            }
        } catch (Exception e) {
            return failString("failed to get application context: " + describe(e));
        }
        try {
            appCtx.stopService(new Intent(appCtx, CorsaxVpnService.class));
            return null;
        } catch (Exception e) {
            return failString("failed to stop CorsaxVpnService: " + describe(e));
        }
    }

    static boolean deliverVpnFd(long attemptId, int fd) {
        if (fd < 0) {
            return false;
        }
        synchronized (VPN_LOCK) {
            VpnAttempt attempt = sVpnAttempt;
            if (attempt == null || attempt.id != attemptId || attempt.completed) {
                return false;
            }
            attempt.fd = fd;
            attempt.error = null;
            attempt.completed = true;
            attempt.latch.countDown();
            return true;
        }
    }

    static void deliverVpnError(long attemptId, String error) {
        synchronized (VPN_LOCK) {
            VpnAttempt attempt = sVpnAttempt;
            if (attempt == null || attempt.id != attemptId || attempt.completed) {
                return;
            }
            attempt.fd = -1;
            attempt.error = (error == null || error.isEmpty()) ? "VPN setup failed" : error;
            attempt.completed = true;
            attempt.latch.countDown();
        }
    }

    static void releasePendingVpn(String reason) {
        synchronized (VPN_LOCK) {
            VpnAttempt attempt = sVpnAttempt;
            sVpnAttempt = null;
            if (attempt != null && !attempt.completed) {
                attempt.fd = -1;
                attempt.error = (reason == null || reason.isEmpty()) ? "VPN stopped" : reason;
                attempt.completed = true;
                attempt.latch.countDown();
            }
        }
    }

    private static void failSession(BindingSession session, String message) {
        synchronized (PLUGIN_LOCK) {
            if (!session.cancelled && sBindingSession == session) {
                sPluginConnected = false;
                sServiceMessenger = null;
                sPluginDisconnected = true;
                sIncoming.offer(DISCONNECT_SENTINEL);
            }
        }
        session.error.compareAndSet(null, message);
        session.latch.countDown();
    }

    private static void markDisconnected(BindingSession session, String message) {
        synchronized (PLUGIN_LOCK) {
            if (!session.cancelled && sBindingSession == session) {
                sPluginConnected = false;
                sServiceMessenger = null;
                sPluginDisconnected = true;
                sIncoming.offer(DISCONNECT_SENTINEL);
            }
        }
        session.error.compareAndSet(null, message);
        session.connected = false;
        session.latch.countDown();
    }

    private static void markTransportDisconnected(String reason) {
        synchronized (PLUGIN_LOCK) {
            sPluginConnected = false;
            sServiceMessenger = null;
            sPluginDisconnected = true;
            sIncoming.offer(DISCONNECT_SENTINEL);
            BindingSession session = sBindingSession;
            if (session != null) {
                session.connected = false;
                session.error.compareAndSet(null, reason);
            }
        }
    }

    private static void cleanupBinding(BindingSession session) {
        synchronized (PLUGIN_LOCK) {
            session.cancelled = true;
            if (sBindingSession == session) {
                sBindingSession = null;
                sPluginConnected = false;
                sPluginDisconnected = true;
                sServiceMessenger = null;
                sClientMessenger = null;
                sIncoming.clear();
                sIncoming.offer(DISCONNECT_SENTINEL);
            }
        }
        session.error.compareAndSet(null, "plugin binding cancelled");
        session.latch.countDown();
        if (session.context != null && session.connection != null) {
            try {
                session.context.unbindService(session.connection);
            } catch (Exception ignored) {
                // Already unbound or unavailable; cleanup is best effort.
            }
        }
        if (session.thread != null) {
            try {
                session.thread.quit();
            } catch (Exception ignored) {
                // Best-effort cleanup.
            }
        }
    }

    private static String unbindPluginInternal() {
        BindingSession session;
        synchronized (PLUGIN_LOCK) {
            session = sBindingSession;
            sBindingSession = null;
            sPluginConnected = false;
            sPluginDisconnected = true;
            sServiceMessenger = null;
            sClientMessenger = null;
            sIncoming.clear();
            sIncoming.offer(DISCONNECT_SENTINEL);
        }
        if (session == null) {
            return null;
        }
        session.cancelled = true;
        session.error.compareAndSet(null, "plugin binding cancelled");
        session.latch.countDown();
        String error = null;
        if (session.context != null && session.connection != null) {
            try {
                session.context.unbindService(session.connection);
            } catch (IllegalArgumentException ignored) {
                // Service was not registered anymore; unbind is idempotent.
            } catch (Exception e) {
                error = "unbindService failed: " + describe(e);
            }
        }
        if (session.thread != null) {
            try {
                session.thread.quit();
            } catch (Exception e) {
                if (error == null) {
                    error = "failed to stop plugin handler thread: " + describe(e);
                }
            }
        }
        return error;
    }
}

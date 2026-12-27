package io.github.bzamr.corsax.android;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

/**
 * Main-APK VpnService that establishes the Corsax TUN and hands its raw fd to Rust.
 *
 * <p>The service stays alive between establishment and stop. After {@link
 * ParcelFileDescriptor#detachFd()} succeeds and the fd is accepted by the Rust waiter, Java never
 * closes that fd; Rust owns it.
 */
public class CorsaxVpnService extends VpnService {
    private static final String TAG = "CorsaxVpnService";
    static final String ACTION_START = "io.github.bzamr.corsax.android.action.START";
    static final String ACTION_STOP = "io.github.bzamr.corsax.android.action.STOP";
    static final String EXTRA_ACTIVE_PLUGIN_PACKAGE = "activePluginPackage";
    static final String EXTRA_ATTEMPT_ID = "attemptId";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        try {
            String action = intent == null ? null : intent.getAction();
            if (ACTION_STOP.equals(action)) {
                CorsaxAndroid.releasePendingVpn("VPN stopped");
                stopSelf();
                return START_NOT_STICKY;
            }
            if (action == null || ACTION_START.equals(action)) {
                handleStart(intent);
                return START_NOT_STICKY;
            }
            stopSelf();
            return START_NOT_STICKY;
        } catch (Exception e) {
            Log.w(TAG, "onStartCommand failed: " + describe(e));
            CorsaxAndroid.releasePendingVpn("VPN start failed");
            stopSelf();
            return START_NOT_STICKY;
        }
    }

    @Override
    public void onRevoke() {
        try {
            CorsaxAndroid.releasePendingVpn("VPN revoked");
            stopSelf();
        } catch (Exception e) {
            Log.w(TAG, "onRevoke failed: " + describe(e));
        }
    }

    @Override
    public void onDestroy() {
        try {
            CorsaxAndroid.releasePendingVpn("VPN service destroyed");
            super.onDestroy();
        } catch (Exception e) {
            Log.w(TAG, "onDestroy failed: " + describe(e));
        }
    }

    private void handleStart(Intent intent) {
        long attemptId = -1L;
        int fd = -1;
        ParcelFileDescriptor pfd = null;
        try {
            if (intent != null) {
                attemptId = intent.getLongExtra(EXTRA_ATTEMPT_ID, -1L);
            }
            String activePluginPackage =
                    intent == null ? null : intent.getStringExtra(EXTRA_ACTIVE_PLUGIN_PACKAGE);
            if (activePluginPackage == null || activePluginPackage.isEmpty()) {
                deliverError(attemptId, "active plugin package is missing");
                stopSelf();
                return;
            }

            Builder builder = new Builder();
            builder.setSession("Corsax");
            builder.setMtu(1500);
            builder.addAddress("10.20.30.1", 24);
            builder.addRoute("0.0.0.0", 0);
            builder.addAddress("fd00::1", 64);
            builder.addRoute("::", 0);
            try {
                builder.addDisallowedApplication(activePluginPackage);
            } catch (PackageManager.NameNotFoundException e) {
                throw new IllegalStateException(
                        "active plugin package not installed: " + activePluginPackage, e);
            }
            builder.addDisallowedApplication(getPackageName());

            pfd = builder.establish();
            if (pfd == null) {
                throw new IllegalStateException(
                        "VpnService.Builder.establish() returned null (missing consent?)");
            }
            try {
                fd = pfd.detachFd();
            } finally {
                ParcelFileDescriptor toClose = pfd;
                pfd = null;
                if (toClose != null) {
                    try {
                        toClose.close();
                    } catch (Exception ignored) {
                        // The detach already succeeded; PFD close failure is non-fatal.
                    }
                }
            }
            if (fd < 0) {
                throw new IllegalStateException("detached TUN fd is invalid: " + fd);
            }

            boolean accepted = CorsaxAndroid.deliverVpnFd(attemptId, fd);
            if (accepted) {
                fd = -1; // Ownership is transferred to the waiting Rust caller.
                return;
            }
            // No matching waiter: close the rejected descriptor and stop.
            closeFd(fd);
            fd = -1;
            stopSelf();
        } catch (Exception e) {
            deliverError(attemptId, "VPN setup failed: " + describe(e));
            stopSelf();
        } finally {
            if (pfd != null) {
                try {
                    pfd.close();
                } catch (Exception ignored) {
                    // Best-effort cleanup.
                }
            }
            if (fd >= 0) {
                closeFd(fd);
            }
        }
    }

    private static void deliverError(long attemptId, String message) {
        try {
            CorsaxAndroid.deliverVpnError(attemptId, message);
        } catch (Exception e) {
            Log.w(TAG, "failed to deliver VPN error: " + describe(e));
        }
    }

    private static void closeFd(int fd) {
        if (fd < 0) {
            return;
        }
        try {
            ParcelFileDescriptor adopted = ParcelFileDescriptor.adoptFd(fd);
            adopted.close();
        } catch (Exception e) {
            Log.w(TAG, "failed to close rejected TUN fd: " + describe(e));
        }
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
}

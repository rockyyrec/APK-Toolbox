package io.github.bl3xand.apkcloner.spoof;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.widget.Toast;

/** Single entry point injected into clone startup. Reads behaviour flags from manifest meta-data. */
public final class PatchHooks {
    public static final String META_SYSTEM_BARS = "io.github.bl3xand.apkcloner.SYSTEM_BARS";
    public static final String META_TOAST_MESSAGE = "io.github.bl3xand.apkcloner.TOAST_MESSAGE";
    public static final String META_TOAST_LONG = "io.github.bl3xand.apkcloner.TOAST_LONG";
    public static final String META_GMS_VENDOR = "io.github.bl3xand.apkcloner.GMS_VENDOR";

    private static volatile boolean extrasDone = false;

    private PatchHooks() {}

    public static void init(Context context) {
        if (context == null) return;
        try {
            Bundle meta = null;
            try {
                ApplicationInfo ai = context.getPackageManager().getApplicationInfo(
                        context.getPackageName(), android.content.pm.PackageManager.GET_META_DATA);
                meta = ai != null ? ai.metaData : null;
            } catch (Throwable ignored) {}
            int bars = 0;
            String toastMessage = null;
            boolean toastLong = false;
            String gmsVendor = null;
            if (meta != null) {
                try { bars = meta.getInt(META_SYSTEM_BARS, 0); } catch (Throwable ignored) {}
                try { toastMessage = meta.getString(META_TOAST_MESSAGE); } catch (Throwable ignored) {}
                try { toastLong = meta.getBoolean(META_TOAST_LONG, false); } catch (Throwable ignored) {}
                try { gmsVendor = meta.getString(META_GMS_VENDOR); } catch (Throwable ignored) {}
            }
            if (bars != 0) {
                try { SystemBars.init(context, bars); } catch (Throwable ignored) {}
            }
            if (!extrasDone) {
                extrasDone = true;
                if (toastMessage != null && !toastMessage.isEmpty()) {
                    try {
                        Toast.makeText(context, toastMessage,
                                toastLong ? Toast.LENGTH_LONG : Toast.LENGTH_SHORT).show();
                    } catch (Throwable ignored) {}
                }
                if (gmsVendor != null && !gmsVendor.isEmpty()) {
                    try { GmsCoreHelper.checkGmsCore(context, gmsVendor); } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {}
    }
}

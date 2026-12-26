package io.github.bl3xand.apkcloner.spoof;

import android.content.Context;
import android.content.pm.PackageManager;
import android.widget.Toast;

public final class GmsCoreHelper {
    private GmsCoreHelper() {}

    public static void checkGmsCore(Context context, String vendor) {
        if (context == null) return;
        try {
            PackageManager pm = context.getPackageManager();
            try {
                pm.getPackageInfo(vendor, 0);
            } catch (PackageManager.NameNotFoundException e) {
                Toast.makeText(context, "MicroG not installed: " + vendor, Toast.LENGTH_LONG).show();
            }
        } catch (Throwable ignored) {}
    }
}

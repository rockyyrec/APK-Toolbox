package io.github.bl3xand.apkcloner.spoof;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.os.Bundle;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;

/** Native replacement for the Lustx/Morphe SystemBars extension. */
public final class SystemBars {
    public static final int HIDE_NAV = 1;
    public static final int HIDE_STATUS = 2;
    public static final int SHOW_STATUS = 4;

    private SystemBars() {}

    public static void init(Context ctx, int flags) {
        if (ctx == null || flags == 0) return;
        try {
            if (ctx instanceof Activity) apply((Activity) ctx, flags);
            Context appCtx = ctx.getApplicationContext();
            if (appCtx instanceof Application) {
                ((Application) appCtx).registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
                    @Override public void onActivityCreated(Activity activity, Bundle savedInstanceState) { apply(activity, flags); }
                    @Override public void onActivityStarted(Activity activity) {}
                    @Override public void onActivityResumed(Activity activity) { apply(activity, flags); }
                    @Override public void onActivityPaused(Activity activity) {}
                    @Override public void onActivityStopped(Activity activity) {}
                    @Override public void onActivitySaveInstanceState(Activity activity, Bundle outState) {}
                    @Override public void onActivityDestroyed(Activity activity) {}
                });
            }
        } catch (Throwable ignored) {}
    }

    private static void apply(Activity activity, int flags) {
        try {
            Window window = activity.getWindow();
            if (window == null) return;
            View decor = window.getDecorView();
            if (decor == null) return;
            int ui = decor.getSystemUiVisibility();
            if ((flags & HIDE_NAV) != 0) {
                ui |= View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                        | View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                        | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                        | View.SYSTEM_UI_FLAG_LAYOUT_STABLE;
            }
            if ((flags & HIDE_STATUS) != 0) {
                ui |= View.SYSTEM_UI_FLAG_FULLSCREEN | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN;
                window.addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
            }
            if ((flags & SHOW_STATUS) != 0) {
                ui &= ~View.SYSTEM_UI_FLAG_FULLSCREEN;
                window.clearFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
            }
            decor.setSystemUiVisibility(ui);
        } catch (Throwable ignored) {}
    }
}

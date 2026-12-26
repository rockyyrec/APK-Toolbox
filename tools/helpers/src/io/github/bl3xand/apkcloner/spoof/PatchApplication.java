package io.github.bl3xand.apkcloner.spoof;

import android.app.Application;

/** Generic Application used when the target app declares no Application subclass. */
public class PatchApplication extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        PatchHooks.init(this);
    }
}

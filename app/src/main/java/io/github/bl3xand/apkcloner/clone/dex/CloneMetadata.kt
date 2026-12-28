package io.github.bl3xand.apkcloner.clone.dex

import java.net.URLDecoder
import java.net.URLEncoder

/**
 * The dex patches this clone can be built with, by their stable metadata names. [ALL] is every
 * id that can appear in stored metadata or settings, including ones the picker no longer offers
 * ([BYPASS] survives in the metadata of clones made before it merged into [KEEP_ALIVE]) - what
 * the picker offers now is a subset of this, kept in the UI layer.
 */
object PatchIds {
    // Legacy ids, kept byte-for-byte in stored metadata and settings.
    const val BYPASS = "bypass"
    const val RENAME_ALIAS = "renameAlias"
    const val KEEP_ALIVE = "keepAlive"
    const val SPOOF_SIGNATURE = "spoofSignature"
    const val MIMICRY = "mimicry"

    // Universal patches adapted from Lustx.
    const val ALLOW_SCREEN_RECORDING = "allowScreenRecording"
    const val ALLOW_SCREENSHOTS = "allowScreenshots"
    const val ALLOW_TEXT_SELECTION = "allowTextSelection"
    const val BYPASS_ROOT_EMULATOR = "bypassRootEmulator"
    const val BYPASS_SCREEN_RECORDING = "bypassScreenRecording"
    const val BYPASS_SCREENSHOT = "bypassScreenshot"
    const val CHANGE_PACKAGE_NAME = "changePackageName"
    const val CHANGE_VERSION = "changeVersion"
    const val CUSTOM_FONT = "customFont"
    const val DISABLE_ADS = "disableAds"
    const val DISABLE_BOOT_START = "disableBootStart"
    const val FORCE_OFFLINE = "forceOffline"
    const val FORCE_REFRESH_RATE = "forceRefreshRate"
    const val FORCED_UPDATE_BYPASS = "forcedUpdateBypass"
    const val HIDE_APP_ICON = "hideAppIcon"
    const val HIDE_NAVIGATION_BAR = "hideNavigationBar"
    const val IMMERSIVE_FULLSCREEN = "immersiveFullscreen"
    const val REMOVE_PAIR_IP = "removePairIp"
    const val REMOVE_RATE_US = "removeRateUs"
    const val RENAME_APP_LABEL = "renameAppLabel"
    const val SHOW_STATUS_BAR = "showStatusBar"
    const val SKIP_SPLASH = "skipSplash"
    const val SPOOF_DEVICE_IDENTITY = "spoofDeviceIdentity"
    const val SPOOF_INSTALL_SOURCE = "spoofInstallSource"
    const val SPOOF_ROOTED_ENVIRONMENT = "spoofRootedEnvironment"
    const val STRIP_VPN_CHECKS = "stripVpnChecks"
    const val STRIP_SENSITIVE_PERMISSIONS = "stripSensitivePermissions"
    const val TELEMETRY_KILL = "telemetryKill"
    const val TOAST_ON_LAUNCH = "toastOnLaunch"
    const val UNIVERSAL_CLEANUP = "universalCleanup"

    // Universal patches adapted from Morphe-custom.
    const val ROOT_BEER_BYPASS = "rootBeerBypass"
    const val FIX_FIREBASE_CERT_HASH = "fixFirebaseCertHash"
    const val GMS_CORE_SUPPORT = "gmsCoreSupport"
    const val OVERRIDE_CERTIFICATE_PINNING = "overrideCertificatePinning"
    const val CUSTOM_NETWORK_SECURITY_CONFIG = "customNetworkSecurityConfig"
    const val PROVIDE_ORIGINAL_CERTIFICATE = "provideOriginalCertificate"
    const val REMOVE_PRIVACY_PERMISSIONS = "removePrivacyPermissions"
    const val SPOOF_DRM_LEVEL = "spoofDrmLevel"

    val LEGACY = listOf(BYPASS, RENAME_ALIAS, KEEP_ALIVE, SPOOF_SIGNATURE, MIMICRY)

    val UNIVERSAL = listOf(
        ALLOW_SCREEN_RECORDING, ALLOW_SCREENSHOTS, ALLOW_TEXT_SELECTION,
        BYPASS_ROOT_EMULATOR, BYPASS_SCREEN_RECORDING, BYPASS_SCREENSHOT,
        CHANGE_PACKAGE_NAME, CHANGE_VERSION, CUSTOM_FONT, DISABLE_ADS, DISABLE_BOOT_START,
        FORCE_OFFLINE, FORCE_REFRESH_RATE, FORCED_UPDATE_BYPASS, HIDE_APP_ICON,
        HIDE_NAVIGATION_BAR, IMMERSIVE_FULLSCREEN, REMOVE_PAIR_IP, REMOVE_RATE_US,
        RENAME_APP_LABEL, SHOW_STATUS_BAR, SKIP_SPLASH, SPOOF_DEVICE_IDENTITY,
        SPOOF_INSTALL_SOURCE, SPOOF_ROOTED_ENVIRONMENT, STRIP_VPN_CHECKS,
        STRIP_SENSITIVE_PERMISSIONS, TELEMETRY_KILL, TOAST_ON_LAUNCH, UNIVERSAL_CLEANUP,
        ROOT_BEER_BYPASS, FIX_FIREBASE_CERT_HASH, GMS_CORE_SUPPORT,
        OVERRIDE_CERTIFICATE_PINNING, CUSTOM_NETWORK_SECURITY_CONFIG,
        PROVIDE_ORIGINAL_CERTIFICATE,
        REMOVE_PRIVACY_PERMISSIONS, SPOOF_DRM_LEVEL,
    )

    val ALL = LEGACY + UNIVERSAL
}

/** Encodes and decodes per-patch options stored in clone metadata and tracked-app settings. */
object PatchOptionsCodec {
    fun encode(options: Map<String, String>): String =
        options.toSortedMap().entries.filter { it.value.isNotEmpty() }.joinToString("&") { (k, v) ->
            URLEncoder.encode(k, "UTF-8") + "=" + URLEncoder.encode(v, "UTF-8")
        }

    fun decode(text: String?): Map<String, String> {
        if (text.isNullOrBlank()) return emptyMap()
        return text.split('&').mapNotNull { part ->
            val i = part.indexOf('=')
            if (i <= 0) null else runCatching {
                URLDecoder.decode(part.substring(0, i), "UTF-8") to
                    URLDecoder.decode(part.substring(i + 1), "UTF-8")
            }.getOrNull()
        }.toMap()
    }
}

class CloneMetadata(
    val originalPackage: String,
    val badged: Boolean,
    val removedPermissions: Set<String> = emptySet(),
    /** Dex patches the clone was built with; an update keeps them on. */
    val patches: Set<String> = emptySet(),
    /**
     * The patches the last build could really apply, when that is less than [patches]: the
     * identity patches need the original's signing certificate, and a source APK whose
     * certificate cannot be read is built with them left out - the dex says nothing of them,
     * however the picked set reads. Null in builds that applied everything they were asked
     * for and in clones from before this was recorded: nothing to say there.
     */
    val patchesApplied: Set<String>? = null,
    /** Options selected for the patches that take them (keys and values from [PatchIds]). */
    val patchOptions: Map<String, String> = emptyMap(),
) {
    /** The picked patches the last build could not apply, or empty when all of them took. */
    val patchesNotApplied: Set<String>
        get() = if (patchesApplied == null || patchesApplied.containsAll(patches)) emptySet()
        else patches - patchesApplied!!
}

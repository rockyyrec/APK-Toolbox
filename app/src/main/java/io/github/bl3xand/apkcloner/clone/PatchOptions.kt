package io.github.bl3xand.apkcloner.clone

/**
 * Option keys and defaults of the universal patches. The keys match the original Lustx /
 * Morphe patch options so stored values and test fixtures use the familiar names; a few
 * friendly aliases are accepted as well.
 */
object PatchOptionKeys {
    const val PACKAGE_NAME = "packageName"
    const val UPDATE_PERMISSIONS = "updatePermissions"
    const val UPDATE_PROVIDERS = "updateProviders"
    const val VERSION_NAME = "versionName"
    const val VERSION_CODE = "versionCode"
    const val APP_LABEL = "appLabel"
    const val BLOCK_PACKAGE_REPLACED = "blockPackageReplaced"
    const val STRIP_LOGGING = "stripLogging"
    const val STRIP_KOTLIN_METADATA = "stripKotlinMetadata"
    const val MOCK_WIFI = "mockWifi"
    const val FONT_FAMILY = "fontFamily"
    const val TARGET_HZ = "targetHz"
    const val PATCH_SURFACE = "patchSurface"
    const val CONVERT_DELAYS = "convertDelays"
    const val TOAST_MESSAGE = "message"
    const val TOAST_LONG = "longDuration"
    const val INSTALLER_PACKAGE_NAME = "installerPackageName"
    const val INSTALLER = "installer"
    const val BLOCK_SYSTEM_REVIEW = "blockSystemReview"
    const val KILL_INIT = "killInit"
    const val SPOOF_BUILD = "spoofBuild"
    const val BLOCK_CONTENT_OBSERVERS = "blockContentObservers"
    const val BLOCK_FILE_OBSERVERS = "blockFileObservers"
    const val STRIP_INTERFACE_CHECKS = "stripInterfaceChecks"
    const val HIDE_NAV = "hide_nav"
    const val HIDE_STATUS = "hide_status"
    const val SHOW_STATUS = "show_status"
    const val IMMERSIVE = "immersive"
    const val HIDE_NAV_BAR = "hideNavBar"
    const val HIDE_STATUS_BAR = "hideStatusBar"
    const val SHOW_STATUS_BAR = "showStatusBar"

    // Network
    const val CLEARTEXT_TRAFFIC = "cleartextTraffic"

    // Device identity
    const val ENABLE_ANDROID_ID = "enableAndroidId"
    const val ANDROID_ID_VALUE = "androidIdValue"
    const val ENABLE_MAC = "enableMac"
    const val MAC_VALUE = "macValue"
    const val ENABLE_SIM = "enableSim"
    const val SIM_PRESET = "simPreset"
    const val ENABLE_DEVICE = "enableDevice"
    const val DEVICE_PRESET = "devicePreset"
    const val CUSTOM_MANUFACTURER = "customManufacturer"
    const val CUSTOM_BRAND = "customBrand"
    const val CUSTOM_MODEL = "customModel"
    const val DEVICE = "device"
    const val CUSTOM_DEVICE = "customDevice"
    const val FINGERPRINT = "fingerprint"
    const val CUSTOM_FINGERPRINT = "customFingerprint"
    const val SPOOF_VERSION = "spoofVersion"
    const val SPOOF_SDK = "spoofSdk"

    // Permissions
    const val STRIP_NOTIFICATIONS = "stripNotifications"
    const val STRIP_CAMERA = "stripCamera"
    const val STRIP_MICROPHONE = "stripMicrophone"
    const val STRIP_MEDIA = "stripMedia"
    const val STRIP_LOCATION = "stripLocation"
    const val STRIP_CONTACTS = "stripContacts"
    const val STRIP_CALENDAR = "stripCalendar"
    const val STRIP_NEARBY = "stripNearby"
    const val STRIP_SENSORS = "stripSensors"
    const val STRIP_INSTALLED_APPS = "stripInstalledApps"
    const val STRIP_SMS_CALL_LOG = "stripSmsCallLog"
    const val STRIP_PHONE = "stripPhone"
    const val STRIP_CAMERA_MIC = "stripCameraMic"
    const val STRIP_STORAGE = "stripStorage"
    // Lustx sensitive-permission option aliases (as shown in the original patch UI)
    const val SENSITIVE_LOCATION = "location"
    const val SENSITIVE_CONTACTS = "contacts"
    const val SENSITIVE_SMS_CALL_LOG = "smsCallLog"
    const val SENSITIVE_PHONE = "phone"
    const val SENSITIVE_CAMERA_MIC = "cameraMic"
    const val SENSITIVE_STORAGE = "storage"
    const val SENSITIVE_SENSORS = "sensors"
    const val SENSITIVE_CALENDAR = "calendar"
    const val SENSITIVE_NEARBY = "nearby"
    const val SENSITIVE_NOTIFICATIONS = "notifications"

    // DRM
    const val SECURITY_LEVEL = "securityLevel"
    const val HDCP_LEVEL = "hdcpLevel"

    // GMS
    const val GMS_CORE_VENDOR = "gmsCoreVendor"
    const val MAIN_ACTIVITY_NAME = "mainActivityName"

    // Certificate
    const val MANUAL_CERT_SHA1 = "manualCertSha1"
    const val MANUAL_CERT_SHA256 = "manualCertSha256"
    const val MANUAL_CERT_BASE64 = "manualCertBase64"
    const val CERTIFICATE_HASH = "certificateHash"
    const val SIGNATURE = "signature"
    const val ORIGINAL_APK_PATH = "originalApkPath"
}

/** Typed, validated view over a [CloneRequest.patchOptions] map. Every getter has a safe default. */
class UniversalPatchOptions(private val values: Map<String, String> = emptyMap()) {
    fun raw(key: String): String? = values[key]?.trim()?.takeIf { it.isNotEmpty() }

    fun rawAny(vararg keys: String): String? = keys.firstNotNullOfOrNull { raw(it) }

    fun bool(key: String, default: Boolean): Boolean = when (raw(key)?.lowercase()) {
        "true", "1", "yes", "on" -> true
        "false", "0", "no", "off" -> false
        else -> default
    }

    fun boolAny(default: Boolean, vararg keys: String): Boolean {
        val value = rawAny(*keys)?.lowercase() ?: return default
        return when (value) {
            "true", "1", "yes", "on" -> true
            "false", "0", "no", "off" -> false
            else -> default
        }
    }

    fun int(key: String, default: Int, range: IntRange = Int.MIN_VALUE..Int.MAX_VALUE): Int =
        raw(key)?.toIntOrNull()?.takeIf { it in range } ?: default

    // Change package / version / label
    val packageName: String? get() = rawAny(PatchOptionKeys.PACKAGE_NAME)
    val updatePermissions: Boolean get() = bool(PatchOptionKeys.UPDATE_PERMISSIONS, true)
    val updateProviders: Boolean get() = bool(PatchOptionKeys.UPDATE_PROVIDERS, true)
    val versionName: String get() = raw(PatchOptionKeys.VERSION_NAME) ?: "Current"
    val versionCode: String get() = raw(PatchOptionKeys.VERSION_CODE)?.takeIf { it.matches(Regex("\\d+")) } ?: "Current"
    val appLabel: String get() = raw(PatchOptionKeys.APP_LABEL) ?: "Current"
    val blockPackageReplaced: Boolean get() = bool(PatchOptionKeys.BLOCK_PACKAGE_REPLACED, false)

    val stripLogging: Boolean get() = bool(PatchOptionKeys.STRIP_LOGGING, true)
    val stripKotlinMetadata: Boolean get() = bool(PatchOptionKeys.STRIP_KOTLIN_METADATA, true)
    val mockWifi: Boolean get() = bool(PatchOptionKeys.MOCK_WIFI, true)
    val fontFamily: String get() = raw(PatchOptionKeys.FONT_FAMILY)?.takeIf { it in setOf("monospace", "serif", "sans-serif") } ?: "monospace"
    val targetHz: Int get() = int(PatchOptionKeys.TARGET_HZ, 120, 24..360)
    val patchSurface: Boolean get() = bool(PatchOptionKeys.PATCH_SURFACE, true)
    val convertDelays: Boolean get() = bool(PatchOptionKeys.CONVERT_DELAYS, true)
    val toastMessage: String get() = raw(PatchOptionKeys.TOAST_MESSAGE) ?: "Patched build"
    val toastLong: Boolean get() = bool(PatchOptionKeys.TOAST_LONG, false)
    val installerPackageName: String
        get() = rawAny(PatchOptionKeys.INSTALLER_PACKAGE_NAME, PatchOptionKeys.INSTALLER) ?: "com.android.vending"
    val blockSystemReview: Boolean get() = bool(PatchOptionKeys.BLOCK_SYSTEM_REVIEW, false)
    val killInit: Boolean get() = bool(PatchOptionKeys.KILL_INIT, false)
    val spoofBuild: Boolean get() = bool(PatchOptionKeys.SPOOF_BUILD, true)
    val blockContentObservers: Boolean get() = bool(PatchOptionKeys.BLOCK_CONTENT_OBSERVERS, true)
    val blockFileObservers: Boolean get() = bool(PatchOptionKeys.BLOCK_FILE_OBSERVERS, true)
    val stripInterfaceChecks: Boolean get() = bool(PatchOptionKeys.STRIP_INTERFACE_CHECKS, true)

    val hideNav: Boolean get() = bool(PatchOptionKeys.HIDE_NAV, false) || bool(PatchOptionKeys.HIDE_NAV_BAR, false)
    val hideStatus: Boolean get() = bool(PatchOptionKeys.HIDE_STATUS, false) || bool(PatchOptionKeys.HIDE_STATUS_BAR, false)
    val showStatus: Boolean get() = bool(PatchOptionKeys.SHOW_STATUS, false) || bool(PatchOptionKeys.SHOW_STATUS_BAR, false)
    val immersive: Boolean get() = bool(PatchOptionKeys.IMMERSIVE, false)

    val enableAndroidId: Boolean get() = bool(PatchOptionKeys.ENABLE_ANDROID_ID, false)
    val androidIdValue: String get() = raw(PatchOptionKeys.ANDROID_ID_VALUE) ?: "Random"
    val enableMac: Boolean get() = bool(PatchOptionKeys.ENABLE_MAC, false)
    val macValue: String get() = raw(PatchOptionKeys.MAC_VALUE) ?: "Random"
    val enableSim: Boolean get() = bool(PatchOptionKeys.ENABLE_SIM, false)
    val simPreset: String get() = raw(PatchOptionKeys.SIM_PRESET) ?: SIM_PRESETS.first()
    val enableDevice: Boolean get() = bool(PatchOptionKeys.ENABLE_DEVICE, false)
    val devicePreset: String get() = raw(PatchOptionKeys.DEVICE_PRESET) ?: DEVICE_PRESETS.first()
    val customManufacturer: String get() = raw(PatchOptionKeys.CUSTOM_MANUFACTURER) ?: "Google"
    val customBrand: String get() = raw(PatchOptionKeys.CUSTOM_BRAND) ?: "google"
    val customModel: String get() = raw(PatchOptionKeys.CUSTOM_MODEL) ?: "Pixel 10 Pro"
    val device: String get() = rawAny(PatchOptionKeys.DEVICE, PatchOptionKeys.CUSTOM_DEVICE) ?: "blazer"
    val fingerprint: String get() = rawAny(PatchOptionKeys.FINGERPRINT, PatchOptionKeys.CUSTOM_FINGERPRINT) ?: ""
    val spoofVersion: Boolean get() = bool(PatchOptionKeys.SPOOF_VERSION, false)
    val spoofSdk: Boolean get() = bool(PatchOptionKeys.SPOOF_SDK, false)

    // Privacy (Morphe) all off by default
    val stripNotifications: Boolean get() = bool(PatchOptionKeys.STRIP_NOTIFICATIONS, false)
    val stripCamera: Boolean get() = bool(PatchOptionKeys.STRIP_CAMERA, false)
    val stripMicrophone: Boolean get() = bool(PatchOptionKeys.STRIP_MICROPHONE, false)
    val stripMedia: Boolean get() = bool(PatchOptionKeys.STRIP_MEDIA, false)
    val stripLocation: Boolean get() = bool(PatchOptionKeys.STRIP_LOCATION, false)
    val stripContacts: Boolean get() = bool(PatchOptionKeys.STRIP_CONTACTS, false)
    val stripCalendar: Boolean get() = bool(PatchOptionKeys.STRIP_CALENDAR, false)
    val stripNearby: Boolean get() = bool(PatchOptionKeys.STRIP_NEARBY, false)
    val stripSensors: Boolean get() = bool(PatchOptionKeys.STRIP_SENSORS, false)
    val stripInstalledApps: Boolean get() = bool(PatchOptionKeys.STRIP_INSTALLED_APPS, false)

    // Lustx sensitive permissions (most on by default; camera/mic, storage, notifications off).
    // Both the original Lustx keys and the canonical strip* keys are accepted.
    val sensitiveLocation: Boolean get() = boolAny(true, PatchOptionKeys.SENSITIVE_LOCATION, PatchOptionKeys.STRIP_LOCATION)
    val sensitiveContacts: Boolean get() = boolAny(true, PatchOptionKeys.SENSITIVE_CONTACTS, PatchOptionKeys.STRIP_CONTACTS)
    val sensitiveSmsCallLog: Boolean get() = boolAny(true, PatchOptionKeys.SENSITIVE_SMS_CALL_LOG, PatchOptionKeys.STRIP_SMS_CALL_LOG)
    val sensitivePhone: Boolean get() = boolAny(true, PatchOptionKeys.SENSITIVE_PHONE, PatchOptionKeys.STRIP_PHONE)
    val sensitiveCameraMic: Boolean get() = boolAny(false, PatchOptionKeys.SENSITIVE_CAMERA_MIC, PatchOptionKeys.STRIP_CAMERA_MIC)
    val sensitiveStorage: Boolean get() = boolAny(false, PatchOptionKeys.SENSITIVE_STORAGE, PatchOptionKeys.STRIP_STORAGE)
    val sensitiveNotifications: Boolean get() = boolAny(false, PatchOptionKeys.SENSITIVE_NOTIFICATIONS, PatchOptionKeys.STRIP_NOTIFICATIONS)
    val sensitiveSensors: Boolean get() = boolAny(true, PatchOptionKeys.SENSITIVE_SENSORS, PatchOptionKeys.STRIP_SENSORS)
    val sensitiveCalendar: Boolean get() = boolAny(true, PatchOptionKeys.SENSITIVE_CALENDAR, PatchOptionKeys.STRIP_CALENDAR)
    val sensitiveNearby: Boolean get() = boolAny(true, PatchOptionKeys.SENSITIVE_NEARBY, PatchOptionKeys.STRIP_NEARBY)

    val securityLevel: String get() = raw(PatchOptionKeys.SECURITY_LEVEL)?.takeIf { it in setOf("L1", "L2", "L3") } ?: "L1"
    val hdcpLevel: String get() = raw(PatchOptionKeys.HDCP_LEVEL)?.takeIf {
        it in setOf("HDCP_V2_2", "HDCP_V2_3", "HDCP_V1", "HDCP_LEVEL_NONE")
    } ?: "HDCP_V2_2"

    val gmsCoreVendor: String get() = raw(PatchOptionKeys.GMS_CORE_VENDOR) ?: "app.revanced.android.gms"
    val mainActivityName: String? get() = raw(PatchOptionKeys.MAIN_ACTIVITY_NAME)
    val cleartextTraffic: Boolean get() = bool(PatchOptionKeys.CLEARTEXT_TRAFFIC, false)

    val manualCertSha1: String? get() = raw(PatchOptionKeys.MANUAL_CERT_SHA1)?.takeIf { it.matches(Regex("[0-9a-fA-F]{40}")) }
    val manualCertSha256: String? get() = raw(PatchOptionKeys.MANUAL_CERT_SHA256)?.takeIf { it.matches(Regex("[0-9a-fA-F]{64}")) }
    val manualCertBase64: String? get() = raw(PatchOptionKeys.MANUAL_CERT_BASE64)
    val certificateHash: String? get() = rawAny(PatchOptionKeys.CERTIFICATE_HASH, PatchOptionKeys.MANUAL_CERT_SHA1)
    val signature: String? get() = rawAny(PatchOptionKeys.SIGNATURE, PatchOptionKeys.MANUAL_CERT_BASE64)

    companion object {
        // A compact but real set of presets; custom values and arbitrary stored presets are also
        // accepted by parsing the `key|value|...` form below.
        val SIM_PRESETS = listOf(
            "Random",
            "Pixel 10 Pro|Google|google|Pixel 10 Pro|blazer|Google|310410|310|410|us",
            "Pixel 9 Pro|Google|google|Pixel 9 Pro|caiman|Google|310260|310|260|us",
            "Galaxy S25 Ultra|samsung|samsung|SM-S938B|pa1q|Samsung|310260|310|260|us",
        )
        val DEVICE_PRESETS = listOf(
            "Random",
            "Pixel 10 Pro|Google|google|Pixel 10 Pro|blazer|Google|310410|310|410|us",
            "Pixel 9 Pro|Google|google|Pixel 9 Pro|caiman|Google|310260|310|260|us",
            "Galaxy S25 Ultra|samsung|samsung|SM-S938B|pa1q|Samsung|310260|310|260|us",
            "Custom",
        )
    }
}

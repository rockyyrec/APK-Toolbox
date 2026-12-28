package io.github.bl3xand.apkcloner.clone.build

/** Extra manifest work requested by the universal patches, applied through ARSCLib after the base rewrite. */
data class ManifestFeatures(
    // changePackageName: its option overrides the clone request's package.
    val changePackageEnabled: Boolean = false,
    val packageOption: String? = null,
    val updatePermissionsOnRename: Boolean = true,
    val updateProvidersOnRename: Boolean = true,
    // changeVersion
    val versionName: String? = null,
    val versionCode: Int? = null,
    // renameAppLabel
    val appLabel: String? = null,
    // hideAppIcon / disableBootStart
    val hideAppIcon: Boolean = false,
    val disableBootStart: Boolean = false,
    val blockPackageReplaced: Boolean = false,
    // removePairIp
    val removePairIp: Boolean = false,
    // Permissions removed by the universal permission patches (in addition to removedPermissions).
    val removePermissions: Set<String> = emptySet(),
    // Helper metadata for PatchHooks / PatchApplication / GMS.
    val systemBarsFlags: Int = 0,
    val toastMessage: String? = null,
    val toastLong: Boolean = false,
    val gmsVendor: String? = null,
    val gmsSpoofedSignature: String? = null,
    val gmsAddPermissions: List<String> = emptyList(),
    val gmsAddQueries: List<String> = emptyList(),
    val gmsMetaData: Map<String, String> = emptyMap(),
    // overrideCertificatePinning
    val networkSecurityConfig: Boolean = false,
    // customNetworkSecurityConfig: replace the clone's config with the custom one
    // (cleartext permitted, user + system trust anchors).
    val customNetworkSecurityConfig: Boolean = false,
    val networkSecurityConfigName: String = "network_security_config",
    // Cleartext HTTP traffic (http:// instead of https://)
    val cleartextTraffic: Boolean = false,
    // Application class for the startup hook when the original declares none.
    val startupHelperApplication: Boolean = false,
) {
    val isEmpty: Boolean
        get() = !changePackageEnabled && versionName == null && versionCode == null && appLabel == null &&
            !hideAppIcon && !disableBootStart && !removePairIp && removePermissions.isEmpty() &&
            systemBarsFlags == 0 && toastMessage == null && gmsVendor == null && gmsAddPermissions.isEmpty() &&
            gmsAddQueries.isEmpty() && gmsMetaData.isEmpty() && !networkSecurityConfig &&
            !customNetworkSecurityConfig &&
            !startupHelperApplication && updatePermissionsOnRename && updateProvidersOnRename &&
            !blockPackageReplaced && !cleartextTraffic
}

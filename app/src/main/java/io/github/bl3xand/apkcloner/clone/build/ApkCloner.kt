package io.github.bl3xand.apkcloner.clone.build

import android.content.Context
import com.android.apksig.ApkSigner
import io.github.bl3xand.apkcloner.clone.CloneRequest
import io.github.bl3xand.apkcloner.clone.UniversalPatchOptions
import io.github.bl3xand.apkcloner.clone.dex.CloneMetadata
import io.github.bl3xand.apkcloner.clone.dex.CoreRenameAlias
import io.github.bl3xand.apkcloner.clone.dex.HelperDex
import io.github.bl3xand.apkcloner.clone.dex.KeepAlive
import io.github.bl3xand.apkcloner.clone.dex.PatchIds
import io.github.bl3xand.apkcloner.clone.dex.PatchOptionsCodec
import io.github.bl3xand.apkcloner.clone.dex.SignatureBypass
import io.github.bl3xand.apkcloner.clone.dex.SignatureSpoof
import io.github.bl3xand.apkcloner.clone.dex.SpoofValues
import io.github.bl3xand.apkcloner.clone.dex.UniversalDexConfig
import io.github.bl3xand.apkcloner.clone.dex.UniversalPatches
import io.github.bl3xand.apkcloner.log.AppLog
import java.io.File
import java.util.zip.ZipFile

class ApkCloner(private val context: Context) {

    /**
     * A signature cannot be carried over from the original (it is bound to the developer's
     * private key and to the unmodified contents), so everything this app produces is signed
     * with one of its own keys.
     *
     * Read lazily: a build whose [CloneRequest] names its key never reads the store (only the
     * sign call's fallback does), so a desktop test can drive the whole build with its own key
     * without the Android storage behind the keys.
     */
    val keys: SigningKeys by lazy { SigningKeys.get(context) }

    /** Writes the cloned APKs into [outputDir], in the same order as [CloneRequest.apks]. */
    fun clone(
        request: CloneRequest,
        outputDir: File,
        onProgress: (percent: Int) -> Unit = {},
    ): List<File> {
        outputDir.deleteRecursively()
        check(outputDir.mkdirs()) { "Cannot create $outputDir" }
        val unsigned = File(outputDir, "unsigned.tmp")
        try {
            // What the whole build will do, counted from the APKs' own structure before any of it
            // runs: the manifest rewrite of every APK, every patch pass over every dex entry, the
            // icon marking and the signing of the base. The bar shows a real fraction of THAT.
            val totalSteps = request.apks.sumOf { stepsOf(it, request) }.coerceAtLeast(1)
            var doneSteps = 0
            fun step() {
                doneSteps++
                onProgress((doneSteps * 100L / totalSteps).toInt().coerceIn(0, 100))
            }
            return request.apks.mapIndexed { index, apk ->
                val name = if (index == 0) "base.apk" else apk.name
                val output = File(outputDir, name)

                // The icon lives in the base APK. An icon that cannot be marked is left as it
                // is: a clone without the dot beats no clone at all.
                val iconFiles = if (index == 0 && request.badgeIconOf != null) {
                    try {
                        IconBadger(context).replacements(request.badgeIconOf, request.newPackage).also {
                            if (it.isEmpty()) AppLog.warn("${request.newPackage}: the icon is built in a way that cannot be marked")
                            else AppLog.debug("${request.newPackage}: icon marked in ${it.size} file(s)")
                        }
                    } catch (e: Throwable) {
                        AppLog.warn("${request.newPackage}: the icon could not be marked: ${e.message ?: e}")
                        emptyMap()
                    }
                } else {
                    emptyMap()
                }

                val patcher = ManifestPatcher(
                    request.newPackage, request.newLabel.takeIf { index == 0 }, request.removedPermissions,
                    isSplitApk = index > 0,
                    // Under mimicry the app asks for the ORIGINAL's package everywhere; the
                    // queries entry keeps Android 11+ visibility from hiding it. Only the base
                    // APK carries the manifest; the original's name is the one the patcher
                    // itself reads out of that manifest.
                    addOriginalToQueries = request.mimicry && index == 0,
                )

                // The original's signing certificate, for the signature-spoof patch - and for
                // mimicry, which includes the substitution and cannot work without it. Read once
                // from the source APK's v2/v3 (or v1/JAR) signature block.
                val originalCertificate = if (request.spoofSignature || request.mimicry || request.hasUniversalPatches) readCertificate(apk) else null
                if (originalCertificate == null && (request.spoofSignature || request.mimicry)) {
                    AppLog.warn("$name: mimicry/signature cannot run - no certificate could be read from ${apk.name}; those patches are left out")
                }
                // What the build could really apply: without the original's certificate the
                // identity patches are left out of the dex, whatever the picked set says, and
                // the metadata says so instead of letting the page count dead patches as on.
                val applied = if (originalCertificate != null) request.patches
                else request.patches - setOf(PatchIds.SPOOF_SIGNATURE, PatchIds.MIMICRY)

                // Effective package: the legacy patch set renames const-strings; the universal
                // dex pass and the manifest patcher use the same clone target.
                val clonePackage = request.newPackage
                val originalPackage = { patcher.oldPackage }

                // What the universal patches see: build once from the APK's own structure so the
                // config is identical for every entry and every pass.
                val manifestBytes = ZipFile(apk).use { zip ->
                    zip.getEntry("AndroidManifest.xml")?.let { zip.getInputStream(it).use { it.readBytes() } }
                } ?: ByteArray(0)
                val inspection = UniversalManifest.inspect(manifestBytes)
                val effectivePackage = effectivePackage(request, patcher, clonePackage, inspection)
                val features = manifestFeatures(request, patcher, clonePackage, effectivePackage, inspection)
                val certificateDer = originalCertificate
                val config = UniversalDexConfig(
                    active = request.patches,
                    options = request.universalOptions,
                    originalPackage = patcher.oldPackage,
                    clonePackage = clonePackage,
                    effectivePackage = effectivePackage,
                    certificateDer = certificateDer,
                    certificateSha1 = UniversalPatches.sha1Hex(certificateDer),
                    certificateSha256 = UniversalPatches.sha256Hex(certificateDer),
                    startupApplication = null,
                    spoofValues = SpoofValues(UniversalPatchOptions(request.patchOptions)),
                )

                // The helper dex: pick the entry with room, once up front.
                val helperDex = originalCertificate?.let {
                    val dexEntries = ZipFile(apk).use { zip ->
                        zip.entries().toList().filter { it.name.matches(Regex("classes\\d*\\.dex")) }
                    }
                    SignatureSpoof.helperDex(
                        dexEntries.map { it.name },
                        dexEntries.map { entry ->
                            ZipFile(apk).use { zip ->
                                zip.getInputStream(entry).use { input ->
                                    val header = ByteArray(92)
                                    // readNBytes is API 24+; read manually for broad compatibility.
                                    var read = 0
                                    while (read < header.size) {
                                        val n = input.read(header, read, header.size - read)
                                        if (n < 0) break
                                        read += n
                                    }
                                    ((header[91].toLong() and 0xff) shl 24) or ((header[90].toLong() and 0xff) shl 16) or
                                        ((header[89].toLong() and 0xff) shl 8) or (header[88].toLong() and 0xff)
                                }.toInt()
                            }
                        },
                    )
                }

                // The dex chain: legacy patches first (order matters - see DexPatchChain), then
                // the universal rewrite, then helper-class injection into the chosen dex.
                val helperClasses = HelperDex.classes().filter { it.type.startsWith("Lio/github/bl3xand/apkcloner/spoof/") }
                val dexPatcher: ((String, ByteArray, () -> Unit) -> ByteArray)? = when {
                    request.bypassSignatureCheck || request.renameAlias || request.keepAlive || originalCertificate != null || request.mimicry || request.hasUniversalPatches ->
                        { name: String, data: ByteArray, onPass: () -> Unit ->
                            var patched = DexPatchChain(request.patches, originalCertificate, originalPackage, clonePackage, helperDex).apply(name, data, onPass)
                            patched = UniversalPatches.patchDex(
                                patched, name, config,
                                helperDexName = helperDex ?: SignatureSpoof.PRIMARY_DEX_FALLBACK,
                                helperClasses = helperClasses,
                                onPass = onPass,
                            )
                            patched
                        }
                    else -> null
                }

                // Manifest: base patch first, then universal manifest mutations (ARSCLib), then
                // resource-side work (network security config). ManifestFeatures drives both;
                // an empty feature set leaves everything as-is. Any resource-table/res/xml
                // replacements produced along the way are carried into the rebuild so they are
                // stored with their own size and CRC instead of being silently dropped.
                val prePatchedManifest: ByteArray = patcher.patch(manifestBytes)
                val universalManifest = UniversalManifest.apply(prePatchedManifest, patcher.oldPackage, clonePackage, features)
                val resourceReplacements = mutableMapOf<String, ByteArray>()
                // Only the network patches touch the network security config: another
                // universal patch must not silently make the clone trust user CAs.
                val manifestWithResources = if (
                    features.networkSecurityConfig || features.customNetworkSecurityConfig ||
                    features.cleartextTraffic
                ) {
                    UniversalResources.prepareNetworkSecurityConfig(
                        ZipFile(apk), universalManifest, resourceReplacements,
                        cleartextTrafficPermitted = features.cleartextTraffic,
                        trustUserCertificates = features.networkSecurityConfig,
                        customConfig = features.customNetworkSecurityConfig,
                    )
                } else universalManifest

                val metadata = { METADATA_ENTRY to metadataOf(patcher.oldPackage, iconFiles.isNotEmpty(), request.removedPermissions, request.patches, applied, request.patchOptions) }
                ApkRebuilder.rebuild(
                    apk, unsigned, patcher, iconFiles + resourceReplacements, metadata.takeIf { index == 0 },
                    originalManifest = manifestBytes,
                    prePatchedManifest = manifestWithResources,
                    dexPatcher = dexPatcher, onStep = ::step,
                )
                if (dexPatcher != null) AppLog.debug("$name: dex patches on: ${request.patches.sorted().joinToString()}")
                AppLog.debug("$name: ${patcher.oldPackage} renamed to ${request.newPackage}, ${unsigned.length()} bytes; signing")
                if (index == 0 && request.badgeIconOf != null) step()
                sign(unsigned, output, request.key ?: keys.active)
                step()
                output
            }
        } finally {
            unsigned.delete()
        }
    }

    /**
     * Builds the base APK of an installed clone again with another set of permissions, from the
     * clone itself and the manifest its original had: everything but the manifest is the clone's
     * own already, so nothing has to be fetched. Its splits go in as they are, being signed with
     * the same key.
     */
    fun recloneBase(installedBase: File, originalManifest: ByteArray, request: CloneRequest, outputDir: File): File {
        outputDir.deleteRecursively()
        check(outputDir.mkdirs()) { "Cannot create $outputDir" }
        val unsigned = File(outputDir, "unsigned.tmp")
        val output = File(outputDir, "base.apk")
        try {
            val badged = readMetadata(installedBase.path)?.badged ?: false
            // The queries entry is part of the clone's manifest identity under mimicry: the
            // dex keeps the spoof helper (it is reused as it is), so a manifest rebuilt
            // without the entry would hide the original's name again - the crash the entry
            // exists to prevent.
            val patcher = ManifestPatcher(
                request.newPackage, request.newLabel, request.removedPermissions,
                addOriginalToQueries = request.mimicry,
            )
            // The dex is the clone's own, reused as it is - whatever it carries is what the last
            // real build could apply, and that is what the new metadata says too.
            val applied = readMetadata(installedBase.path)?.patchesApplied ?: request.patches
            val metadata = { METADATA_ENTRY to metadataOf(patcher.oldPackage, badged, request.removedPermissions, request.patches, applied, request.patchOptions) }
            ApkRebuilder.rebuild(installedBase, unsigned, patcher, emptyMap(), metadata, originalManifest)
            sign(unsigned, output, request.key ?: keys.active)
            return output
        } finally {
            unsigned.delete()
        }
    }

    /** Signs [input] with [key] (v1, v2 and v3 as the APK's minSdk allows). */
    fun sign(input: File, output: File, key: SigningKey = keys.active) {
        ApkSigner.Builder(listOf(key.signerConfig))
            .setInputApk(input)
            .setOutputApk(output)
            .setCreatedBy("APK Toolbox")
            .build()
            .sign()
    }

    /**
     * The effective package name the clone builds under: the universal `changePackageName`
     * option when set and valid, else the clone request's package. A blank/invalid option falls
     * back to the request package and warns instead of shipping a malformed manifest.
     */
    private fun effectivePackage(
        request: CloneRequest,
        patcher: ManifestPatcher,
        clonePackage: String,
        inspection: ManifestInspection?,
    ): String {
        val option = request.universalOptions.packageName
        if (option != null && option.isNotBlank() && CloneRequest.PACKAGE_NAME.matches(option)) {
            if (option != clonePackage) AppLog.info("changePackageName: $clonePackage -> $option")
            return option
        }
        if (option != null && option.isNotBlank()) {
            AppLog.warn("changePackageName: invalid option '$option', keeping $clonePackage")
        }
        return clonePackage
    }

    /**
     * Builds the manifest-side feature set the universal patches ask for, from the picked
     * patches and their options. Legacy behaviour is untouched: an empty patch set yields an
     * empty feature set, so legacy-only builds keep the exact old metadata and format.
     */
    private fun manifestFeatures(
        request: CloneRequest,
        patcher: ManifestPatcher,
        clonePackage: String,
        effectivePackage: String,
        inspection: ManifestInspection?,
    ): ManifestFeatures {
        val active = request.patches
        val opt = request.universalOptions
        val legacyPermissions = request.removedPermissions
        val removePermissions = LinkedHashSet(legacyPermissions)

        // StripSensitivePermissions (Lustx): legacy `removedPermissions` ride along; the
        // Lustx sensitive groups are modelled by their option keys.
        val sensitiveGroups = setOfNotNull(
            if (opt.sensitiveLocation) "android.permission.ACCESS_FINE_LOCATION" else null,
            if (opt.sensitiveContacts) "android.permission.READ_CONTACTS" else null,
            if (opt.sensitiveSmsCallLog) "android.permission.READ_SMS" else null,
            if (opt.sensitivePhone) "android.permission.READ_PHONE_STATE" else null,
            if (opt.sensitiveCameraMic) "android.permission.CAMERA" else null,
            if (opt.sensitiveStorage) "android.permission.READ_EXTERNAL_STORAGE" else null,
            if (opt.sensitiveNotifications) "android.permission.POST_NOTIFICATIONS" else null,
            if (opt.sensitiveSensors) "android.permission.BODY_SENSORS" else null,
            if (opt.sensitiveCalendar) "android.permission.READ_CALENDAR" else null,
            if (opt.sensitiveNearby) "android.permission.NEARBY_WIFI_DEVICES" else null,
        )
        removePermissions.addAll(sensitiveGroups)

        // Morphe privacy: tag-based removal of uses-permission / uses-permission-sdk-23
        // (never sdk-m), off by default.
        if (PatchIds.REMOVE_PRIVACY_PERMISSIONS in active) {
            removePermissions.addAll(morphePrivacyPermissions(opt))
        }

        // System bars: flags combined from patch ids and the equivalent options.
        var systemBarsFlags = 0
        if (PatchIds.HIDE_NAVIGATION_BAR in active || opt.hideNav) systemBarsFlags = systemBarsFlags or 1
        if (PatchIds.IMMERSIVE_FULLSCREEN in active || opt.immersive) systemBarsFlags = systemBarsFlags or 1
        if (PatchIds.HIDE_NAVIGATION_BAR in active || opt.hideNav) systemBarsFlags = systemBarsFlags or 1
        if (PatchIds.SHOW_STATUS_BAR in active || opt.showStatus) systemBarsFlags = systemBarsFlags or 4

        // GMS: permissions, queries and metadata.
        val gmsVendor = if (PatchIds.GMS_CORE_SUPPORT in active) opt.gmsCoreVendor else null
        val gmsPermissions = mutableListOf<String>()
        val gmsQueries = mutableListOf<String>()
        val gmsMetaData = mutableMapOf<String, String>()
        if (gmsVendor != null) {
            val group = UniversalManifest.gmsVendorGroup(gmsVendor)
            val fullVendor = UniversalManifest.normalizeGmsVendor(gmsVendor)
            gmsQueries.add(fullVendor)
            gmsMetaData["io.github.bl3xand.apkcloner.GMS_VENDOR"] = gmsVendor
            gmsMetaData["$fullVendor.SPOOFED_PACKAGE_NAME"] = inspection?.packageName ?: ""
            gmsMetaData["$fullVendor.SPOOFED_PACKAGE_SIGNATURE"] = UniversalPatches.sha1Hex(readCertificateFromManifestPlaceholder()) ?: ""
            gmsMetaData["$group.MICROG_PACKAGE_NAME"] = fullVendor
            gmsPermissions.addAll(listOf(
                "android.permission.GET_ACCOUNTS",
                "org.microg.gms.permission.FAKE_PACKAGE_SIGNATURE",
                "android.permission.FAKE_PACKAGE_SIGNATURE",
            ))
            if (gmsVendor.contains("microg")) {
                gmsMetaData["org.microg.gms.EXTENDED_ACCESS"] = "true"
            } else if (!gmsVendor.startsWith("com.google")) {
                gmsMetaData["$group.gms.EXTENDED_ACCESS"] = "true"
            }
        }

        val startupHelperApplication = PatchIds.TOAST_ON_LAUNCH in active ||
            PatchIds.HIDE_NAVIGATION_BAR in active ||
            PatchIds.IMMERSIVE_FULLSCREEN in active ||
            PatchIds.SHOW_STATUS_BAR in active ||
            PatchIds.GMS_CORE_SUPPORT in active

        return ManifestFeatures(
            changePackageEnabled = PatchIds.CHANGE_PACKAGE_NAME in active,
            packageOption = if (PatchIds.CHANGE_PACKAGE_NAME in active) effectivePackage else null,
            updatePermissionsOnRename = opt.updatePermissions,
            updateProvidersOnRename = opt.updateProviders,
            versionName = if (PatchIds.CHANGE_VERSION in active && opt.versionName != "Current") opt.versionName else null,
            versionCode = if (PatchIds.CHANGE_VERSION in active && opt.versionCode != "Current") opt.versionCode.toIntOrNull() else null,
            appLabel = if (PatchIds.RENAME_APP_LABEL in active && opt.appLabel != "Current") opt.appLabel else null,
            hideAppIcon = PatchIds.HIDE_APP_ICON in active,
            disableBootStart = PatchIds.DISABLE_BOOT_START in active,
            blockPackageReplaced = opt.blockPackageReplaced,
            removePairIp = PatchIds.REMOVE_PAIR_IP in active,
            removePermissions = removePermissions,
            systemBarsFlags = systemBarsFlags,
            toastMessage = if (PatchIds.TOAST_ON_LAUNCH in active) opt.toastMessage else null,
            toastLong = PatchIds.TOAST_ON_LAUNCH in active && opt.toastLong,
            gmsVendor = gmsVendor,
            gmsAddPermissions = gmsPermissions,
            gmsAddQueries = gmsQueries,
            gmsMetaData = gmsMetaData,
            networkSecurityConfig = PatchIds.OVERRIDE_CERTIFICATE_PINNING in active,
            customNetworkSecurityConfig = PatchIds.CUSTOM_NETWORK_SECURITY_CONFIG in active,
            networkSecurityConfigName = "network_security_config",
            // The custom config permits cleartext itself, whatever the option says.
            cleartextTraffic = opt.cleartextTraffic ||
                PatchIds.CUSTOM_NETWORK_SECURITY_CONFIG in active,
            startupHelperApplication = startupHelperApplication,
        )
    }

    private fun morphePrivacyPermissions(opt: io.github.bl3xand.apkcloner.clone.UniversalPatchOptions): Set<String> {
        val perms = mutableSetOf<String>()
        if (opt.stripNotifications) perms.add("android.permission.POST_NOTIFICATIONS")
        if (opt.stripCamera) perms.add("android.permission.CAMERA")
        if (opt.stripMicrophone) perms.add("android.permission.RECORD_AUDIO")
        if (opt.stripMedia) perms.add("android.permission.READ_MEDIA_IMAGES")
        if (opt.stripLocation) perms.add("android.permission.ACCESS_FINE_LOCATION")
        if (opt.stripContacts) perms.add("android.permission.READ_CONTACTS")
        if (opt.stripCalendar) perms.add("android.permission.READ_CALENDAR")
        if (opt.stripNearby) perms.add("android.permission.NEARBY_WIFI_DEVICES")
        if (opt.stripSensors) perms.add("android.permission.BODY_SENSORS")
        if (opt.stripInstalledApps) perms.add("android.permission.QUERY_ALL_PACKAGES")
        return perms
    }

    /** Read the certificate for GMS metadata when no real source cert is available (fail-soft). */
    private fun readCertificateFromManifestPlaceholder(): ByteArray? = null

    companion object {
        /** Stored in every clone's base APK so the app it was made from can be found again. */
        const val METADATA_ENTRY = "META-INF/apkcloner.properties"
        private const val METADATA_PATCH_OPTIONS = "patchOptions"

        /** Written by builds from before the project was renamed; still read so those clones stay listed. */
        private const val LEGACY_METADATA_ENTRY = "META-INF/apkclonner.properties"
        private const val METADATA_ORIGINAL = "original"
        private const val METADATA_BADGE = "badge"
        private const val METADATA_REMOVED_PERMISSIONS = "removedPermissions"
        private const val METADATA_PATCHES = "patches"
        private const val METADATA_PATCHES_APPLIED = "patchesApplied"

        private fun metadataOf(
            original: String,
            badged: Boolean,
            removedPermissions: Set<String>,
            patches: Set<String>,
            patchesApplied: Set<String> = patches,
            patchOptions: Map<String, String> = emptyMap(),
        ): ByteArray = (
            "$METADATA_ORIGINAL=$original\n$METADATA_BADGE=$badged\n" +
                "$METADATA_REMOVED_PERMISSIONS=${removedPermissions.joinToString(",")}\n" +
                "$METADATA_PATCHES=${patches.joinToString(",")}\n" +
                // Written only when less than the picked set could be applied, so the metadata
                // of an ordinary build reads as it always did.
                (if (patchesApplied.containsAll(patches)) "" else "$METADATA_PATCHES_APPLIED=${patchesApplied.joinToString(",")}\n") +
                // Options are recorded whenever any universal patch takes them: legacy builds
                // with an empty map keep the exact old format.
                (if (patchOptions.isNotEmpty()) "$METADATA_PATCH_OPTIONS=${PatchOptionsCodec.encode(patchOptions)}\n" else "")
            ).toByteArray()

        /**
         * The signing certificate of [apk], as the app itself would see it in
         * PackageInfo.signatures (the certificate bytes, DER). Null when it cannot be read.
         */
        fun readCertificate(apk: File): ByteArray? = try {
            val result = com.android.apksig.ApkVerifier.Builder(apk).build().verify()
            val signer = result.signerCertificates.firstOrNull() ?: result.v1SchemeSigners.firstOrNull()?.certificate
            if (signer == null) {
                AppLog.warn("SignatureSpoof: no signer certificate in ${apk.name} (verified=${result.isVerified})")
                null
            } else {
                AppLog.debug("SignatureSpoof: original certificate read from ${apk.name}, ${signer.encoded.size} bytes")
                signer.encoded
            }
        } catch (e: Throwable) {
            AppLog.warn("SignatureSpoof: cannot read the original's certificate from ${apk.name}: ${e.message ?: e}")
            null
        }

        /** What a clone records about itself, or null if [baseApk] is not one of ours. */
        fun readMetadata(baseApk: String): CloneMetadata? = runCatching {
            ZipFile(baseApk).use { zip ->
                val entry = zip.getEntry(METADATA_ENTRY) ?: zip.getEntry(LEGACY_METADATA_ENTRY) ?: return null
                val values = zip.getInputStream(entry).bufferedReader().readLines()
                    .filter { '=' in it }
                    .associate { it.substringBefore('=').trim() to it.substringAfter('=').trim() }
                val original = values[METADATA_ORIGINAL]?.takeIf { it.isNotEmpty() } ?: return null
                CloneMetadata(
                    original, badged = values[METADATA_BADGE] == "true",
                    removedPermissions = values[METADATA_REMOVED_PERMISSIONS].orEmpty().split(',').filter { it.isNotBlank() }.toSet(),
                    patches = values[METADATA_PATCHES].orEmpty().split(',').filter { it.isNotBlank() }.toSet(),
                    patchesApplied = values[METADATA_PATCHES_APPLIED]?.split(',')?.filter { it.isNotBlank() }?.toSet(),
                    patchOptions = PatchOptionsCodec.decode(values[METADATA_PATCH_OPTIONS]),
                )
            }
        }.getOrNull()

        /**
         * The number of progress steps building [apk] as [request] describes will take: the
         * manifest rewrite, one pass of every patch that is on over every dex entry, the icon
         * marking and the signing (both base-only). Counted before the build starts, from the
         * APK's own entry list, so the bar can show a real fraction of work to be done.
         *
         * Every active universal patch that needs dex work reports one pass per dex; patches
         * that are manifest-only add no dex pass. When helper classes are injected the one
         * injection pass rides on the same pass count - it never adds an extra step.
         */
        internal fun stepsOf(apk: File, request: CloneRequest): Int {
            ZipFile(apk).use { zip ->
                val dexes = zip.entries().toList().count { ApkRebuilder.isDexEntry(it.name) }
                val universalDexPasses = UniversalPatches.activePatchIds(request.patches).count { id ->
                    id !in UniversalPatches.MANIFEST_ONLY_NAMES
                }
                val legacyPasses = listOf(
                    PatchIds.BYPASS in request.patches,
                    PatchIds.KEEP_ALIVE in request.patches,
                    PatchIds.RENAME_ALIAS in request.patches,
                    request.spoofSignature || request.mimicry,
                ).count { it }
                val passes = legacyPasses + (if (request.hasUniversalPatches) universalDexPasses else 0)
                val base = request.apks.firstOrNull() == apk
                return dexes * passes + 1 + // the manifest rewrite of this APK
                    if (base) (if (request.badgeIconOf != null) 2 else 1) else 0
            }
        }
    }
}

/**
 * The dex patch chain, as a named class: R8 merges structurally identical lambda bodies and was
 * observed mangling the certificate capture (the spoof patch silently received null in release
 * builds while the debug build worked). A named class keeps each field honest.
 *
 * Internal (not private) so DexPatchTest can drive the patches in the chain's real order - the
 * order is half the contract: RENAME_ALIAS must run before the spoof's helper is injected.
 */
internal class DexPatchChain(
    private val patches: Set<String>,
    private val certificate: ByteArray?,
    private val originalPackage: () -> String,
    private val clonePackage: String,
    /** The dex entry the spoof helper is injected into; null when no dex has room for it. */
    private val helperDex: String? = null,
) {
    fun apply(name: String, data: ByteArray, onPass: () -> Unit = {}): ByteArray {
        var patched = data
        if (PatchIds.BYPASS in patches) { patched = SignatureBypass.patchDex(patched); onPass() }
        if (PatchIds.KEEP_ALIVE in patches) { patched = KeepAlive.patchDex(patched); onPass() }
        // RENAME_ALIAS runs BEFORE the spoof: it rewrites every const-string equal to the
        // original package, so running it after would also rewrite the mimicry helper's own
        // payload string (the original's package name, injected by the spoof) and invert the
        // mimicry into reporting the clone's name. The other direction is safe: the spoof
        // retargets getPackageInfo/getPackageName invokes, and the alias rewriter only touches
        // const-strings - the retargeted calls and the helper it reads them for compose.
        if (PatchIds.RENAME_ALIAS in patches) { patched = CoreRenameAlias.patchDex(patched, originalPackage(), clonePackage); onPass() }
        if (certificate != null) {
            patched = SignatureSpoof.patchDex(
                patched, name, certificate, originalPackage(), clonePackage, PatchIds.MIMICRY in patches,
                helperDex = helperDex ?: SignatureSpoof.PRIMARY_DEX_FALLBACK,
            )
            onPass()
        }
        return patched
    }

}

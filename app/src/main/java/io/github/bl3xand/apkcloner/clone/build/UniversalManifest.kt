package io.github.bl3xand.apkcloner.clone.build

import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.value.ValueType
import java.io.ByteArrayInputStream

data class ManifestInspection(val packageName: String, val applicationClass: String?)

/** ARSCLib-based manifest mutations for the manifest half of the universal patches. */
object UniversalManifest {
    private const val ATTR_LABEL = 0x01010001
    private const val ATTR_NAME = 0x01010003
    private const val ATTR_VALUE = 0x01010024
    private const val ATTR_VERSION_CODE = 0x0101021B
    private const val ATTR_VERSION_NAME = 0x0101021C
    private const val ATTR_MAX_SDK = 0x01010271
    private const val ATTR_NETWORK_SECURITY_CONFIG = 0x01010527

    private val BOOT_ACTIONS = setOf(
        "android.intent.action.BOOT_COMPLETED",
        "android.intent.action.LOCKED_BOOT_COMPLETED",
        "android.intent.action.QUICKBOOT_POWERON",
        "com.htc.intent.action.QUICKBOOT_POWERON",
    )
    private val LAUNCHER_CATEGORIES = setOf(
        "android.intent.category.LAUNCHER",
        "android.intent.category.LEANBACK_LAUNCHER",
    )

    private val GMS_PERMISSIONS = setOf(
        "com.google.android.c2dm.permission.RECEIVE",
        "com.google.android.c2dm.permission.SEND",
        "com.google.android.gms.auth.api.phone.permission.SEND",
        "com.google.android.gms.permission.ACTIVITY_RECOGNITION",
        "com.google.android.gms.permission.AD_ID",
        "com.google.android.gms.permission.AD_ID_NOTIFICATION",
        "com.google.android.gms.permission.CAR_FUEL",
        "com.google.android.gms.permission.CAR_INFORMATION",
        "com.google.android.gms.permission.CAR_MILEAGE",
        "com.google.android.gms.permission.CAR_SPEED",
        "com.google.android.gms.permission.CAR_VENDOR_EXTENSION",
        "com.google.android.googleapps.permission.GOOGLE_AUTH",
        "com.google.android.googleapps.permission.GOOGLE_AUTH.cp",
        "com.google.android.googleapps.permission.GOOGLE_AUTH.local",
        "com.google.android.googleapps.permission.GOOGLE_AUTH.mail",
        "com.google.android.googleapps.permission.GOOGLE_AUTH.writely",
        "com.google.android.gms.auth.permission.GOOGLE_ACCOUNT_CHANGE",
        "com.google.android.gms.locationsharingreporter.periodic.STATUS_UPDATE",
        "com.google.android.gtalkservice.permission.GTALK_SERVICE",
        "com.google.android.providers.gsf.permission.READ_GSERVICES",
    )
    private const val GSF_READ_PERMISSION = "com.google.android.providers.gsf.permission.READ_GSERVICES"

    fun inspect(bytes: ByteArray): ManifestInspection? = try {
        val document = ResXmlDocument()
        document.readBytes(ByteArrayInputStream(bytes))
        val root = document.documentElement ?: return null
        val pkg = root.searchAttributeByName("package")?.valueAsString.orEmpty()
        val app = root.listElements("application").firstOrNull()
        val appName = app?.searchAttributeByResourceId(ATTR_NAME)?.valueAsString?.takeIf { it.isNotBlank() }
        val resolved = when {
            appName == null -> null
            appName.startsWith(".") -> pkg + appName
            !appName.contains('.') -> "$pkg.$appName"
            else -> appName
        }
        ManifestInspection(pkg, resolved)
    } catch (_: Throwable) { null }

    fun apply(bytes: ByteArray, oldPackage: String, newPackage: String, f: ManifestFeatures): ByteArray {
        if (f.isEmpty) return bytes
        val document = ResXmlDocument()
        document.readBytes(ByteArrayInputStream(bytes))
        val root = document.documentElement ?: return bytes
        val application = root.listElements("application").firstOrNull()

        if (f.versionName != null || f.versionCode != null) {
            f.versionName?.let { name ->
                root.getOrCreateAndroidAttribute("versionName", ATTR_VERSION_NAME).setValueAsString(name)
            }
            f.versionCode?.let { code ->
                val attr = root.getOrCreateAndroidAttribute("versionCode", ATTR_VERSION_CODE)
                attr.setType(ValueType.DEC.getByte())
                attr.setData(code)
            }
        }

        if (f.appLabel != null && application != null) {
            application.getOrCreateAndroidAttribute("label", ATTR_LABEL).setValueAsString(f.appLabel)
            application.getElements("activity").asSequence().filter { hasLauncherCategory(it) }.forEach {
                it.getOrCreateAndroidAttribute("label", ATTR_LABEL).setValueAsString(f.appLabel)
            }
            application.getElements("activity-alias").asSequence().forEach {
                it.getOrCreateAndroidAttribute("label", ATTR_LABEL).setValueAsString(f.appLabel)
            }
        }

        if (f.hideAppIcon) {
            root.recursiveElements().asSequence().filter { it.name == "category" }.forEach { category ->
                val attr = category.searchAttributeByResourceId(ATTR_NAME) ?: return@forEach
                if (attr.valueAsString in LAUNCHER_CATEGORIES) attr.setValueAsString("android.intent.category.DEFAULT")
            }
        }

        if (f.disableBootStart) {
            val actions = BOOT_ACTIONS + if (f.blockPackageReplaced) setOf("android.intent.action.MY_PACKAGE_REPLACED") else emptySet()
            root.getElements("receiver").asSequence().toList().forEach { receiver ->
                receiver.listElements("intent-filter").forEach { filter ->
                    filter.listElements("action").forEach { action ->
                        if (action.searchAttributeByResourceId(ATTR_NAME)?.valueAsString in actions) action.removeSelf()
                    }
                    if (filter.getElements("action").asSequence().none()) filter.removeSelf()
                }
            }
            root.getElements("uses-permission").asSequence().toList()
                .filter { it.searchAttributeByResourceId(ATTR_NAME)?.valueAsString == "android.permission.RECEIVE_BOOT_COMPLETED" }
                .forEach { it.removeSelf() }
        }

        if (f.removePairIp) {
            root.getElements("activity").asSequence().toList().forEach { activity ->
                val name = activity.searchAttributeByResourceId(ATTR_NAME)?.valueAsString.orEmpty()
                if (name.contains("LicenseActivity") || name.startsWith("com.pairip")) activity.removeSelf()
            }
            root.getElements("uses-permission").asSequence().toList().forEach { permission ->
                val name = permission.searchAttributeByResourceId(ATTR_NAME)?.valueAsString.orEmpty()
                if (name.contains("CHECK_LICENSE") || name.startsWith("com.pairip")) permission.removeSelf()
            }
            root.getElements("provider").asSequence().toList().forEach { provider ->
                val name = provider.searchAttributeByResourceId(ATTR_NAME)?.valueAsString.orEmpty()
                if (name.startsWith("com.pairip")) provider.removeSelf()
            }
            root.getElements("service").asSequence().toList().forEach { service ->
                val name = service.searchAttributeByResourceId(ATTR_NAME)?.valueAsString.orEmpty()
                if (name.startsWith("com.pairip")) service.removeSelf()
            }
        }

        if (f.removePermissions.isNotEmpty()) {
            for (tag in listOf("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m")) {
                root.getElements(tag).asSequence().toList().forEach { permission ->
                    if (permission.searchAttributeByResourceId(ATTR_NAME)?.valueAsString in f.removePermissions) permission.removeSelf()
                }
            }
        }

        if (f.gmsAddPermissions.isNotEmpty()) {
            val declared = root.getElements("uses-permission").asSequence()
                .mapNotNull { it.searchAttributeByResourceId(ATTR_NAME)?.valueAsString }.toMutableSet()
            f.gmsAddPermissions.forEach { permission ->
                if (declared.add(permission)) {
                    val element = root.newElement("uses-permission")
                    element.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(permission)
                }
            }
            root.getElements("uses-permission").asSequence().toList().forEach { permission ->
                if (permission.searchAttributeByResourceId(ATTR_NAME)?.valueAsString == "android.permission.GET_ACCOUNTS") {
                    permission.removeAttributesWithId(ATTR_MAX_SDK)
                }
            }
        }

        // GMS vendor-facing manifest edits: permission names, c2dm authorities and vendor queries.
        val fullVendor = f.gmsVendor
        if (fullVendor != null) {
            val group = gmsVendorGroup(fullVendor)
            val custom = !fullVendor.contains("microg") && !fullVendor.startsWith("com.google")
            root.getElements("uses-permission").asSequence().toList().forEach { permission ->
                val attr = permission.searchAttributeByResourceId(ATTR_NAME) ?: return@forEach
                val name = attr.valueAsString.orEmpty()
                val replacement = when {
                    custom && name == GSF_READ_PERMISSION -> name
                    custom && name in GMS_PERMISSIONS -> name.replace("com.google", group)
                    else -> null
                }
                if (replacement != null) attr.setValueAsString(replacement)
            }
            if (custom) {
                val c2dm = "$group.android.c2dm"
                root.getElements("provider").asSequence().toList().forEach { provider ->
                    val attr = provider.searchAttributeByName("authorities") ?: return@forEach
                    val value = attr.valueAsString ?: return@forEach
                    if (value.contains("com.google.android.c2dm")) attr.setValueAsString(value.replace("com.google.android.c2dm", c2dm))
                }
            }
        }

        val allQueries = mutableListOf<String>()
        allQueries.addAll(f.gmsAddQueries)
        if (fullVendor != null) allQueries.add(fullVendor)
        // Always keep Google Play Services and GSF visible so a renamed clone does not break
        // apps that depend on them ("Google Play Services is not available").
        allQueries.add("com.google.android.gms")
        allQueries.add("com.google.android.gsf")
        if (allQueries.isNotEmpty()) {
            val queries = root.listElements("queries").firstOrNull() ?: run {
                val q = root.newElement("queries")
                val appIndex = root.indexOf(application)
                if (application != null && appIndex >= 0) root.add(appIndex, q)
                q
            }
            val existing = queries.getElements("package").asSequence()
                .mapNotNull { it.searchAttributeByResourceId(ATTR_NAME)?.valueAsString }.toMutableSet()
            allQueries.forEach { pkg ->
                if (existing.add(pkg)) {
                    val p = queries.newElement("package")
                    p.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(pkg)
                }
            }
        }

        if (application != null) {
            if (f.systemBarsFlags != 0) {
                upsertMetaData(application, "io.github.bl3xand.apkcloner.SYSTEM_BARS", f.systemBarsFlags.toString(), true)
            }
            f.toastMessage?.let { message ->
                upsertMetaData(application, "io.github.bl3xand.apkcloner.TOAST_MESSAGE", message, false)
                upsertMetaData(application, "io.github.bl3xand.apkcloner.TOAST_LONG", f.toastLong.toString(), false)
            }
            f.gmsVendor?.let { vendor ->
                upsertMetaData(application, "io.github.bl3xand.apkcloner.GMS_VENDOR", vendor, false)
            }
            f.gmsMetaData.forEach { (key, value) -> upsertMetaData(application, key, value, false) }
            if (f.startupHelperApplication) {
                val nameAttr = application.searchAttributeByResourceId(ATTR_NAME)
                val name = nameAttr?.valueAsString
                if (name.isNullOrBlank()) {
                    application.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(
                        "io.github.bl3xand.apkcloner.spoof.PatchApplication",
                    )
                }
            }
        }

        document.refreshFull()
        return document.bytes
    }

    /** Sets the application's networkSecurityConfig reference to the resource id [resourceId], or a string fallback. */
    fun setNetworkSecurityConfig(bytes: ByteArray, resourceId: Int?): ByteArray {
        val document = ResXmlDocument()
        document.readBytes(ByteArrayInputStream(bytes))
        val root = document.documentElement ?: return bytes
        val application = root.listElements("application").firstOrNull() ?: return bytes
        val attr = application.getOrCreateAndroidAttribute("networkSecurityConfig", ATTR_NETWORK_SECURITY_CONFIG)
        if (resourceId != null) {
            attr.setValueType(ValueType.REFERENCE)
            attr.setData(resourceId)
        } else {
            attr.setValueAsString("@xml/network_security_config")
        }
        document.refreshFull()
        return document.bytes
    }

    fun networkSecurityConfigReference(bytes: ByteArray): NetworkSecurityConfigRef? {
        val document = ResXmlDocument()
        document.readBytes(ByteArrayInputStream(bytes))
        val root = document.documentElement ?: return null
        val application = root.listElements("application").firstOrNull() ?: return null
        val attr = application.searchAttributeByResourceId(ATTR_NETWORK_SECURITY_CONFIG) ?: return null
        return when (attr.valueType) {
            ValueType.REFERENCE -> NetworkSecurityConfigRef(resourceId = attr.data)
            ValueType.STRING -> NetworkSecurityConfigRef(name = parseXmlRef(attr.valueAsString))
            else -> null
        }
    }

    private fun parseXmlRef(value: String?): String? {
        if (value.isNullOrBlank() || value == "@null") return null
        val regex = Regex("^@?\\+?(?:[a-zA-Z0-9_.]+:)?xml/([a-zA-Z0-9_]+)$")
        return regex.matchEntire(value.trim())?.groupValues?.get(1)
    }

    fun gmsVendorGroup(vendor: String): String = when {
        vendor.endsWith(".android.gms") -> vendor.removeSuffix(".android.gms")
        vendor.endsWith(".manager") -> vendor.removeSuffix(".manager")
        else -> vendor
    }

    fun normalizeGmsVendor(vendor: String): String =
        if (vendor.endsWith(".android.gms") || vendor.endsWith(".manager") || vendor.endsWith(".gms")) vendor
        else "$vendor.android.gms"

    private fun hasLauncherCategory(activity: ResXmlElement): Boolean =
        activity.getElements("intent-filter").asSequence().any { filter ->
            filter.getElements("category").asSequence().any {
                it.searchAttributeByResourceId(ATTR_NAME)?.valueAsString == "android.intent.category.LAUNCHER"
            }
        }

    private fun upsertMetaData(application: ResXmlElement, name: String, value: String, integer: Boolean) {
        val meta = application.listElements("meta-data").firstOrNull {
            it.searchAttributeByResourceId(ATTR_NAME)?.valueAsString == name
        } ?: application.newElement("meta-data").also {
            it.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(name)
        }
        val attr = meta.getOrCreateAndroidAttribute("value", ATTR_VALUE)
        if (integer) {
            val number = value.toIntOrNull()
            if (number != null) {
                attr.setType(ValueType.DEC.getByte())
                attr.setData(number)
            } else attr.setValueAsString(value)
        } else attr.setValueAsString(value)
    }
}

data class NetworkSecurityConfigRef(val resourceId: Int? = null, val name: String? = null)

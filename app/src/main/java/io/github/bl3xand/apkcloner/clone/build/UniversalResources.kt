package io.github.bl3xand.apkcloner.clone.build

import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.value.ValueType
import java.io.ByteArrayInputStream
import java.util.zip.ZipFile

/** Resource-side work of the universal patches (currently the network security config). */
object UniversalResources {
    private const val DEFAULT_NSC_NAME = "network_security_config"

    /**
     * Applies the network patches to the clone's network security config: edits the existing
     * res/xml-.../name.xml files (or creates the default config), links it from the manifest
     * and adds the resource-table entry when a config had to be created. Mutates
     * [replacements] with any replaced/added entries and returns the possibly-updated
     * manifest bytes.
     *
     * [customConfig] is the Morphe-custom patch: the clone's config is replaced outright by
     * [customNetworkSecurityConfig], whatever it held before. Otherwise
     * [trustUserCertificates] (`overrideCertificatePinning`) adds user-CA trust to the
     * existing config, and [cleartextTrafficPermitted] allows cleartext HTTP traffic for the
     * clone, needed by apps that still talk to plain-HTTP backends. Each applies only when
     * asked for: a cleartext-only build does not start trusting user CAs.
     */
    fun prepareNetworkSecurityConfig(
        zip: ZipFile,
        manifest: ByteArray,
        replacements: MutableMap<String, ByteArray>,
        cleartextTrafficPermitted: Boolean = false,
        trustUserCertificates: Boolean = true,
        customConfig: Boolean = false,
    ): ByteArray {
        val ref = UniversalManifest.networkSecurityConfigReference(manifest)
        val tableBytes = try {
            zip.getEntry(ResourceTableRenamer.ENTRY)?.let { zip.getInputStream(it).use { s -> s.readBytes() } }
        } catch (_: Throwable) { null }
        val table = try {
            tableBytes?.let { bytes ->
                TableBlock().also { it.readBytes(ByteArrayInputStream(bytes)) }
            }
        } catch (_: Throwable) { null }

        val resolvedName = ref?.name?.takeIf { it.isNotBlank() }
            ?: ref?.resourceId?.let { id -> resolveXmlName(table, id) }
        val name = resolvedName ?: DEFAULT_NSC_NAME
        val created = ref == null

        val candidateRegex = Regex("""res/xml(?:-[^/]+)?/${Regex.escape(name)}\.xml""")
        val candidates = zip.entries().toList().map { it.name }.filter { candidateRegex.matches(it) }
        if (candidates.isEmpty()) {
            replacements["res/xml/$name.xml"] = when {
                customConfig -> customNetworkSecurityConfig()
                else -> defaultNetworkSecurityConfig(cleartextTrafficPermitted, trustUserCertificates)
            }
        } else {
            for (path in candidates) {
                val entry = zip.getEntry(path) ?: continue
                replacements[path] = if (customConfig) {
                    // Replaced, not merged: no domain-config, pin-set or debug-overrides
                    // from the original survives into the clone.
                    customNetworkSecurityConfig()
                } else try {
                    val doc = ResXmlDocument()
                    doc.readBytes(ByteArrayInputStream(zip.getInputStream(entry).use { it.readBytes() }))
                    if (trustUserCertificates) applyUserCaTrust(doc)
                    if (cleartextTrafficPermitted) applyCleartextTraffic(doc)
                    doc.refreshFull()
                    doc.bytes
                } catch (_: Throwable) {
                    defaultNetworkSecurityConfig(cleartextTrafficPermitted, trustUserCertificates)
                }
            }
        }

        var updatedManifest = manifest
        if (created) {
            var resourceId: Int? = null
            if (table != null) {
                try {
                    val pkg = table.iterator().asSequence().firstOrNull()
                    if (pkg != null) {
                        val resEntry = pkg.getOrCreate("xml", name, null as String?)
                        resEntry.setValueAsString("res/xml/$name.xml")
                        table.refreshFull()
                        resourceId = resEntry.resourceId
                        replacements[ResourceTableRenamer.ENTRY] = table.getBytes()
                    }
                } catch (_: Throwable) { resourceId = null }
            }
            updatedManifest = UniversalManifest.setNetworkSecurityConfig(manifest, resourceId)
        }
        return updatedManifest
    }

    private fun resolveXmlName(table: TableBlock?, resourceId: Int): String? {
        if (table == null) return null
        return try {
            val resource = table.getResource(resourceId) ?: return null
            val path = resource.iterator().asSequence().mapNotNull { it?.resValue?.valueAsString }.firstOrNull()
                ?: return null
            val base = path.substringAfterLast('/').removeSuffix(".xml")
            base.takeIf { it.isNotBlank() }
        } catch (_: Throwable) { null }
    }

    /**
     * The custom network security config, exactly as the patch defines it:
     *
     * ```xml
     * <network-security-config>
     *     <base-config cleartextTrafficPermitted="true">
     *         <trust-anchors>
     *             <certificates src="user" />
     *             <certificates src="system" />
     *         </trust-anchors>
     *     </base-config>
     * </network-security-config>
     * ```
     */
    fun customNetworkSecurityConfig(): ByteArray {
        val doc = ResXmlDocument()
        val root = doc.newElement("network-security-config")
        val base = root.newElement("base-config")
        setBooleanAttribute(base, "cleartextTrafficPermitted", true)
        val anchors = base.newElement("trust-anchors")
        addCertificate(anchors, "user")
        addCertificate(anchors, "system")
        doc.refreshFull()
        return doc.bytes
    }

    fun defaultNetworkSecurityConfig(
        cleartextTrafficPermitted: Boolean = false,
        trustUserCertificates: Boolean = true,
    ): ByteArray {
        val doc = ResXmlDocument()
        val root = doc.newElement("network-security-config")
        val base = root.newElement("base-config")
        if (cleartextTrafficPermitted) {
            setBooleanAttribute(base, "cleartextTrafficPermitted", true)
        }
        ensureTrustAnchors(base, trustUserCertificates)
        if (trustUserCertificates) {
            val debug = root.newElement("debug-overrides")
            ensureTrustAnchors(debug, true)
        }
        doc.refreshFull()
        return doc.bytes
    }

    private fun applyUserCaTrust(doc: ResXmlDocument) {
        val root = doc.documentElement ?: return
        val tags = setOf("base-config", "domain-config", "debug-overrides")
        val sections = root.recursiveElements().asSequence().filter { it.name in tags }.toList()
        if (sections.isEmpty()) {
            val base = root.newElement("base-config")
            ensureTrustAnchors(base, true)
        } else {
            sections.forEach { ensureTrustAnchors(it, true) }
        }
        doc.refreshFull()
    }

    private fun applyCleartextTraffic(doc: ResXmlDocument) {
        val root = doc.documentElement ?: return
        // A domain-config with cleartext off would keep blocking its domains even with the
        // base-config permitting it, so every section that can carry the attribute gets it.
        val sections = root.recursiveElements().asSequence()
            .filter { it.name == "base-config" || it.name == "domain-config" }.toList()
        if (sections.isEmpty()) {
            val base = root.newElement("base-config")
            setBooleanAttribute(base, "cleartextTrafficPermitted", true)
        } else {
            sections.forEach { setBooleanAttribute(it, "cleartextTrafficPermitted", true) }
        }
        doc.refreshFull()
    }

    private fun ensureTrustAnchors(section: ResXmlElement, trustUserCertificates: Boolean) {
        val anchors = section.listElements("trust-anchors").firstOrNull()
            ?: section.newElement("trust-anchors")
        ensureCertificate(anchors, "system", overridePins = false)
        if (trustUserCertificates) ensureCertificate(anchors, "user", overridePins = true)
    }

    private fun ensureCertificate(anchors: ResXmlElement, source: String, overridePins: Boolean) {
        val matching = anchors.listElements("certificates")
            .filter { it.searchAttributeByName("src")?.valueAsString == source }
        if (matching.isEmpty()) {
            addCertificate(anchors, source, overridePins)
        } else if (overridePins) {
            matching.forEach { setBooleanAttribute(it, "overridePins", true) }
        }
    }

    private fun addCertificate(anchors: ResXmlElement, source: String, overridePins: Boolean = false) {
        val cert = anchors.newElement("certificates")
        cert.getOrCreateAttribute(null, null, "src", 0).setValueAsString(source)
        if (overridePins) setBooleanAttribute(cert, "overridePins", true)
    }

    /**
     * Sets a boolean attribute the way aapt compiles it. The platform's network security
     * parser reads these with `getAttributeBooleanValue`, which ignores a string-typed
     * "true" and falls back to the default, so the typed value is what makes the patch take.
     */
    private fun setBooleanAttribute(element: ResXmlElement, name: String, value: Boolean) {
        val attr = element.getOrCreateAttribute(null, null, name, 0)
        attr.setType(ValueType.BOOLEAN.getByte())
        attr.setData(if (value) -1 else 0)
    }
}

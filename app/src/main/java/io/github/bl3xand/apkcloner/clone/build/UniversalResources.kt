package io.github.bl3xand.apkcloner.clone.build

import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.chunk.xml.ResXmlElement
import java.io.ByteArrayInputStream
import java.util.zip.ZipFile

/** Resource-side work of the universal patches (currently the network security config). */
object UniversalResources {
    private const val DEFAULT_NSC_NAME = "network_security_config"

    /**
     * Applies `overrideCertificatePinning`: edits existing res/xml-.../name.xml files (or creates
     * the default config), links it from the manifest and adds the resource-table entry when a
     * config had to be created. Mutates [replacements] with any replaced/added entries and
     * returns the possibly-updated manifest bytes.
     *
     * [cleartextTrafficPermitted] allows cleartext HTTP traffic for the clone, needed by apps
     * that still talk to plain-HTTP backends.
     */
    fun prepareNetworkSecurityConfig(
        zip: ZipFile,
        manifest: ByteArray,
        replacements: MutableMap<String, ByteArray>,
        cleartextTrafficPermitted: Boolean = false,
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
            replacements["res/xml/$name.xml"] = defaultNetworkSecurityConfig()
        } else {
            for (path in candidates) {
                val entry = zip.getEntry(path) ?: continue
                val edited = try {
                    val doc = ResXmlDocument()
                    doc.readBytes(ByteArrayInputStream(zip.getInputStream(entry).use { it.readBytes() }))
                    applyUserCaTrust(doc)
                    doc.refreshFull()
                    doc.bytes
                } catch (_: Throwable) {
                    defaultNetworkSecurityConfig()
                }
                replacements[path] = edited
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

    fun defaultNetworkSecurityConfig(cleartextTrafficPermitted: Boolean = false): ByteArray {
        val doc = ResXmlDocument()
        val root = doc.newElement("network-security-config")
        val base = root.newElement("base-config")
        if (cleartextTrafficPermitted) {
            base.getOrCreateAttribute(null, null, "cleartextTrafficPermitted", 0).setValueAsString("true")
        }
        ensureTrustAnchors(base)
        val debug = root.newElement("debug-overrides")
        ensureTrustAnchors(debug)
        doc.refreshFull()
        return doc.bytes
    }

    private fun addTrustSection(root: ResXmlElement, tag: String): ResXmlElement {
        val section = root.newElement(tag)
        ensureTrustAnchors(section)
        return section
    }

    private fun applyUserCaTrust(doc: ResXmlDocument) {
        val root = doc.documentElement ?: return
        val tags = setOf("base-config", "domain-config", "debug-overrides")
        val sections = root.recursiveElements().asSequence().filter { it.name in tags }.toList()
        if (sections.isEmpty()) {
            val base = root.newElement("base-config")
            ensureTrustAnchors(base)
        } else {
            sections.forEach { ensureTrustAnchors(it) }
        }
        doc.refreshFull()
    }

    private fun ensureTrustAnchors(section: ResXmlElement) {
        val anchors = section.listElements("trust-anchors").firstOrNull()
            ?: section.newElement("trust-anchors")
        ensureCertificate(anchors, "system")
        ensureCertificate(anchors, "user")
    }

    private fun ensureCertificate(anchors: ResXmlElement, source: String) {
        val certs = anchors.listElements("certificates")
        val matching = certs.filter { it.searchAttributeByName("src")?.valueAsString == source }
        if (matching.isEmpty()) {
            val cert = anchors.newElement("certificates")
            cert.getOrCreateAttribute(null, null, "src", 0).setValueAsString(source)
            if (source == "user") {
                cert.getOrCreateAttribute(null, null, "overridePins", 0).setValueAsString("true")
            }
        } else if (source == "user") {
            for (cert in matching) {
                val attr = cert.searchAttributeByName("overridePins")
                if (attr == null) {
                    cert.getOrCreateAttribute(null, null, "overridePins", 0).setValueAsString("true")
                } else if (attr.valueAsString != "true") {
                    attr.setValueAsString("true")
                }
            }
        }
    }
}

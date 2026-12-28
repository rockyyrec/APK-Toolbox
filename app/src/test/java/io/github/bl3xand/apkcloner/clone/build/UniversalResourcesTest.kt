package io.github.bl3xand.apkcloner.clone.build

import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.value.ValueType
import java.io.ByteArrayInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The network security configs the clone patches write into a clone. */
class UniversalResourcesTest {

    private fun parse(bytes: ByteArray): ResXmlDocument =
        ResXmlDocument().also { it.readBytes(ByteArrayInputStream(bytes)) }

    @Test
    fun `custom config is exactly cleartext plus user and system anchors`() {
        val root = parse(UniversalResources.customNetworkSecurityConfig()).documentElement
        assertNotNull(root)
        assertEquals("network-security-config", root!!.name)

        val sections = root.listElements("base-config")
        assertEquals(1, sections.size)
        assertTrue(root.listElements("domain-config").isEmpty())
        assertTrue(root.listElements("debug-overrides").isEmpty())

        val base = sections.single()
        val cleartext = base.searchAttributeByName("cleartextTrafficPermitted")
        assertNotNull(cleartext)
        // Typed boolean, as aapt compiles it: the platform parser ignores a string "true".
        assertEquals(ValueType.BOOLEAN, cleartext!!.valueType)
        assertTrue(cleartext.data != 0)

        val anchors = base.listElements("trust-anchors").single()
        val certificates = anchors.listElements("certificates")
        assertEquals(
            listOf("user", "system"),
            certificates.map { it.searchAttributeByName("src")?.valueAsString },
        )
        certificates.forEach { assertNull(it.searchAttributeByName("overridePins")) }
    }

    @Test
    fun `cleartext-only default config does not trust user certificates`() {
        val root = parse(
            UniversalResources.defaultNetworkSecurityConfig(
                cleartextTrafficPermitted = true,
                trustUserCertificates = false,
            ),
        ).documentElement!!
        val base = root.listElements("base-config").single()
        val cleartext = base.searchAttributeByName("cleartextTrafficPermitted")!!
        assertEquals(ValueType.BOOLEAN, cleartext.valueType)
        assertTrue(cleartext.data != 0)
        val sources = base.listElements("trust-anchors").single()
            .listElements("certificates")
            .map { it.searchAttributeByName("src")?.valueAsString }
        assertEquals(listOf("system"), sources)
        assertTrue(root.listElements("debug-overrides").isEmpty())
    }
}

package io.github.bl3xand.apkcloner.clone.build

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The fixtures are throwaway keystores (alias "testkey", password "test-password") holding the
 * same self-signed RSA key: one in the legacy JKS format Android cannot open, one PKCS#12 with
 * the PBES2/AES-256 bags current keytool and OpenSSL write. They are named .bin so the
 * repository's *.jks ignore rule does not swallow them.
 */
class KeystoreImportTest {

    private fun fixture(name: String): ByteArray =
        javaClass.getResourceAsStream("/keystore/$name")!!.readBytes()

    private fun check(imported: KeystoreImport.ImportedKey) {
        assertEquals("testkey", imported.alias)
        assertEquals("RSA", imported.privateKey.algorithm)
        assertTrue(imported.certificate.subjectX500Principal.name.contains("APK Toolbox Test"))
    }

    @Test
    fun jksKeystoreImports() {
        check(KeystoreImport.parse(fixture("test-jks.bin"), PASSWORD, ""))
        check(KeystoreImport.parseJks(fixture("test-jks.bin"), PASSWORD, "TESTKEY"))
    }

    @Test
    fun pbes2Pkcs12KeystoreImports() {
        check(KeystoreImport.parse(fixture("test-pbes2.bin"), PASSWORD, ""))
        // Directly, so the platform provider cannot mask a broken fallback parser.
        check(KeystoreImport.parsePkcs12(fixture("test-pbes2.bin"), PASSWORD, "TestKey"))
    }

    @Test
    fun wrongPasswordIsRefused() {
        assertThrows(Exception::class.java) {
            KeystoreImport.parseJks(fixture("test-jks.bin"), "wrong-password".toCharArray(), "")
        }
        assertThrows(Exception::class.java) {
            KeystoreImport.parsePkcs12(fixture("test-pbes2.bin"), "wrong-password".toCharArray(), "")
        }
    }

    @Test
    fun unknownAliasIsRefused() {
        assertThrows(Exception::class.java) {
            KeystoreImport.parse(fixture("test-jks.bin"), PASSWORD, "no-such-key")
        }
        assertThrows(Exception::class.java) {
            KeystoreImport.parsePkcs12(fixture("test-pbes2.bin"), PASSWORD, "no-such-key")
        }
    }

    private companion object {
        val PASSWORD = "test-password".toCharArray()
    }
}

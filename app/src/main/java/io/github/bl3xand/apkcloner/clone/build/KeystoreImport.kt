package io.github.bl3xand.apkcloner.clone.build

import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Reads a signing key out of a keystore file the user picked.
 *
 * The platform [KeyStore] alone is not enough for the files people actually have: Android has
 * no JKS provider at all, so a legacy `.jks` cannot be opened, and its PKCS#12 provider cannot
 * decrypt the PBES2/AES-256 bags that current keytool and OpenSSL write (which is also what is
 * inside most modern `.jks` files), so the import failed even with the right password. JKS and
 * PKCS#12 are therefore parsed here as well; the platform is still tried first for PKCS#12/BKS.
 */
internal object KeystoreImport {

    class ImportedKey(val alias: String?, val privateKey: PrivateKey, val certificate: X509Certificate)

    fun parse(bytes: ByteArray, password: CharArray, alias: String): ImportedKey {
        if (bytes.size >= 4 && bytes.copyOfRange(0, 4).contentEquals(JKS_MAGIC)) {
            return parseJks(bytes, password, alias)
        }
        if (bytes.size >= 4 && bytes.copyOfRange(0, 4).contentEquals(JCEKS_MAGIC)) {
            error("JCEKS keystores are not supported; convert the file to PKCS12 or JKS first")
        }
        val looksLikeDer = bytes.isNotEmpty() && bytes[0] == 0x30.toByte()
        var failure: Exception? = null
        for (type in if (looksLikeDer) listOf("PKCS12") else listOf("BKS", "PKCS12")) {
            try {
                return parseWithPlatform(bytes, password, alias, type)
            } catch (e: Exception) {
                failure = e
            }
        }
        if (looksLikeDer) {
            // The platform PKCS#12 provider rejects PBES2-encrypted bags; parse them ourselves.
            try {
                return parsePkcs12(bytes, password, alias)
            } catch (e: Exception) {
                failure = e
            }
        }
        throw failure ?: IllegalStateException("Unsupported keystore")
    }

    private fun parseWithPlatform(bytes: ByteArray, password: CharArray, alias: String, type: String): ImportedKey {
        val keystore = KeyStore.getInstance(type).apply { load(ByteArrayInputStream(bytes), password) }
        val aliases = keystore.aliases().toList().filter(keystore::isKeyEntry)
        val entryAlias = pickAlias(aliases, alias)
        val key = keystore.getKey(entryAlias, password) as? PrivateKey
            ?: error("No private key under \"$entryAlias\"")
        val certificate = keystore.getCertificate(entryAlias) as? X509Certificate
            ?: error("No certificate under \"$entryAlias\"")
        return ImportedKey(entryAlias, key, certificate)
    }

    /** The requested alias, matched case-insensitively, or the first entry when none was given. */
    private fun pickAlias(aliases: List<String>, alias: String): String {
        if (aliases.isEmpty()) error("The keystore has no key entries")
        if (alias.isBlank()) return aliases.first()
        return aliases.firstOrNull { it.equals(alias, ignoreCase = true) }
            ?: error("No key entry under \"$alias\" (entries: ${aliases.joinToString()})")
    }

    fun privateKeyFromPkcs8(encoded: ByteArray): PrivateKey {
        val algorithm = runCatching {
            val info = Der.parse(encoded).children()
            info[1].children()[0].oid()
        }.getOrNull()
        val factory = when (algorithm) {
            "1.2.840.113549.1.1.1" -> "RSA"
            "1.2.840.10045.2.1" -> "EC"
            "1.2.840.10040.4.1" -> "DSA"
            "1.3.101.112" -> "Ed25519"
            else -> null
        }
        if (factory != null) {
            return KeyFactory.getInstance(factory).generatePrivate(PKCS8EncodedKeySpec(encoded))
        }
        var failure: Exception? = null
        for (name in listOf("RSA", "EC", "DSA")) {
            try {
                return KeyFactory.getInstance(name).generatePrivate(PKCS8EncodedKeySpec(encoded))
            } catch (e: Exception) {
                failure = e
            }
        }
        throw failure ?: IllegalStateException("Unsupported private key")
    }

    private fun certificateFrom(bytes: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate

    // ---- JKS (the legacy Sun format, magic FE ED FE ED) ----

    internal fun parseJks(bytes: ByteArray, password: CharArray, alias: String): ImportedKey {
        if (bytes.size < 20) error("Not a JKS keystore")
        val passwordBytes = passwordToUtf16(password)
        val body = bytes.copyOfRange(0, bytes.size - 20)
        val expectedDigest = bytes.copyOfRange(bytes.size - 20, bytes.size)
        val digest = MessageDigest.getInstance("SHA-1").run {
            update(passwordBytes)
            update("Mighty Aphrodite".toByteArray(Charsets.UTF_8))
            digest(body)
        }
        if (!MessageDigest.isEqual(digest, expectedDigest)) {
            error("Wrong keystore password (JKS integrity check failed)")
        }
        data class Entry(val alias: String, val protectedKey: ByteArray, val chain: List<ByteArray>)
        val entries = mutableListOf<Entry>()
        DataInputStream(ByteArrayInputStream(body)).use { input ->
            require(input.readInt() == JKS_MAGIC_INT) { "Not a JKS keystore" }
            val version = input.readInt()
            require(version == 1 || version == 2) { "Unsupported JKS version $version" }
            repeat(input.readInt()) {
                val tag = input.readInt()
                val entryAlias = input.readUTF()
                input.readLong() // timestamp
                when (tag) {
                    1 -> {
                        val protectedKey = ByteArray(input.readInt()).also(input::readFully)
                        val chain = List(input.readInt()) {
                            if (version == 2) input.readUTF() // certificate type
                            ByteArray(input.readInt()).also(input::readFully)
                        }
                        entries += Entry(entryAlias, protectedKey, chain)
                    }
                    2 -> {
                        if (version == 2) input.readUTF()
                        input.skipBytes(input.readInt())
                    }
                    else -> error("Unsupported JKS entry type $tag")
                }
            }
        }
        val entryAlias = pickAlias(entries.map { it.alias }, alias)
        val entry = entries.first { it.alias == entryAlias }
        val plainKey = unprotectJksKey(entry.protectedKey, passwordBytes)
        val certificate = entry.chain.firstOrNull()?.let(::certificateFrom)
            ?: error("No certificate under \"$entryAlias\"")
        return ImportedKey(entryAlias, privateKeyFromPkcs8(plainKey), certificate)
    }

    /** Sun's key protection: a SHA-1 keystream XORed over the PKCS#8 key, with a SHA-1 check. */
    private fun unprotectJksKey(protectedKey: ByteArray, passwordBytes: ByteArray): ByteArray {
        val info = Der.parse(protectedKey).children()
        val algorithm = info[0].children()[0].oid()
        require(algorithm == "1.3.6.1.4.1.42.2.17.1.1") { "Unsupported JKS key protection $algorithm" }
        val data = info[1].content
        require(data.size > 40) { "JKS protected key is too short" }
        val salt = data.copyOfRange(0, 20)
        val encrypted = data.copyOfRange(20, data.size - 20)
        val check = data.copyOfRange(data.size - 20, data.size)
        val plain = ByteArray(encrypted.size)
        var block = salt
        var offset = 0
        while (offset < encrypted.size) {
            block = MessageDigest.getInstance("SHA-1").run {
                update(passwordBytes)
                digest(block)
            }
            val count = minOf(block.size, encrypted.size - offset)
            for (i in 0 until count) {
                plain[offset + i] = (encrypted[offset + i].toInt() xor block[i].toInt()).toByte()
            }
            offset += count
        }
        val actualCheck = MessageDigest.getInstance("SHA-1").run {
            update(passwordBytes)
            digest(plain)
        }
        if (!MessageDigest.isEqual(actualCheck, check)) {
            error("Wrong key password (if it differs from the keystore password, use the key password)")
        }
        return plain
    }

    private fun passwordToUtf16(password: CharArray): ByteArray {
        val out = ByteArray(password.size * 2)
        password.forEachIndexed { index, char ->
            out[index * 2] = (char.code shr 8).toByte()
            out[index * 2 + 1] = char.code.toByte()
        }
        return out
    }

    // ---- PKCS#12 (RFC 7292), including PBES2 bags the platform provider cannot decrypt ----

    private class Bag(
        val alias: String?,
        val localKeyId: ByteArray?,
        val keyBytes: ByteArray?,
        val certificateBytes: ByteArray?,
    )

    internal fun parsePkcs12(bytes: ByteArray, password: CharArray, alias: String): ImportedKey {
        val pfx = Der.parse(bytes).children()
        require(pfx.size >= 2 && pfx[0].integer() == 3) { "Not a PKCS#12 keystore" }
        val authSafe = pfx[1].children()
        require(authSafe[0].oid() == OID_DATA) { "Unsupported PKCS#12 content ${authSafe[0].oid()}" }
        val authSafeBytes = authSafe[1].children()[0].content
        if (pfx.size > 2) verifyPkcs12Mac(pfx[2], authSafeBytes, password)

        val bags = mutableListOf<Bag>()
        for (contentInfo in Der.parse(authSafeBytes).children()) {
            collectBags(contentInfo, password, bags)
        }
        val keyBags = bags.filter { it.keyBytes != null }
        if (keyBags.isEmpty()) error("The keystore has no key entries")
        val keyBag = if (alias.isBlank()) {
            keyBags.first()
        } else {
            keyBags.firstOrNull { it.alias.equals(alias, ignoreCase = true) }
                ?: error(
                    "No key entry under \"$alias\" (entries: " +
                        keyBags.mapNotNull { it.alias }.joinToString() + ")",
                )
        }
        val certBags = bags.filter { it.certificateBytes != null }
        val certBag = certBags.firstOrNull {
            keyBag.localKeyId != null && it.localKeyId?.contentEquals(keyBag.localKeyId) == true
        } ?: certBags.firstOrNull {
            keyBag.alias != null && it.alias.equals(keyBag.alias, ignoreCase = true)
        } ?: certBags.firstOrNull()
        ?: error("No certificate for the imported key")
        return ImportedKey(
            keyBag.alias,
            privateKeyFromPkcs8(keyBag.keyBytes!!),
            certificateFrom(certBag.certificateBytes!!),
        )
    }

    private fun collectBags(contentInfo: Der, password: CharArray, bags: MutableList<Bag>) {
        val parts = contentInfo.children()
        when (parts[0].oid()) {
            OID_DATA -> {
                val safeContents = Der.parse(parts[1].children()[0].content)
                for (bag in safeContents.children()) collectBag(bag, password, bags)
            }
            OID_ENCRYPTED_DATA -> {
                val encryptedData = parts[1].children()[0].children()
                val encryptedContentInfo = encryptedData[1].children()
                require(encryptedContentInfo[0].oid() == OID_DATA) { "Unsupported encrypted content" }
                val encrypted = encryptedContentInfo.getOrNull(2)?.content ?: ByteArray(0)
                val plain = decrypt(encryptedContentInfo[1], encrypted, password)
                for (bag in Der.parse(plain).children()) collectBag(bag, password, bags)
            }
            else -> error("Unsupported PKCS#12 content ${parts[0].oid()}")
        }
    }

    private fun collectBag(bag: Der, password: CharArray, bags: MutableList<Bag>) {
        val parts = bag.children()
        val value = parts[1].children()[0]
        var alias: String? = null
        var localKeyId: ByteArray? = null
        if (parts.size > 2) {
            for (attribute in parts[2].children()) {
                val attributeParts = attribute.children()
                val values = attributeParts[1].children()
                when (attributeParts[0].oid()) {
                    OID_FRIENDLY_NAME -> alias = values.firstOrNull()?.bmpString()
                    OID_LOCAL_KEY_ID -> localKeyId = values.firstOrNull()?.content
                }
            }
        }
        when (parts[0].oid()) {
            OID_KEY_BAG -> bags += Bag(alias, localKeyId, value.raw, null)
            OID_SHROUDED_KEY_BAG -> {
                val encryptedInfo = value.children()
                val plain = decrypt(encryptedInfo[0], encryptedInfo[1].content, password)
                bags += Bag(alias, localKeyId, plain, null)
            }
            OID_CERT_BAG -> {
                val certParts = value.children()
                if (certParts[0].oid() == OID_X509_CERT) {
                    bags += Bag(alias, localKeyId, null, certParts[1].children()[0].content)
                }
            }
            // Secret bags, CRL bags and safe-contents bags hold nothing we can sign with.
        }
    }

    private fun verifyPkcs12Mac(macData: Der, authSafeBytes: ByteArray, password: CharArray) {
        val parts = macData.children()
        val digestInfo = parts[0].children()
        val hash = when (val oid = digestInfo[0].children()[0].oid()) {
            "1.3.14.3.2.26" -> "SHA-1"
            "2.16.840.1.101.3.4.2.4" -> "SHA-224"
            "2.16.840.1.101.3.4.2.1" -> "SHA-256"
            "2.16.840.1.101.3.4.2.2" -> "SHA-384"
            "2.16.840.1.101.3.4.2.3" -> "SHA-512"
            "1.2.840.113549.2.5" -> "MD5"
            else -> error("Unsupported PKCS#12 MAC algorithm $oid")
        }
        val expected = digestInfo[1].content
        val salt = parts[1].content
        val iterations = if (parts.size > 2) parts[2].integer() else 1
        val hashLength = MessageDigest.getInstance(hash).digestLength
        val key = pkcs12Kdf(3, hash, salt, iterations, hashLength, password)
        val actual = Mac.getInstance("Hmac${hash.replace("-", "")}").run {
            init(SecretKeySpec(key, "Hmac${hash.replace("-", "")}"))
            doFinal(authSafeBytes)
        }
        if (!MessageDigest.isEqual(actual, expected)) {
            error("Wrong keystore password (PKCS#12 MAC check failed)")
        }
    }

    /** Decrypts one encrypted bag/content with the algorithm its AlgorithmIdentifier names. */
    private fun decrypt(algorithm: Der, encrypted: ByteArray, password: CharArray): ByteArray {
        val parts = algorithm.children()
        val oid = parts[0].oid()
        val parameters = parts.getOrNull(1)
        return try {
            when (oid) {
                OID_PBES2 -> decryptPbes2(parameters!!, encrypted, password)
                in LEGACY_PBE -> decryptLegacyPbe(oid, parameters!!, encrypted, password)
                OID_PBE_MD5_DES, OID_PBE_SHA1_DES, OID_PBE_SHA1_RC2_64 -> {
                    val hash = if (oid == OID_PBE_MD5_DES) "MD5" else "SHA-1"
                    val params = parameters!!.children()
                    val derived = pbkdf1(hash, password, params[0].content, params[1].integer(), 16)
                    val cipherName = if (oid == OID_PBE_SHA1_RC2_64) "RC2" else "DES"
                    cipherDecrypt(cipherName, derived.copyOfRange(0, 8), derived.copyOfRange(8, 16), encrypted)
                }
                else -> error("Unsupported keystore encryption algorithm $oid")
            }
        } catch (e: Exception) {
            if (e is IllegalStateException && e.message?.startsWith("Unsupported") == true) throw e
            throw IllegalStateException(
                "Could not decrypt the keystore (wrong password, or unsupported encryption): ${e.message}",
                e,
            )
        }
    }

    private fun decryptPbes2(parameters: Der, encrypted: ByteArray, password: CharArray): ByteArray {
        val parts = parameters.children()
        val kdf = parts[0].children()
        require(kdf[0].oid() == OID_PBKDF2) { "Unsupported PBES2 key derivation ${kdf[0].oid()}" }
        val kdfParams = kdf[1].children()
        val salt = kdfParams[0].content
        val iterations = kdfParams[1].integer()
        var keyLength: Int? = null
        var prf = "HmacSHA1"
        for (extra in kdfParams.drop(2)) {
            if (extra.tag == 0x02) {
                keyLength = extra.integer()
            } else {
                prf = when (val oid = extra.children()[0].oid()) {
                    "1.2.840.113549.2.7" -> "HmacSHA1"
                    "1.2.840.113549.2.8" -> "HmacSHA224"
                    "1.2.840.113549.2.9" -> "HmacSHA256"
                    "1.2.840.113549.2.10" -> "HmacSHA384"
                    "1.2.840.113549.2.11" -> "HmacSHA512"
                    else -> error("Unsupported PBKDF2 PRF $oid")
                }
            }
        }
        val scheme = parts[1].children()
        val (cipherName, defaultKeyLength) = when (val oid = scheme[0].oid()) {
            "2.16.840.1.101.3.4.1.2" -> "AES" to 16
            "2.16.840.1.101.3.4.1.22" -> "AES" to 24
            "2.16.840.1.101.3.4.1.42" -> "AES" to 32
            "1.2.840.113549.3.7" -> "DESede" to 24
            "1.3.14.3.2.7" -> "DES" to 8
            "1.2.840.113549.3.2" -> "RC2" to 16
            else -> error("Unsupported PBES2 cipher $oid")
        }
        val iv = if (cipherName == "RC2") {
            scheme[1].children().last().content
        } else {
            scheme[1].content
        }
        val key = pbkdf2(prf, String(password).toByteArray(Charsets.UTF_8), salt, iterations, keyLength ?: defaultKeyLength)
        return cipherDecrypt(cipherName, key, iv, encrypted)
    }

    private fun decryptLegacyPbe(oid: String, parameters: Der, encrypted: ByteArray, password: CharArray): ByteArray {
        val (cipherName, keyLength, ivLength) = LEGACY_PBE.getValue(oid)
        val params = parameters.children()
        val salt = params[0].content
        val iterations = params[1].integer()
        val key = pkcs12Kdf(1, "SHA-1", salt, iterations, keyLength, password)
        val iv = if (ivLength > 0) pkcs12Kdf(2, "SHA-1", salt, iterations, ivLength, password) else ByteArray(0)
        if (cipherName == "RC4") return rc4(key, encrypted)
        val cipherKey = if (cipherName == "DESede" && key.size == 16) key + key.copyOfRange(0, 8) else key
        return cipherDecrypt(cipherName, cipherKey, iv, encrypted)
    }

    private fun cipherDecrypt(name: String, key: ByteArray, iv: ByteArray, encrypted: ByteArray): ByteArray {
        val cipher = try {
            Cipher.getInstance("$name/CBC/PKCS5Padding")
        } catch (e: Exception) {
            error("Unsupported keystore cipher $name")
        }
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, name), IvParameterSpec(iv))
        return cipher.doFinal(encrypted)
    }

    private fun rc4(key: ByteArray, data: ByteArray): ByteArray {
        val state = IntArray(256) { it }
        var j = 0
        for (i in 0 until 256) {
            j = (j + state[i] + key[i % key.size].toInt().and(0xFF)) and 0xFF
            val tmp = state[i]; state[i] = state[j]; state[j] = tmp
        }
        val out = ByteArray(data.size)
        var a = 0
        var b = 0
        for (index in data.indices) {
            a = (a + 1) and 0xFF
            b = (b + state[a]) and 0xFF
            val tmp = state[a]; state[a] = state[b]; state[b] = tmp
            out[index] = (data[index].toInt() xor state[(state[a] + state[b]) and 0xFF]).toByte()
        }
        return out
    }

    private fun pbkdf2(prf: String, password: ByteArray, salt: ByteArray, iterations: Int, length: Int): ByteArray {
        val mac = Mac.getInstance(prf)
        mac.init(SecretKeySpec(password, prf))
        val out = ByteArray(length)
        var offset = 0
        var block = 1
        while (offset < length) {
            mac.update(salt)
            var u = mac.doFinal(
                byteArrayOf(
                    (block ushr 24).toByte(), (block ushr 16).toByte(),
                    (block ushr 8).toByte(), block.toByte(),
                ),
            )
            val t = u.copyOf()
            repeat(iterations - 1) {
                u = mac.doFinal(u)
                for (i in t.indices) t[i] = (t[i].toInt() xor u[i].toInt()).toByte()
            }
            val count = minOf(t.size, length - offset)
            t.copyInto(out, offset, 0, count)
            offset += count
            block++
        }
        return out
    }

    private fun pbkdf1(hash: String, password: CharArray, salt: ByteArray, iterations: Int, length: Int): ByteArray {
        var derived = MessageDigest.getInstance(hash).run {
            update(ByteArray(password.size) { password[it].code.toByte() })
            digest(salt)
        }
        repeat(iterations - 1) { derived = MessageDigest.getInstance(hash).digest(derived) }
        return derived.copyOf(length)
    }

    /** The PKCS#12 key derivation of RFC 7292 appendix B. */
    private fun pkcs12Kdf(
        id: Int,
        hash: String,
        salt: ByteArray,
        iterations: Int,
        length: Int,
        password: CharArray,
    ): ByteArray {
        val digest = MessageDigest.getInstance(hash)
        val hashLength = digest.digestLength
        val blockSize = when (hash) {
            "SHA-384", "SHA-512" -> 128
            else -> 64
        }
        fun repeatToBlock(data: ByteArray): ByteArray {
            if (data.isEmpty()) return ByteArray(0)
            val size = ((data.size + blockSize - 1) / blockSize) * blockSize
            return ByteArray(size) { data[it % data.size] }
        }
        val diversifier = ByteArray(blockSize) { id.toByte() }
        val passwordBytes = if (password.isEmpty()) {
            ByteArray(0)
        } else {
            passwordToUtf16(password) + byteArrayOf(0, 0)
        }
        val material = repeatToBlock(salt) + repeatToBlock(passwordBytes)
        val out = ByteArray(length)
        var offset = 0
        while (offset < length) {
            var a = digest.run {
                update(diversifier)
                digest(material)
            }
            repeat(iterations - 1) { a = digest.digest(a) }
            val count = minOf(hashLength, length - offset)
            a.copyInto(out, offset, 0, count)
            offset += count
            if (offset >= length) break
            val b = ByteArray(blockSize) { a[it % hashLength] }
            val bNumber = BigInteger(1, b)
            var index = 0
            while (index < material.size) {
                val block = BigInteger(1, material.copyOfRange(index, index + blockSize))
                val sum = block.add(bNumber).add(BigInteger.ONE)
                val sumBytes = sum.toByteArray()
                val target = material.copyOfRange(index, index + blockSize)
                // Keep only the low blockSize bytes of the sum.
                val source = if (sumBytes.size > blockSize) {
                    sumBytes.copyOfRange(sumBytes.size - blockSize, sumBytes.size)
                } else {
                    sumBytes
                }
                target.fill(0)
                source.copyInto(target, blockSize - source.size)
                target.copyInto(material, index)
                index += blockSize
            }
        }
        return out
    }

    /** A minimal DER reader: one tag/length/value, with children parsed on demand. */
    private class Der(val tag: Int, val content: ByteArray, val raw: ByteArray) {
        fun children(): List<Der> {
            val out = mutableListOf<Der>()
            var offset = 0
            while (offset < content.size) {
                val (node, next) = parseAt(content, offset)
                out += node
                offset = next
            }
            return out
        }

        fun oid(): String {
            require(tag == 0x06) { "Expected an OID" }
            val first = content[0].toInt().and(0xFF)
            val arcs = mutableListOf(first / 40, first % 40)
            var value = 0L
            for (index in 1 until content.size) {
                val byte = content[index].toInt().and(0xFF)
                value = (value shl 7) or (byte and 0x7F).toLong()
                if (byte and 0x80 == 0) {
                    arcs += value.toInt()
                    value = 0
                }
            }
            return arcs.joinToString(".")
        }

        fun integer(): Int = BigInteger(content).toInt()

        fun bmpString(): String = String(content, Charsets.UTF_16BE)

        companion object {
            fun parse(bytes: ByteArray): Der = parseAt(bytes, 0).first

            private fun parseAt(bytes: ByteArray, start: Int): Pair<Der, Int> {
                var offset = start
                require(offset < bytes.size) { "Truncated DER" }
                var tag = bytes[offset++].toInt().and(0xFF)
                if (tag and 0x1F == 0x1F) {
                    // Multi-byte tag; the value itself is never needed here.
                    while (bytes[offset++].toInt().and(0x80) != 0) Unit
                    tag = 0x1F
                }
                require(offset < bytes.size) { "Truncated DER" }
                val lengthByte = bytes[offset++].toInt().and(0xFF)
                val length = if (lengthByte and 0x80 == 0) {
                    lengthByte
                } else {
                    val count = lengthByte and 0x7F
                    require(count in 1..4) { "Unsupported DER length" }
                    var value = 0
                    repeat(count) { value = (value shl 8) or bytes[offset++].toInt().and(0xFF) }
                    value
                }
                require(offset + length <= bytes.size) { "Truncated DER" }
                val content = bytes.copyOfRange(offset, offset + length)
                return Der(tag, content, bytes.copyOfRange(start, offset + length)) to offset + length
            }
        }
    }

    private val JKS_MAGIC = byteArrayOf(0xFE.toByte(), 0xED.toByte(), 0xFE.toByte(), 0xED.toByte())
    private val JCEKS_MAGIC = byteArrayOf(0xCE.toByte(), 0xCE.toByte(), 0xCE.toByte(), 0xCE.toByte())
    private const val JKS_MAGIC_INT = -17957139 // 0xFEEDFEED as a signed int

    private const val OID_DATA = "1.2.840.113549.1.7.1"
    private const val OID_ENCRYPTED_DATA = "1.2.840.113549.1.7.6"
    private const val OID_KEY_BAG = "1.2.840.113549.1.12.10.1.1"
    private const val OID_SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2"
    private const val OID_CERT_BAG = "1.2.840.113549.1.12.10.1.3"
    private const val OID_X509_CERT = "1.2.840.113549.1.9.22.1"
    private const val OID_FRIENDLY_NAME = "1.2.840.113549.1.9.20"
    private const val OID_LOCAL_KEY_ID = "1.2.840.113549.1.9.21"
    private const val OID_PBES2 = "1.2.840.113549.1.5.13"
    private const val OID_PBKDF2 = "1.2.840.113549.1.5.12"
    private const val OID_PBE_MD5_DES = "1.2.840.113549.1.5.3"
    private const val OID_PBE_SHA1_DES = "1.2.840.113549.1.5.10"
    private const val OID_PBE_SHA1_RC2_64 = "1.2.840.113549.1.5.11"

    /** Legacy PKCS#12 PBE algorithms: cipher name, key length and IV length. */
    private val LEGACY_PBE = mapOf(
        "1.2.840.113549.1.12.1.1" to Triple("RC4", 16, 0),
        "1.2.840.113549.1.12.1.2" to Triple("RC4", 5, 0),
        "1.2.840.113549.1.12.1.3" to Triple("DESede", 24, 8),
        "1.2.840.113549.1.12.1.4" to Triple("DESede", 16, 8),
        "1.2.840.113549.1.12.1.5" to Triple("RC2", 16, 8),
        "1.2.840.113549.1.12.1.6" to Triple("RC2", 5, 8),
    )
}

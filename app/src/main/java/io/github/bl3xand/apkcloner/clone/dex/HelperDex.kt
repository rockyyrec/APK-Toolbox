package io.github.bl3xand.apkcloner.clone.dex

import android.content.Context
import io.github.bl3xand.apkcloner.log.AppLog
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.DexFile
import java.io.File

/**
 * The precompiled helper classes shipped with the app (`app/src/main/assets/helpers.dex`,
 * mirrored into java resources so desktop tests find it without an Android Context). They are
 * merged, after all rewriting, into the chosen helper dex of a clone that needs them.
 */
object HelperDex {
    private const val ASSET = "helpers.dex"

    @Volatile private var cachedBytes: ByteArray? = null
    @Volatile private var cachedClasses: List<ClassDef> = emptyList()

    fun load(context: Context? = null): ByteArray {
        cachedBytes?.let { return it }
        val bytes = try {
            context?.assets?.open(ASSET)?.use { it.readBytes() }
        } catch (_: Throwable) { null } ?: try {
            HelperDex::class.java.classLoader?.getResourceAsStream(ASSET)?.use { it.readBytes() }
        } catch (_: Throwable) { null } ?: ByteArray(0)
        cachedBytes = bytes
        return bytes
    }

    fun classes(context: Context? = null): List<ClassDef> {
        val bytes = load(context)
        if (bytes.isEmpty()) return emptyList()
        cachedClasses.let { if (it.isNotEmpty()) return it }
        return try {
            val file = File.createTempFile("helpers", ".dex")
            try {
                file.writeBytes(bytes)
                val dex: DexFile = DexFileFactory.loadDexFile(file, Opcodes.getDefault())
                val loaded = dex.classes.toList()
                cachedClasses = loaded
                loaded
            } finally {
                file.delete()
            }
        } catch (e: Throwable) {
            AppLog.warn("HelperDex: cannot read bundled helpers: ${e.message ?: e}")
            emptyList()
        }
    }

    /** Number of method definitions the bundled helpers bring, for helper-dex room checks. */
    fun methodCount(context: Context? = null): Int =
        classes(context).sumOf { it.methods.count() }

    /** Adds every helper class not already present to [classes]. */
    fun withHelpers(classes: List<ClassDef>, helpers: List<ClassDef>): List<ClassDef> {
        if (helpers.isEmpty()) return classes
        val types = classes.mapTo(HashSet()) { it.type }
        val extra = helpers.filter { types.add(it.type) }
        return if (extra.isEmpty()) classes else classes + extra
    }
}

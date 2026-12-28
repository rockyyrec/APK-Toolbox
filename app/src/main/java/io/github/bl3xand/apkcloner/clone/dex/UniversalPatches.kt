package io.github.bl3xand.apkcloner.clone.dex

import io.github.bl3xand.apkcloner.clone.PatchOptionKeys
import io.github.bl3xand.apkcloner.clone.UniversalPatchOptions
import io.github.bl3xand.apkcloner.log.AppLog
import org.jf.dexlib2.AccessFlags
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.DexFile
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.MethodImplementation
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.instruction.RegisterRangeInstruction
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction
import org.jf.dexlib2.iface.instruction.WideLiteralInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.iface.reference.TypeReference
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableDexFile
import org.jf.dexlib2.immutable.ImmutableExceptionHandler
import org.jf.dexlib2.immutable.ImmutableField
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.ImmutableMethodImplementation
import org.jf.dexlib2.immutable.ImmutableMethodParameter
import org.jf.dexlib2.immutable.ImmutableTryBlock
import org.jf.dexlib2.immutable.instruction.*
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference
import org.jf.dexlib2.writer.pool.DexPool
import java.io.File
import java.security.MessageDigest
import java.util.Random

/** Lustx / Morphe SIM preset labels mapped onto the internal pipe format. */
private val SIM_LABEL_PRESETS: Map<String, List<String>> = mapOf(
    "US - T-Mobile" to listOf("T-Mobile", "T-Mobile", "t-mobile", "T-Mobile", "tmobile", "T-Mobile", "310260", "310", "260", "us"),
    "US - AT&T" to listOf("AT&T", "AT&T", "att", "AT&T", "att", "AT&T", "310410", "310", "410", "us"),
    "US - Verizon" to listOf("Verizon", "Verizon", "verizon", "Verizon", "verizon", "Verizon", "310012", "310", "012", "us"),
    "UK - EE" to listOf("EE", "EE", "ee", "EE", "ee", "EE", "23430", "234", "30", "gb"),
    "UK - Vodafone" to listOf("Vodafone", "Vodafone", "vodafone", "Vodafone", "vodafone", "Vodafone", "23415", "234", "15", "gb"),
    "UK - O2" to listOf("O2", "O2", "o2", "O2", "o2", "O2", "23410", "234", "10", "gb"),
    "DE - Telekom" to listOf("Telekom", "Telekom", "telekom", "Telekom", "telekom", "Telekom", "26201", "262", "01", "de"),
    "DE - Vodafone" to listOf("Vodafone", "Vodafone", "vodafone", "Vodafone", "vodafone", "Vodafone", "26202", "262", "02", "de"),
    "FR - Orange" to listOf("Orange", "Orange", "orange", "Orange", "orange", "Orange", "20801", "208", "01", "fr"),
    "FR - SFR" to listOf("SFR", "SFR", "sfr", "SFR", "sfr", "SFR", "20810", "208", "10", "fr"),
    "ES - Movistar" to listOf("Movistar", "Movistar", "movistar", "Movistar", "movistar", "Movistar", "21407", "214", "07", "es"),
    "IT - TIM" to listOf("TIM", "TIM", "tim", "TIM", "tim", "TIM", "22201", "222", "01", "it"),
    "NL - KPN" to listOf("KPN", "KPN", "kpn", "KPN", "kpn", "KPN", "20408", "204", "08", "nl"),
    "CH - Swisscom" to listOf("Swisscom", "Swisscom", "swisscom", "Swisscom", "swisscom", "Swisscom", "22801", "228", "01", "ch"),
    "PL - Orange" to listOf("Orange", "Orange", "orange", "Orange", "orange", "Orange", "26003", "260", "03", "pl"),
    "TR - Turkcell" to listOf("Turkcell", "Turkcell", "turkcell", "Turkcell", "turkcell", "Turkcell", "28601", "286", "01", "tr"),
    "CA - Rogers" to listOf("Rogers", "Rogers", "rogers", "Rogers", "rogers", "Rogers", "302720", "302", "720", "ca"),
    "MX - Telcel" to listOf("Telcel", "Telcel", "telcel", "Telcel", "telcel", "Telcel", "334020", "334", "020", "mx"),
    "BR - Vivo" to listOf("Vivo", "Vivo", "vivo", "Vivo", "vivo", "Vivo", "72406", "724", "06", "br"),
    "IN - Jio" to listOf("Jio", "Jio", "jio", "Jio", "jio", "Jio", "405854", "405", "854", "in"),
    "IN - Airtel" to listOf("Airtel", "Airtel", "airtel", "Airtel", "airtel", "Airtel", "40410", "404", "10", "in"),
    "JP - docomo" to listOf("docomo", "docomo", "docomo", "docomo", "docomo", "docomo", "44010", "440", "10", "jp"),
    "KR - SK Telecom" to listOf("SK Telecom", "SK Telecom", "sktelecom", "SK Telecom", "sktelecom", "SK Telecom", "45005", "450", "05", "kr"),
    "AU - Telstra" to listOf("Telstra", "Telstra", "telstra", "Telstra", "telstra", "Telstra", "50501", "505", "01", "au"),
    "SG - StarHub" to listOf("StarHub", "StarHub", "starhub", "StarHub", "starhub", "StarHub", "52505", "525", "05", "sg"),
    "ID - Telkomsel" to listOf("Telkomsel", "Telkomsel", "telkomsel", "Telkomsel", "telkomsel", "Telkomsel", "51010", "510", "10", "id"),
    "TH - AIS" to listOf("AIS", "AIS", "ais", "AIS", "ais", "AIS", "52003", "520", "03", "th"),
    "PH - Globe" to listOf("Globe", "Globe", "globe", "Globe", "globe", "Globe", "51502", "515", "02", "ph"),
    "AE - etisalat" to listOf("etisalat", "etisalat", "etisalat", "etisalat", "etisalat", "etisalat", "42402", "424", "02", "ae"),
    "SA - STC" to listOf("STC", "STC", "stc", "STC", "stc", "STC", "42001", "420", "01", "sa"),
)

/** Random-looking identity values chosen once per build for the "Random" presets. */
class SpoofValues(options: UniversalPatchOptions) {
    private val rng = Random(System.nanoTime())
    val androidId: String = if (options.androidIdValue != "Random") options.androidIdValue else randomHex(16)
    val mac: String = if (options.macValue != "Random") options.macValue else randomMac()
    val simOperator: String
    val simOperatorName: String
    val simCountry: String
    val mcc: String
    val mnc: String
    val simSerial: String
    val subscriberId: String
    val line1Number: String
    val deviceId: String
    val deviceManufacturer: String
    val deviceBrand: String
    val deviceModel: String
    val deviceCodename: String
    val deviceFingerprint: String
    val radioVersion: String
    val serial: String

    init {
        val sim = parsePreset(options.simPreset)
        val device = parsePreset(options.devicePreset)
        val simRandom = options.simPreset == "Random" || sim.isEmpty()
        simOperator = if (simRandom) "310410" else sim.getOrElse(6) { "310410" }
        simOperatorName = if (simRandom) "Google" else sim.getOrElse(5) { "Google" }
        simCountry = if (simRandom) "us" else sim.getOrElse(9) { "us" }
        mcc = if (simRandom) "310" else sim.getOrElse(7) { simOperator.take(3) }.ifBlank { "310" }
        mnc = if (simRandom) "410" else sim.getOrElse(8) { simOperator.drop(3) }.ifBlank { "410" }
        simSerial = randomDigits(15)
        subscriberId = "310410" + randomDigits(10)
        line1Number = "+1" + randomDigits(10)
        deviceId = randomDigits(15)
        val custom = options.devicePreset == "Custom"
        val deviceRandom = options.devicePreset == "Random" || device.isEmpty()
        deviceManufacturer = when {
            custom -> options.customManufacturer
            deviceRandom -> "Google"
            else -> device.getOrElse(1) { "Google" }
        }
        deviceBrand = when {
            custom -> options.customBrand
            deviceRandom -> "google"
            else -> device.getOrElse(2) { "google" }
        }
        deviceModel = when {
            custom -> options.customModel
            deviceRandom -> "Pixel 10 Pro"
            else -> device.getOrElse(3) { device.getOrElse(0) { "Pixel 10 Pro" } }
        }
        deviceCodename = when {
            custom -> options.device
            deviceRandom -> "blazer"
            else -> device.getOrElse(4) { "blazer" }
        }
        deviceFingerprint = when {
            options.fingerprint.isNotBlank() -> options.fingerprint
            custom -> "${deviceBrand}/${deviceCodename}/${deviceCodename}:15/AP4A/${randomDigits(6)}:user/release-keys"
            else -> "${deviceBrand}/${deviceCodename}/${deviceCodename}:15/AP4A/${randomDigits(6)}:user/release-keys"
        }
        radioVersion = "g${randomDigits(6)}"
        serial = randomHex(16)
    }

    private fun parsePreset(preset: String): List<String> =
        if (preset.contains('|')) preset.split('|') else SIM_LABEL_PRESETS[preset] ?: emptyList()

    private fun randomHex(length: Int): String {
        val chars = "0123456789abcdef"
        return buildString { repeat(length) { append(chars[rng.nextInt(chars.length)]) } }
    }

    private fun randomDigits(length: Int): String =
        buildString { repeat(length) { append(rng.nextInt(10)) } }

    private fun randomMac(): String = (0 until 6).joinToString(":") { "%02x".format(rng.nextInt(256)) }
}

/** Per-build configuration shared by all dexes. */
class UniversalDexConfig(
    val active: Set<String>,
    val options: UniversalPatchOptions,
    val originalPackage: String,
    val clonePackage: String,
    val effectivePackage: String,
    val certificateDer: ByteArray?,
    val certificateSha1: String?,
    val certificateSha256: String?,
    val startupApplication: String?,
    val spoofValues: SpoofValues,
) {
    val activeList: List<String> = PatchIds.UNIVERSAL.filter { it in active }
}

private const val HELPER_PKG = "Lio/github/bl3xand/apkcloner/spoof/"
private const val PATCH_HOOKS = HELPER_PKG + "PatchHooks;"

/**
 * The native implementation of the universal patches adapted from Lustx / Morphe-custom.
 * Every selected patch is applied in a single dex parse/rewrite per entry; [patchDex] reports
 * one progress step per active universal patch so `stepsOf` stays exact.
 */
object UniversalPatches {
    /** Universal patches that touch only the manifest/resources, never the dex. */
    val MANIFEST_ONLY = setOf(
        PatchIds.RENAME_APP_LABEL, PatchIds.HIDE_APP_ICON, PatchIds.DISABLE_BOOT_START,
        PatchIds.REMOVE_PRIVACY_PERMISSIONS, PatchIds.STRIP_SENSITIVE_PERMISSIONS,
        PatchIds.OVERRIDE_CERTIFICATE_PINNING, PatchIds.CUSTOM_NETWORK_SECURITY_CONFIG,
        PatchIds.PROVIDE_ORIGINAL_CERTIFICATE,
    )
    /** Names of [MANIFEST_ONLY], for stepsOf accounting in other modules. */
    val MANIFEST_ONLY_NAMES = MANIFEST_ONLY
    private val NEEDS_HELPERS = setOf(
        PatchIds.FORCE_OFFLINE, PatchIds.TOAST_ON_LAUNCH,
        PatchIds.HIDE_NAVIGATION_BAR, PatchIds.IMMERSIVE_FULLSCREEN, PatchIds.SHOW_STATUS_BAR,
        PatchIds.GMS_CORE_SUPPORT,
    )

    fun needsDexWork(config: UniversalDexConfig): Boolean =
        config.active.any { it !in MANIFEST_ONLY }

    fun needsHelpers(active: Set<String>): Boolean = active.any { it in NEEDS_HELPERS }

    fun activePatchIds(patches: Set<String>): List<String> = PatchIds.UNIVERSAL.filter { it in patches }

    fun patchDex(
        data: ByteArray,
        dexName: String,
        config: UniversalDexConfig,
        helperDexName: String? = null,
        helperClasses: List<ClassDef> = emptyList(),
        onPass: () -> Unit = {},
    ): ByteArray {
        if (config.activeList.isEmpty()) return data
        val needsDex = needsDexWork(config)
        val home = helperDexName ?: SignatureSpoof.PRIMARY_DEX_FALLBACK
        // Only merge helpers into a dex that has room for them; without a real home the
        // build passes the chosen helper dex (or the fallback when no dex has room).
        val injectHere = dexName == home && needsHelpers(config.active)
        val didWork = needsDex || injectHere
        val result = if (didWork) try {
            rewrite(data) { dex -> UniversalRewriter(config, dexName, injectHere, helperClasses).rewrite(dex) }
        } catch (e: Throwable) {
            AppLog.warn("UniversalPatches: $dexName left as-is: ${e.message ?: e}")
            data
        } else data
        // Report one step per active patch only when the dex pass actually ran (or helpers were
        // injected); manifest-only patches add no dex step.
        if (didWork) config.activeList.forEach { onPass() }
        return result
    }

    private fun rewrite(data: ByteArray, transform: (DexFile) -> DexFile): ByteArray {
        val input = File.createTempFile("udex_in", ".dex")
        val output = File.createTempFile("udex_out", ".dex")
        try {
            input.writeBytes(data)
            val dex = DexFileFactory.loadDexFile(input, Opcodes.getDefault())
            val rewritten = transform(dex)
            DexPool.writeTo(output.absolutePath, rewritten)
            return output.readBytes()
        } finally {
            input.delete()
            output.delete()
        }
    }

    fun sha1Hex(bytes: ByteArray?): String? = digestHex("SHA-1", bytes)
    fun sha256Hex(bytes: ByteArray?): String? = digestHex("SHA-256", bytes)
    private fun digestHex(algorithm: String, bytes: ByteArray?): String? {
        if (bytes == null) return null
        return try {
            MessageDigest.getInstance(algorithm).digest(bytes).joinToString("") { "%02X".format(it) }
        } catch (_: Throwable) { null }
    }
}

private class UniversalRewriter(
    private val config: UniversalDexConfig,
    private val dexName: String,
    private val injectHere: Boolean,
    private val helperClasses: List<ClassDef>,
) {
    private val transformer = UniversalMethodTransformer(config)

    fun rewrite(dex: DexFile): DexFile {
        val result = ArrayList<ClassDef>()
        val existingTypes = HashSet<String>()
        for (cd in dex.classes) {
            existingTypes += cd.type
            result += rewriteClass(cd, dex)
        }
        if (injectHere) {
            val bundled = helperClasses.ifEmpty { HelperDex.classes() }
            for (helper in bundled) {
                if (existingTypes.add(helper.type)) result += helper
            }
        }
        return ImmutableDexFile(Opcodes.getDefault(), result)
    }

    private fun rewriteClass(cd: ClassDef, dex: DexFile): ClassDef {
        if (cd.type.startsWith(HELPER_PKG)) {
            return cd
        }
        val direct = ArrayList<Method>()
        val virtual = ArrayList<Method>()
        var changed = false
        for (m in cd.directMethods) {
            val rewritten = rewriteMethod(m, cd, dex)
            if (rewritten !== m) changed = true
            direct += rewritten
        }
        for (m in cd.virtualMethods) {
            val rewritten = rewriteMethod(m, cd, dex)
            if (rewritten !== m) changed = true
            virtual += rewritten
        }
        // Startup hook into the existing Application class.
        if (config.startupApplication == cd.type && needsStartupHook()) {
            val hasOnCreate = (direct + virtual).any { it.name == "onCreate" && it.parameterTypes.isEmpty() }
            if (!hasOnCreate) {
                virtual += hookMethod(cd)
                changed = true
            }
        }
        if (!changed) return cd
        return ImmutableClassDef(
            cd.type, cd.accessFlags, cd.superclass, cd.interfaces.toList(), cd.sourceFile,
            cd.annotations.toList(), cd.staticFields.toList(), cd.instanceFields.toList(),
            direct, virtual,
        )
    }

    private fun rewriteMethod(method: Method, cd: ClassDef, dex: DexFile): Method {
        if (method.implementation == null) return method
        val edit = MethodEdit(method, cd)
        transformer.transform(edit)
        if (cd.type == config.startupApplication && needsStartupHook() &&
            method.name == "onCreate" && method.parameterTypes.isEmpty()) {
            edit.addStartupHook()
        }
        return edit.build()
    }

    private fun needsStartupHook(): Boolean =
        PatchIds.TOAST_ON_LAUNCH in config.active ||
            PatchIds.HIDE_NAVIGATION_BAR in config.active ||
            PatchIds.IMMERSIVE_FULLSCREEN in config.active ||
            PatchIds.SHOW_STATUS_BAR in config.active ||
            PatchIds.GMS_CORE_SUPPORT in config.active

    private fun hookMethod(cd: ClassDef): Method {
        val access = AccessFlags.PUBLIC.value
        val code = ArrayList<Instruction>()
        val superType = cd.superclass
        // this is v0 in a no-arg instance method.
        if (superType != null && superType != "Ljava/lang/Object;") {
            code += ImmutableInstruction35c(
                Opcode.INVOKE_SUPER, 1, 0, 0, 0, 0, 0,
                ImmutableMethodReference(superType, "onCreate", emptyList(), "V"),
            )
        }
        code += ImmutableInstruction35c(
            Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0,
            ImmutableMethodReference(PATCH_HOOKS, "init",
                listOf("Landroid/content/Context;"), "V"),
        )
        code += ImmutableInstruction10x(Opcode.RETURN_VOID)
        return ImmutableMethod(
            cd.type, "onCreate", emptyList(), "V", access,
            emptySet(), emptySet(),
            ImmutableMethodImplementation(1, code, emptyList(), emptyList()),
        )
    }
}

/** One method being rewritten; all edits preserve total code units unless a whole replacement is set. */
private class MethodEdit(val method: Method, val classDef: ClassDef) {
    val impl: MethodImplementation = method.implementation!!
    val insns: MutableList<Instruction> = impl.instructions.toList().toMutableList()
    private var changed = false
    private var whole: ImmutableMethod? = null

    fun isAlive(): Boolean = whole == null

    fun replaceRange(index: Int, count: Int, replacement: List<Instruction>): Boolean {
        if (index < 0 || index + count > insns.size) return false
        val oldUnits = (index until index + count).sumOf { insns[it].codeUnits }
        val newUnits = replacement.sumOf { it.codeUnits }
        if (oldUnits != newUnits) return false
        repeat(count) { insns.removeAt(index) }
        insns.addAll(index, replacement)
        changed = true
        return true
    }

    fun replaceOne(index: Int, instruction: Instruction): Boolean =
        replaceRange(index, 1, listOf(instruction))

    fun nopRange(index: Int, count: Int): Boolean =
        replaceRange(index, count, List((index until index + count).sumOf { insns[it].codeUnits }) {
            ImmutableInstruction10x(Opcode.NOP)
        })

    fun setWhole(instructions: List<Instruction>, registerCount: Int = requiredRegisters(2)) {
        whole = ImmutableMethod(
            method.definingClass, method.name, method.parameters, method.returnType,
            method.accessFlags, method.annotations, method.hiddenApiRestrictions,
            ImmutableMethodImplementation(maxOf(impl.registerCount, registerCount), instructions, emptyList(), emptyList()),
        )
        changed = true
    }

    fun setWhole(impl: MethodImplementation) {
        whole = ImmutableMethod(
            method.definingClass, method.name, method.parameters, method.returnType,
            method.accessFlags, method.annotations, method.hiddenApiRestrictions, impl,
        )
        changed = true
    }

    fun requiredRegisters(scratch: Int): Int {
        var params = if (AccessFlags.STATIC.isSet(method.accessFlags)) 0 else 1
        for (p in method.parameterTypes) params += when (p) { "J", "D" -> 2; else -> 1 }
        return maxOf(impl.registerCount, params, scratch)
    }

    fun addStartupHook() {
        if (AccessFlags.STATIC.isSet(method.accessFlags)) return
        val baseImpl = whole?.implementation ?: impl
        val baseInsns = baseImpl.instructions.toList()
        if (baseInsns.any { instructionRef(it)?.let { r -> r.definingClass == PATCH_HOOKS && r.name == "init" } == true }) return
        val paramWords = method.parameterTypes.sumOf { if (it == "J" || it == "D") 2 else 1 }
        val thisReg = baseImpl.registerCount - 1 - paramWords
        if (thisReg < 0) return
        val hook = ImmutableInstruction35c(
            Opcode.INVOKE_STATIC, 1, thisReg, 0, 0, 0, 0,
            ImmutableMethodReference(PATCH_HOOKS, "init",
                listOf("Landroid/content/Context;"), "V"),
        )
        // Call after a leading super.onCreate() when present, otherwise prepend: all branch
        // offsets shift uniformly when the insertion is at the very start.
        val superFirst = baseInsns.firstOrNull()?.let { ins ->
            val r = instructionRef(ins)
            r != null && r.definingClass == classDef.superclass && r.name == "onCreate" && r.parameterTypes.isEmpty()
        } == true
        val insertIndex = if (superFirst) 1 else 0
        val insertAddr = baseInsns.take(insertIndex).sumOf { it.codeUnits }
        val shift = hook.codeUnits
        val instructions = ArrayList<Instruction>()
        instructions.addAll(baseInsns.take(insertIndex))
        instructions += hook
        instructions.addAll(baseInsns.drop(insertIndex))
        fun mapAddr(addr: Int): Int = if (addr >= insertAddr) addr + shift else addr
        val tries = baseImpl.tryBlocks.map { tb ->
            val start = mapAddr(tb.startCodeAddress)
            val end = mapAddr(tb.startCodeAddress + tb.codeUnitCount)
            ImmutableTryBlock(
                start, end - start,
                tb.exceptionHandlers.map { ImmutableExceptionHandler(it.exceptionType, mapAddr(it.handlerCodeAddress)) },
            )
        }
        setWhole(ImmutableMethodImplementation(baseImpl.registerCount, instructions, tries, emptyList()))
    }

    fun build(): Method {
        whole?.let { return it }
        if (!changed) return method
        return ImmutableMethod(
            method.definingClass, method.name, method.parameters, method.returnType,
            method.accessFlags, method.annotations, method.hiddenApiRestrictions,
            ImmutableMethodImplementation(impl.registerCount, insns.toList(), impl.tryBlocks, impl.debugItems),
        )
    }
}

private fun instructionRef(ins: Instruction): MethodReference? =
    ((ins as? ReferenceInstruction)?.reference as? MethodReference)

private fun instructionString(ins: Instruction): String? =
    ((ins as? ReferenceInstruction)?.reference as? StringReference)?.string

private fun instructionField(ins: Instruction): FieldReference? =
    ((ins as? ReferenceInstruction)?.reference as? FieldReference)

private fun argRegisters(ins: Instruction): List<Int>? = when (ins) {
    is FiveRegisterInstruction -> {
        val all = listOf(ins.registerC, ins.registerD, ins.registerE, ins.registerF, ins.registerG)
        all.take(ins.registerCount)
    }
    is RegisterRangeInstruction -> (ins.startRegister until ins.startRegister + ins.registerCount).toList()
    else -> null
}

private fun constNarrow(ins: Instruction): Int? = when (ins.opcode) {
    Opcode.CONST_4, Opcode.CONST_16, Opcode.CONST, Opcode.CONST_HIGH16 -> (ins as? NarrowLiteralInstruction)?.narrowLiteral
    else -> null
}

private fun constWide(ins: Instruction): Long? = when (ins.opcode) {
    Opcode.CONST_WIDE_16, Opcode.CONST_WIDE_32, Opcode.CONST_WIDE, Opcode.CONST_WIDE_HIGH16 ->
        (ins as? WideLiteralInstruction)?.wideLiteral
    else -> null
}

private fun writesRegister(ins: Instruction, reg: Int): Boolean {
    val op = ins.opcode
    val isDef = op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST ||
        op == Opcode.CONST_HIGH16 || op == Opcode.CONST_WIDE_16 || op == Opcode.CONST_WIDE_32 ||
        op == Opcode.CONST_WIDE || op == Opcode.CONST_WIDE_HIGH16 || op == Opcode.CONST_STRING ||
        op == Opcode.CONST_STRING_JUMBO || op == Opcode.SGET || op == Opcode.SGET_WIDE ||
        op == Opcode.SGET_OBJECT || op == Opcode.SGET_BOOLEAN || op == Opcode.SGET_BYTE ||
        op == Opcode.SGET_CHAR || op == Opcode.SGET_SHORT || op == Opcode.MOVE_RESULT ||
        op == Opcode.MOVE_RESULT_WIDE || op == Opcode.MOVE_RESULT_OBJECT ||
        op == Opcode.MOVE || op == Opcode.MOVE_FROM16 || op == Opcode.MOVE_16 ||
        op == Opcode.MOVE_OBJECT || op == Opcode.MOVE_OBJECT_FROM16 || op == Opcode.MOVE_OBJECT_16 ||
        op == Opcode.NEW_INSTANCE || op == Opcode.NEW_ARRAY || op == Opcode.CHECK_CAST
    return isDef && (ins as? OneRegisterInstruction)?.registerA == reg
}

/** Find the instruction that last defined [reg] before [before] (within [window]). */
private fun findDefinition(insns: List<Instruction>, before: Int, reg: Int, window: Int = 12): Int? {
    for (i in before - 1 downTo maxOf(0, before - window)) {
        if (writesRegister(insns[i], reg)) return i
    }
    return null
}

private fun booleanConst(value: Boolean): Int = if (value) 1 else 0

private fun immutableConstLike(ins: Instruction, reg: Int, value: Int): Instruction? = when (ins.opcode) {
    Opcode.CONST_4 -> if (value in -8..7) ImmutableInstruction11n(Opcode.CONST_4, reg, value) else null
    Opcode.CONST_16 -> if (value in Short.MIN_VALUE..Short.MAX_VALUE) ImmutableInstruction21s(Opcode.CONST_16, reg, value) else null
    Opcode.CONST -> ImmutableInstruction31i(Opcode.CONST, reg, value)
    Opcode.CONST_HIGH16 -> if ((value and 0xFFFF) == 0) ImmutableInstruction21ih(Opcode.CONST_HIGH16, reg, value) else null
    else -> null
}

private fun nopList(units: Int): List<Instruction> = List(units) { ImmutableInstruction10x(Opcode.NOP) }

private fun methodImplementationForReturn(method: Method, returnKind: ReturnKind): ImmutableMethodImplementation {
    val regCount = maxOf(method.implementation?.registerCount ?: 0, 2)
    val ins = when (returnKind) {
        is ReturnKind.Void -> listOf(ImmutableInstruction10x(Opcode.RETURN_VOID))
        is ReturnKind.IntVal -> listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 0, returnKind.value),
            ImmutableInstruction11x(Opcode.RETURN, 0),
        )
        is ReturnKind.Wide -> listOf(
            ImmutableInstruction21s(Opcode.CONST_WIDE_16, 0, returnKind.value.toInt()),
            ImmutableInstruction11x(Opcode.RETURN_WIDE, 0),
        )
        is ReturnKind.ObjectNull -> listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0),
        )
        is ReturnKind.StringValue -> listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(returnKind.value)),
            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0),
        )
    }
    return ImmutableMethodImplementation(maxOf(regCount, if (returnKind is ReturnKind.Wide) 2 else 1), ins, emptyList(), emptyList())
}

private sealed class ReturnKind {
    object Void : ReturnKind()
    data class IntVal(val value: Int) : ReturnKind()
    data class Wide(val value: Long) : ReturnKind()
    object ObjectNull : ReturnKind()
    data class StringValue(val value: String) : ReturnKind()
}

private fun defaultReturnFor(method: Method, stringValue: String? = null): ReturnKind = when (val t = method.returnType) {
    "V" -> ReturnKind.Void
    "Z", "B", "S", "C", "I" -> ReturnKind.IntVal(0)
    "J", "D" -> ReturnKind.Wide(0L)
    "F" -> ReturnKind.IntVal(0)
    "Ljava/lang/String;", "Ljava/lang/CharSequence;" -> ReturnKind.StringValue(stringValue ?: "")
    else -> if (t.startsWith("L") || t.startsWith("[")) ReturnKind.ObjectNull else ReturnKind.Void
}

private fun MethodEdit.wholeReturn(kind: ReturnKind) {
    setWhole(methodImplementationForReturn(method, kind))
}

private fun MethodEdit.earlyReturn() = wholeReturn(ReturnKind.Void)
private fun MethodEdit.returnBoolean(value: Boolean) = wholeReturn(ReturnKind.IntVal(booleanConst(value)))
private fun MethodEdit.returnInt(value: Int) = wholeReturn(ReturnKind.IntVal(value))
private fun MethodEdit.returnString(value: String) = wholeReturn(ReturnKind.StringValue(value))
private fun MethodEdit.returnNull() = wholeReturn(ReturnKind.ObjectNull)

/** Replaces an invoke + its following move-result-object with `const-string dest, value`. */
private fun MethodEdit.replaceStringResult(invokeIndex: Int, value: String): Boolean {
    val invoke = insns.getOrNull(invokeIndex) ?: return false
    if (invoke !is ReferenceInstruction || invoke.reference !is MethodReference) return false
    val next = insns.getOrNull(invokeIndex + 1)
    if (next == null || next.opcode != Opcode.MOVE_RESULT_OBJECT) {
        return nopRange(invokeIndex, 1)
    }
    val dest = (next as OneRegisterInstruction).registerA
    val invokeUnits = invoke.codeUnits
    val total = invokeUnits + next.codeUnits
    val replacement = ArrayList<Instruction>()
    replacement += ImmutableInstruction21c(Opcode.CONST_STRING, dest, ImmutableStringReference(value))
    val used = replacement.sumOf { it.codeUnits }
    if (used <= total) replacement += nopList(total - used) else return false
    return replaceRange(invokeIndex, 2, replacement)
}

private fun MethodEdit.replaceBooleanResult(invokeIndex: Int, value: Boolean): Boolean = replaceIntResult(invokeIndex, booleanConst(value))

private fun MethodEdit.replaceIntResult(invokeIndex: Int, value: Int): Boolean {
    val invoke = insns.getOrNull(invokeIndex) ?: return false
    val next = insns.getOrNull(invokeIndex + 1)
    if (next == null || next.opcode != Opcode.MOVE_RESULT) {
        return nopRange(invokeIndex, 1)
    }
    val dest = (next as OneRegisterInstruction).registerA
    val total = invoke.codeUnits + next.codeUnits
    val replacement = ArrayList<Instruction>()
    val const = when {
        value in -8..7 -> ImmutableInstruction11n(Opcode.CONST_4, dest, value)
        value in Short.MIN_VALUE..Short.MAX_VALUE -> ImmutableInstruction21s(Opcode.CONST_16, dest, value)
        else -> ImmutableInstruction31i(Opcode.CONST, dest, value)
    }
    replacement += const
    val used = const.codeUnits
    if (used <= total) replacement += nopList(total - used) else return false
    return replaceRange(invokeIndex, 2, replacement)
}

/** Rewrites the const that defines [reg] before [before] to [value], preserving size. */
private fun MethodEdit.forceBooleanArg(before: Int, reg: Int, value: Boolean, window: Int = 12): Boolean {
    val idx = findDefinition(insns, before, reg, window) ?: return false
    val old = insns[idx]
    val new = immutableConstLike(old, reg, booleanConst(value))
    if (new != null) return replaceOne(idx, new)
    if (old.opcode == Opcode.MOVE_RESULT) {
        return replaceOne(idx, ImmutableInstruction11n(Opcode.CONST_4, reg, booleanConst(value)))
    }
    return false
}

private fun MethodEdit.forceIntArg(before: Int, reg: Int, window: Int = 12, transform: (Int) -> Int?): Boolean {
    val idx = findDefinition(insns, before, reg, window) ?: return false
    val old = insns[idx]
    if (old.opcode == Opcode.MOVE_RESULT) {
        return false
    }
    val oldVal = constNarrow(old) ?: return false
    val newVal = transform(oldVal) ?: return false
    if (newVal == oldVal) return false
    val new = immutableConstLike(old, reg, newVal) ?: return false
    return replaceOne(idx, new)
}

private fun MethodEdit.retargetInvoke(index: Int, newOpcode: Opcode, newRef: MethodReference): Boolean {
    val ins = insns.getOrNull(index) ?: return false
    val replacement: Instruction = when (ins) {
        is org.jf.dexlib2.iface.instruction.formats.Instruction35c -> ImmutableInstruction35c(
            newOpcode, ins.registerCount, ins.registerC, ins.registerD, ins.registerE, ins.registerF, ins.registerG, newRef,
        )
        is org.jf.dexlib2.iface.instruction.formats.Instruction3rc -> ImmutableInstruction3rc(
            newOpcode, ins.startRegister, ins.registerCount, newRef,
        )
        else -> return false
    }
    return replaceOne(index, replacement)
}

private val LOG_METHODS = setOf("d", "v", "i", "w", "e", "wtf", "println")
private val SU_PATHS = setOf(
    "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su", "/system/bin/.ext/.su",
    "/system/usr/we-need-root/su-backup", "/data/local/su", "/data/local/bin/su",
    "/data/local/xbin/su", "/su/bin/su", "/magisk/.core/bin/su", "/data/adb/magisk/su",
    "/system/app/Superuser.apk", "/system/app/SuperSU.apk", "/data/adb/ksud", "/data/adb/magisk",
)
private val TUN_NAMES = setOf("tun", "tun0", "tunl0", "ppp", "ppp0", "tap", "tap0", "wg", "wg0", "utun")
private val GMS_PERMISSIONS = setOf(
    "com.google.android.c2dm.permission.RECEIVE", "com.google.android.c2dm.permission.SEND",
    "com.google.android.gms.auth.api.phone.permission.SEND",
    "com.google.android.gms.permission.ACTIVITY_RECOGNITION",
    "com.google.android.gms.permission.AD_ID", "com.google.android.gms.permission.AD_ID_NOTIFICATION",
    "com.google.android.gms.permission.CAR_FUEL", "com.google.android.gms.permission.CAR_INFORMATION",
    "com.google.android.gms.permission.CAR_MILEAGE", "com.google.android.gms.permission.CAR_SPEED",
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

private class UniversalMethodTransformer(private val config: UniversalDexConfig) {
    private val active = config.active
    private val opt = config.options
    private val rootRegex = Regex("^(is|has|check|detect|verify|test|find|look|scan).*(root|magisk|superuser|supersu|kernelsu)", RegexOption.IGNORE_CASE)
    private val suRegex = Regex("^(is|has|check|detect|verify|test|find|look|scan).*Su(?![a-z])")
    private val emulatorRegex = Regex("^(is|has|check|detect|verify|test|find|look|scan).*(emulator|qemu|genymotion|bluestacks|virtualbox|vmware|ldplayer|androidstudio|nox|memu)", RegexOption.IGNORE_CASE)
    private val libraryPrefixes = listOf(
        "Landroidx/", "Landroid/", "Lkotlin/", "Lkotlinx/", "Lcom/google/android/", "Lokhttp3/",
        "Lokio/", "Lretrofit2/", "Lcom/bumptech/", "Lcom/squareup/", "Ljava/", "Ljavax/",
    )
    private fun isLibraryClass(type: String) = libraryPrefixes.any(type::startsWith)
    private val suPaths = setOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su", "/system/bin/.ext/.su",
        "/system/usr/we-need-root/su-backup", "/data/local/su", "/data/local/bin/su",
        "/data/local/xbin/su", "/su/bin/su", "/magisk/.core/bin/su", "/data/adb/magisk/su",
        "/system/app/Superuser.apk", "/system/app/SuperSU.apk", "/data/adb/ksud", "/data/adb/magisk",
    )
    private fun isSuPath(s: String): Boolean {
        if (s in suPaths || s.endsWith("/su") || s == "su" || s == "which su") return true
        val lower = s.lowercase()
        return lower.contains("magisk") || lower.contains("superuser") || lower.contains("supersu")
    }
    private val forcedUpdateRegex = Regex("(ForceUpdate|forceUpdate|force_update|UpdateRequired|isUpdateRequired|needsUpdate|UpdateChecker|UpdateManager|AppUpdate|InAppUpdate|checkUpdate|showUpdateDialog|UpdateDialog|versionCheck|VersionCheck)")
    private val adSdkKeywords = listOf(
        "com/google/android/gms/ads", "com/google/ads", "com/unity3d/ads", "com/unity3d/services",
        "com/facebook/ads", "com/applovin", "com/mopub", "com/ironsource", "com/vungle", "com/inmobi",
        "com/chartboost", "com/adcolony", "com/startapp", "com/tapjoy", "com/bytedance/sdk/openadsdk",
        "com/qq/e/ads", "com/google/android/ump",
    )
    private val telemetryKeywords = listOf(
        "firebase", "analytics", "crashlytics", "sentry", "bugsnag", "appsflyer", "adjust",
        "amplitude", "mixpanel", "segment", "branch", "onesignal", "braze", "appboy", "datadog",
        "newrelic", "instabug", "google_analytics", "measurement", "com/google/firebase",
        "com/google/android/gms/analytics", "com/facebook/appevents", "com/adjust/sdk",
        "com/appsflyer", "com/amplitude", "com/mixpanel", "io/sentry", "com/bugsnag",
        "com/onesignal", "com/appboy", "com/braze", "com/kochava", "com/localytics",
    )
    private val telemetryVerbRegex = Regex(
        "^(log|track|report|capture|record|send|upload|submit|put|identify|alias|group|screen|flush|monitor|trace|span|metric|event|ping|heartbeat|beacon|emit|dispatch|ingest)s?$",
        RegexOption.IGNORE_CASE,
    )
    private val telemetryCompoundRegex = Regex(
        "^(log|track|report|capture|record|send|upload|submit|identify|alias|group|screen|flush|monitor|trace|span|metric|event|ping|heartbeat|beacon|emit|dispatch|ingest)" +
            "(Event|Events|Exception|Exceptions|Error|Errors|Crash|Crashes|Message|Messages|Breadcrumb|Breadcrumbs|Request|Requests|Response|Responses|Metric|Metrics|Trace|Traces|Span|Spans|Session|Sessions|User|Users|Property|Properties|Installation|Install|Open|Close|Start|End|Begin|Finish|Add|Set|Write|Post|Fetch|Sync|Batch|Batches|Queue|Network|Thread)$",
        RegexOption.IGNORE_CASE,
    )
    private val telemetryInitRegex = Regex("^(init|activate|start|configure|setUp|setup|install|create)$", RegexOption.IGNORE_CASE)
    private val rateNames = Regex("(Rate(Us|App|Dialog|Manager)?|Rating|Review|AppReview|InAppReview|StoreReview|requestReviewFlow|launchReviewFlow|openReview|AskForRating)", RegexOption.IGNORE_CASE)
    private val splashClassRegex = Regex("(splash|launch|welcome|intro|brand|boot)", RegexOption.IGNORE_CASE)
    private val splashAnimRegex = Regex(
        "^(show|play|animate|start|init|setup|load|display|handle|run|fade).*(splash|intro|welcome|brand|logo|animation|fade|delay|timer|countdown)$",
        RegexOption.IGNORE_CASE,
    )
    private val WIDEVINE_UUID = "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"
    private val screenRecordRegex = Regex("(screen_?record|screenrecord|isrecording|screen_mirror|com\\.miui\\.screenrecorder|com\\.samsung\\.app\\.screenrecorder|screenshot|screen_?capture)", RegexOption.IGNORE_CASE)

    fun transform(edit: MethodEdit) {
        val cd = edit.classDef
        val m = edit.method
        if (cd.type.startsWith(HELPER_PKG)) return
        val className = cd.type
        val methodName = m.name
        val lowerClass = className.lowercase()
        val lowerMethod = methodName.lowercase()

        // PairIP: exact bodies from Morphe's killPairIpFull.
        if (PatchIds.REMOVE_PAIR_IP in active) {
            if (applyPairIp(edit)) return
            if (!edit.isAlive()) return
            // Clear every VMRunner.invoke() call-site method outside the PairIP package.
            if (!cd.type.startsWith("Lcom/pairip/") && edit.insns.any { ins ->
                    val ref = instructionRef(ins)
                    ref != null && ref.definingClass == "Lcom/pairip/VMRunner;" && ref.name == "invoke"
                }) {
                killMethod(edit)
                return
            }
        }

        if (!edit.isAlive()) return

        // Early-return style patches.
        if (PatchIds.BYPASS_ROOT_EMULATOR in active || PatchIds.ROOT_BEER_BYPASS in active) {
            val isRootBeer = lowerClass.contains("rootbeer")
            val namedRoot = rootRegex.containsMatchIn(methodName) || suRegex.containsMatchIn(methodName)
            val emulator = emulatorRegex.containsMatchIn(methodName)
            if (!isLibraryClass(className) &&
                ((PatchIds.BYPASS_ROOT_EMULATOR in active && (namedRoot || emulator)) ||
                    (PatchIds.ROOT_BEER_BYPASS in active && isRootBeer && (namedRoot ||
                        methodName.contains("root", true) || methodName.contains("emulator", true))))) {
                when (m.returnType) {
                    "V" -> edit.earlyReturn()
                    "Z", "I", "B", "S", "C" -> edit.returnBoolean(false)
                    else -> Unit
                }
                if (edit.isAlive().not()) return
            }
        }

        if (PatchIds.SPOOF_ROOTED_ENVIRONMENT in active && m.returnType == "Z" &&
            (rootRegex.matches(methodName) || suRegex.matches(methodName)) && !isLibraryClass(className)) {
            edit.returnBoolean(true)
            return
        }

        if (PatchIds.DISABLE_ADS in active && isAdSdk(className) && isAdKillMethod(methodName, m.returnType)) {
            killMethod(edit)
            return
        }
        if (PatchIds.TELEMETRY_KILL in active && isTelemetryClass(className) &&
            isTelemetryKillMethod(methodName) && (m.returnType == "V" || m.returnType == "Z")) {
            if (m.returnType == "V") edit.earlyReturn() else edit.returnBoolean(false)
            return
        }
        if (PatchIds.REMOVE_RATE_US in active && (rateNames.containsMatchIn(methodName) || rateNames.containsMatchIn(className))) {
            if (m.returnType == "V") { edit.earlyReturn(); return }
            if (m.returnType == "Z") { edit.returnBoolean(false); return }
            if (m.returnType.startsWith("L") || m.returnType.startsWith("[")) { edit.returnNull(); return }
            if (m.returnType == "I") { edit.returnInt(0); return }
        }
        if (PatchIds.FORCED_UPDATE_BYPASS in active &&
            (forcedUpdateRegex.containsMatchIn(methodName) || forcedUpdateRegex.containsMatchIn(className))) {
            if (m.returnType == "V") { edit.earlyReturn(); return }
            if (m.returnType == "Z") { edit.returnBoolean(false); return }
        }
        if (PatchIds.SKIP_SPLASH in active) {
            // Morphe's stripSplashAnimations: void splash/intro animation methods return early.
            if (m.returnType == "V" && splashAnimRegex.matches(methodName)) {
                edit.earlyReturn()
                return
            }
        }

        // DRM direct string-return method containing "securityLevel" (Morphe SecurityLevelStringFingerprint).
        if (PatchIds.SPOOF_DRM_LEVEL in active && m.returnType == "Ljava/lang/String;" &&
            edit.insns.any { instructionString(it) == "securityLevel" }) {
            edit.returnString(opt.securityLevel); return
        }
        // A method checking the Widevine UUID string returns true (Morphe WidevineSupportFingerprint).
        if (PatchIds.SPOOF_DRM_LEVEL in active && m.returnType == "Z" && !isLibraryClass(className) &&
            edit.insns.any { instructionString(it) == WIDEVINE_UUID }) {
            edit.returnBoolean(true); return
        }

        // Screen recording / screenshots callback methods.
        if ((PatchIds.ALLOW_SCREEN_RECORDING in active || PatchIds.BYPASS_SCREEN_RECORDING in active ||
                PatchIds.BYPASS_SCREENSHOT in active || PatchIds.ALLOW_SCREENSHOTS in active) &&
            screenRecordRegex.containsMatchIn(className + "." + methodName)) {
            if (m.returnType == "Z") { edit.returnBoolean(false); return }
            if (m.returnType == "V") { edit.earlyReturn(); return }
        }

        // Spoof device identity comments no method-level early return; handled in instruction loop.

        // Instruction-level passes.
        if (PatchIds.TOAST_ON_LAUNCH !in active && PatchIds.FORCE_OFFLINE !in active &&
            PatchIds.SPOOF_INSTALL_SOURCE !in active && PatchIds.SPOOF_DEVICE_IDENTITY !in active &&
            PatchIds.CUSTOM_FONT !in active && PatchIds.FORCE_REFRESH_RATE !in active &&
            PatchIds.SKIP_SPLASH !in active && PatchIds.STRIP_VPN_CHECKS !in active &&
            PatchIds.SPOOF_DRM_LEVEL !in active && PatchIds.FIX_FIREBASE_CERT_HASH !in active &&
            PatchIds.GMS_CORE_SUPPORT !in active && PatchIds.UNIVERSAL_CLEANUP !in active &&
            PatchIds.ALLOW_TEXT_SELECTION !in active && PatchIds.ALLOW_SCREENSHOTS !in active &&
            PatchIds.BYPASS_SCREENSHOT !in active && PatchIds.ALLOW_SCREEN_RECORDING !in active &&
            PatchIds.BYPASS_SCREEN_RECORDING !in active && PatchIds.HIDE_NAVIGATION_BAR !in active &&
            PatchIds.IMMERSIVE_FULLSCREEN !in active && PatchIds.SHOW_STATUS_BAR !in active &&
            PatchIds.CHANGE_VERSION !in active && PatchIds.CHANGE_PACKAGE_NAME !in active &&
            PatchIds.SPOOF_ROOTED_ENVIRONMENT !in active) {
            return
        }
        transformInstructions(edit)
    }

    private fun killMethod(edit: MethodEdit) {
        val rt = edit.method.returnType
        when {
            rt == "V" -> edit.earlyReturn()
            rt == "Z" -> edit.returnBoolean(false)
            rt == "Ljava/lang/String;" -> edit.returnString("")
            rt == "B" || rt == "S" || rt == "C" || rt == "I" || rt == "F" -> edit.returnInt(0)
            rt == "J" || rt == "D" -> edit.setWhole(methodImplementationForReturn(edit.method, ReturnKind.Wide(0)))
            rt.startsWith("L") || rt.startsWith("[") -> edit.returnNull()
            else -> edit.earlyReturn()
        }
    }

    private fun isAdSdk(className: String): Boolean = adSdkKeywords.any { className.contains(it) }
    private fun isAdKillMethod(name: String, returnType: String): Boolean {
        if (name == "<init>" || name == "<clinit>") return false
        val lower = name.lowercase()
        return when {
            returnType == "V" -> lower.startsWith("load") || lower.startsWith("show") || lower.startsWith("request") ||
                lower.startsWith("present") || lower.startsWith("init") || lower.startsWith("start") ||
                lower.startsWith("resume") || lower.startsWith("cache") || lower.startsWith("preload") ||
                lower.startsWith("fetch") || lower.startsWith("refresh") || lower.startsWith("destroy")
            returnType == "Z" -> lower.startsWith("isloaded") || lower.startsWith("isadloaded") ||
                lower.startsWith("isready") || lower.startsWith("isavailable") || lower.startsWith("canshow")
            else -> false
        }
    }
    private fun isTelemetryClass(className: String): Boolean = telemetryKeywords.any { className.lowercase().contains(it) }
    private fun isTelemetryKillMethod(name: String): Boolean {
        if (name == "<init>" || name == "<clinit>") return false
        if (telemetryInitRegex.matches(name)) return opt.killInit
        return telemetryVerbRegex.matches(name) || telemetryCompoundRegex.matches(name)
    }

    private fun applyPairIp(edit: MethodEdit): Boolean {
        val cd = edit.classDef
        val m = edit.method
        val type = cd.type
        val name = m.name
        if (type == "Lcom/pairip/licensecheck/LicenseContentProvider;" && name == "onCreate" && m.returnType == "Z") {
            edit.returnBoolean(true); return true
        }
        if (type == "Lcom/pairip/VMRunner;") {
            if (name == "<clinit>") { edit.earlyReturn(); return true }
            if (name == "invoke") {
                if (m.returnType == "V") edit.earlyReturn()
                else if (m.returnType.startsWith("L") || m.returnType.startsWith("[")) edit.returnNull()
                else killMethod(edit)
                return true
            }
        }
        if (type == "Lcom/pairip/SignatureCheck;") {
            when (name) {
                "verifyIntegrity" -> { edit.earlyReturn(); return true }
                "verifySignatureMatches" -> { edit.returnBoolean(true); return true }
            }
        }
        if (type == "Lcom/pairip/StartupLauncher;" && name == "launch") {
            edit.earlyReturn(); return true
        }
        if (type == "Lcom/pairip/licensecheck/LicenseClient;") {
            when (name) {
                "initializeLicenseCheck" -> {
                    val state = "Lcom/pairip/licensecheck/LicenseClient\$LicenseCheckState;"
                    val instructions = listOf(
                        ImmutableInstruction21c(Opcode.SGET_OBJECT, 0,
                            ImmutableFieldReference(state, "LOCAL_CHECK_OK", state)),
                        ImmutableInstruction21c(Opcode.SPUT_OBJECT, 0,
                            ImmutableFieldReference(type, "licenseCheckState", state)),
                        ImmutableInstruction10x(Opcode.RETURN_VOID),
                    )
                    edit.setWhole(instructions, registerCount = 1)
                    return true
                }
                "performLocalInstallerCheck" -> { edit.returnBoolean(true); return true }
                "connectToLicensingService", "lambda\$retryOrThrow\$0", "processResponse",
                "startPaywallActivity", "validateResponse" -> {
                    if (m.returnType == "V") edit.earlyReturn() else killMethod(edit)
                    return true
                }
                "<clinit>" -> {
                    // Prepend `const/4 v0, 0; sput-boolean v0, repeatedCheckEnabled` while
                    // adjusting try blocks so their addresses stay valid after the 2-unit shift.
                    val shift = 2
                    val extra = listOf(
                        ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                        ImmutableInstruction21c(Opcode.SPUT_BOOLEAN, 0,
                            ImmutableFieldReference(type, "repeatedCheckEnabled", "Z")),
                    )
                    val base = edit.insns.toList()
                    val regs = maxOf(edit.impl.registerCount, 1)
                    val tries = edit.impl.tryBlocks.map { tb ->
                        val start = tb.startCodeAddress + shift
                        val end = tb.startCodeAddress + tb.codeUnitCount + shift
                        ImmutableTryBlock(start, end - start,
                            tb.exceptionHandlers.map { ImmutableExceptionHandler(it.exceptionType, it.handlerCodeAddress + shift) })
                    }
                    edit.setWhole(ImmutableMethodImplementation(regs, extra + base, tries, emptyList()))
                    return false
                }
            }
        }
        if (type == "Lcom/pairip/licensecheck/ResponseValidator;" && name == "validateResponse") {
            if (m.returnType == "V") edit.earlyReturn() else killMethod(edit)
            return true
        }
        return false
    }

    private fun transformInstructions(edit: MethodEdit) {
        // Apply several scan passes over instructions, each recomputing indices.
        if (PatchIds.REMOVE_PAIR_IP in active) pairIpHolderInit(edit)
        if (PatchIds.ALLOW_TEXT_SELECTION in active) allowTextSelection(edit)
        if (PatchIds.ALLOW_SCREENSHOTS in active || PatchIds.BYPASS_SCREENSHOT in active ||
            PatchIds.BYPASS_SCREEN_RECORDING in active || PatchIds.ALLOW_SCREEN_RECORDING in active) secureFlags(edit)
        if (PatchIds.FORCE_OFFLINE in active) forceOffline(edit)
        if (PatchIds.SPOOF_INSTALL_SOURCE in active) spoofInstallSource(edit)
        if (PatchIds.SPOOF_DEVICE_IDENTITY in active) spoofDeviceIdentity(edit)
        if (PatchIds.CUSTOM_FONT in active) customFont(edit)
        if (PatchIds.FORCE_REFRESH_RATE in active) forceRefreshRate(edit)
        if (PatchIds.SKIP_SPLASH in active) skipSplashDelays(edit)
        if (PatchIds.STRIP_VPN_CHECKS in active) stripVpn(edit)
        if (PatchIds.SPOOF_DRM_LEVEL in active) spoofDrm(edit)
        if (PatchIds.FIX_FIREBASE_CERT_HASH in active) fixFirebase(edit)
        if (PatchIds.GMS_CORE_SUPPORT in active) gmsStrings(edit)
        if (PatchIds.UNIVERSAL_CLEANUP in active) cleanupDex(edit)
        if (PatchIds.SPOOF_ROOTED_ENVIRONMENT in active) spoofRootEnv(edit)
        if (PatchIds.CHANGE_VERSION in active) changeVersionDex(edit)
        if (PatchIds.CHANGE_PACKAGE_NAME in active) changePackageDex(edit)
        if (PatchIds.HIDE_NAVIGATION_BAR in active || PatchIds.IMMERSIVE_FULLSCREEN in active ||
            PatchIds.SHOW_STATUS_BAR in active || opt.hideNav || opt.hideStatus || opt.showStatus || opt.immersive) {
            // Applied at runtime by the bundled SystemBars helper through PatchHooks, driven by
            // manifest metadata; no dex instruction rewrite is needed.
        }
    }

    private fun pairIpHolderInit(edit: MethodEdit) {
        // No extra holder restoration (empty holders would only be needed for stale captures).
    }

    private fun allowTextSelection(edit: MethodEdit) {
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            if (ref.name == "setTextIsSelectable" || ref.name == "setLongClickable") {
                val params = ref.parameterTypes
                if (params.size == 1 && params[0] == "Z") {
                    val args = argRegisters(ins) ?: continue
                    val arg = args.lastOrNull() ?: continue
                    edit.forceBooleanArg(i, arg, true)
                }
            }
        }
    }

    private fun secureFlags(edit: MethodEdit) {
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            if (ref.definingClass == "Landroid/view/SurfaceView;" && ref.name == "setSecure") {
                val args = argRegisters(ins) ?: continue
                args.lastOrNull()?.let { edit.forceBooleanArg(i, it, false) }
                continue
            }
            if (ref.definingClass == "Landroid/view/Window" && ref.parameterTypes.firstOrNull() == "I") {
                val args = argRegisters(ins) ?: continue
                when (ref.name) {
                    "addFlags" -> args.getOrNull(1)?.let { edit.forceIntArg(i, it) { v -> v and 0x2000.inv() } }
                    "clearFlags" -> args.getOrNull(1)?.let { edit.forceIntArg(i, it) { v -> v or 0x2000 } }
                    "setFlags" -> {
                        args.getOrNull(1)?.let { edit.forceIntArg(i, it) { v -> v and 0x2000.inv() } }
                        if (ref.parameterTypes.size >= 2 && ref.parameterTypes[1] == "I") {
                            args.getOrNull(2)?.let { edit.forceIntArg(i, it) { v -> v and 0x2000.inv() } }
                        }
                    }
                }
            }
        }
    }

    private data class OfflineRedirect(val method: String, val params: List<String>)

    private fun offlineRedirect(owner: String, ref: MethodReference, mockWifi: Boolean): OfflineRedirect? {
        fun pick(mock: String, offline: String?, params: List<String>): OfflineRedirect? {
            val name = if (mockWifi) mock else offline ?: return null
            return OfflineRedirect(name, params)
        }
        fun instance(mock: String, offline: String?, extra: List<String> = emptyList()) =
            pick(mock, offline, listOf(owner) + extra)
        return when (owner) {
            "Landroid/content/Context;" -> when {
                ref.name == "getSystemService" && ref.parameterTypes == listOf("Ljava/lang/String;") ->
                    pick("getSystemService", "getSystemService", listOf(owner, "Ljava/lang/String;"))
                ref.name == "getSystemService" && ref.parameterTypes == listOf("Ljava/lang/Class;") ->
                    pick("getSystemService", "getSystemService", listOf(owner, "Ljava/lang/Class;"))
                else -> null
            }
            "Landroid/net/ConnectivityManager;" -> when (ref.name) {
                "getActiveNetworkInfo" -> instance("getActiveNetworkInfo", "getActiveNetworkInfoOffline")
                "isActiveNetworkMetered" -> instance("isActiveNetworkMetered", "isActiveNetworkMeteredOffline")
                "getActiveNetwork" -> instance("getActiveNetwork", "getActiveNetworkOffline")
                "getNetworkInfo" -> instance("getNetworkInfo", "getNetworkInfoOffline", listOf("Landroid/net/Network;"))
                "getLinkProperties" -> instance("getLinkProperties", "getLinkPropertiesOffline", listOf("Landroid/net/Network;"))
                "getAllNetworks" -> instance("getAllNetworks", "getAllNetworksOffline")
                "getAllNetworkInfo" -> instance("getAllNetworkInfo", "getAllNetworkInfoOffline")
                "getNetworkCapabilities" -> instance("getNetworkCapabilities", "getNetworkCapabilitiesOffline", listOf("Landroid/net/Network;"))
                "registerBestMatchingNetworkCallback" -> instance("registerBestMatchingNetworkCallback", null,
                    listOf("Landroid/net/NetworkRequest;", "Landroid/net/ConnectivityManager\$NetworkCallback;", "Landroid/os/Handler;"))
                "registerDefaultNetworkCallback" -> if (ref.parameterTypes.size == 2)
                    instance("registerDefaultNetworkCallback", null, listOf("Landroid/net/ConnectivityManager\$NetworkCallback;", "Landroid/os/Handler;"))
                    else instance("registerDefaultNetworkCallback", null, listOf("Landroid/net/ConnectivityManager\$NetworkCallback;"))
                "registerNetworkCallback" -> when {
                    ref.parameterTypes == listOf("Landroid/net/NetworkRequest;", "Landroid/app/PendingIntent;") ->
                        instance("registerNetworkCallback", null, listOf("Landroid/net/NetworkRequest;", "Landroid/app/PendingIntent;"))
                    ref.parameterTypes.size == 2 ->
                        instance("registerNetworkCallback", null, listOf("Landroid/net/NetworkRequest;", "Landroid/net/ConnectivityManager\$NetworkCallback;"))
                    ref.parameterTypes.size == 3 ->
                        instance("registerNetworkCallback", null, listOf("Landroid/net/NetworkRequest;", "Landroid/net/ConnectivityManager\$NetworkCallback;", "Landroid/os/Handler;"))
                    else -> null
                }
                "requestNetwork" -> when {
                    ref.parameterTypes == listOf("Landroid/net/NetworkRequest;", "Landroid/app/PendingIntent;") ->
                        instance("requestNetwork", null, listOf("Landroid/net/NetworkRequest;", "Landroid/app/PendingIntent;"))
                    ref.parameterTypes.size == 2 ->
                        instance("requestNetwork", null, listOf("Landroid/net/NetworkRequest;", "Landroid/net/ConnectivityManager\$NetworkCallback;"))
                    ref.parameterTypes.size == 3 && ref.parameterTypes[2] == "I" ->
                        instance("requestNetwork", null, listOf("Landroid/net/NetworkRequest;", "Landroid/net/ConnectivityManager\$NetworkCallback;", "I"))
                    ref.parameterTypes.size == 3 ->
                        instance("requestNetwork", null, listOf("Landroid/net/NetworkRequest;", "Landroid/net/ConnectivityManager\$NetworkCallback;", "Landroid/os/Handler;"))
                    ref.parameterTypes.size == 4 ->
                        instance("requestNetwork", null, listOf("Landroid/net/NetworkRequest;", "Landroid/net/ConnectivityManager\$NetworkCallback;", "Landroid/os/Handler;", "I"))
                    else -> null
                }
                "unregisterNetworkCallback" -> when (ref.parameterTypes) {
                    listOf("Landroid/app/PendingIntent;") -> instance("unregisterNetworkCallback", null, listOf("Landroid/app/PendingIntent;"))
                    else -> instance("unregisterNetworkCallback", null, listOf("Landroid/net/ConnectivityManager\$NetworkCallback;"))
                }
                else -> null
            }
            "Landroid/net/NetworkCapabilities;" -> when (ref.name) {
                "hasTransport" -> instance("hasTransport", "hasTransportOffline", listOf("I"))
                "hasCapability" -> instance("hasCapability", "hasCapabilityOffline", listOf("I"))
                else -> null
            }
            "Landroid/net/NetworkInfo;" -> when (ref.name) {
                "isConnected" -> instance("isConnected", "isConnectedOffline")
                "isConnectedOrConnecting" -> instance("isConnectedOrConnecting", "isConnectedOrConnectingOffline")
                "isAvailable" -> instance("isAvailable", "isAvailableOffline")
                "getState" -> instance("getState", "getStateOffline")
                "getDetailedState" -> instance("getDetailedState", "getDetailedStateOffline")
                else -> null
            }
            "Landroid/net/wifi/WifiManager;" -> when (ref.name) {
                "getScanResults" -> instance("getScanResults", "getScanResultsOffline")
                "getConnectionInfo" -> instance("getConnectionInfo", "getConnectionInfoOffline")
                "getDhcpInfo" -> instance("getDhcpInfo", "getDhcpInfoOffline")
                "isWifiEnabled" -> instance("isWifiEnabled", "isWifiEnabledOffline")
                "getWifiState" -> instance("getWifiState", "getWifiStateOffline")
                "startScan" -> instance("startScan", "startScanOffline")
                "getConfiguredNetworks" -> instance("getConfiguredNetworks", "getConfiguredNetworksOffline")
                else -> null
            }
            "Ljava/net/NetworkInterface;" -> when (ref.name) {
                "getNetworkInterfaces" -> pick("getNetworkInterfaces", "getNetworkInterfacesOffline", emptyList())
                "getByName" -> pick("getByName", "getByNameOffline", listOf("Ljava/lang/String;"))
                "getByInetAddress" -> pick("getByInetAddress", "getByInetAddressOffline", listOf("Ljava/net/InetAddress;"))
                "getByIndex" -> pick("getByIndex", "getByIndexOffline", listOf("I"))
                else -> null
            }
            "Ljava/net/InetAddress;" -> when (ref.name) {
                "getByName" -> pick("resolveHost", "resolveHostOffline", listOf("Ljava/lang/String;"))
                "getAllByName" -> pick("resolveAllHosts", "resolveAllHostsOffline", listOf("Ljava/lang/String;"))
                else -> null
            }
            "Ljava/net/Socket;" -> if (ref.name == "connect") {
                if (ref.parameterTypes.size == 1) instance("socketConnect", "socketConnectOffline", listOf("Ljava/net/SocketAddress;"))
                else instance("socketConnect", "socketConnectOffline", listOf("Ljava/net/SocketAddress;", "I"))
            } else null
            "Ljava/net/DatagramSocket;" -> when (ref.name) {
                "connect" -> if (ref.parameterTypes.size == 2) instance("datagramConnect", "datagramConnectOffline", listOf("Ljava/net/InetAddress;", "I"))
                    else instance("datagramConnect", "datagramConnectOffline", listOf("Ljava/net/SocketAddress;"))
                "send" -> instance("datagramSend", "datagramSendOffline", listOf("Ljava/net/DatagramPacket;"))
                else -> null
            }
            else -> null
        }
    }

    private fun forceOffline(edit: MethodEdit) {
        val mockWifi = opt.mockWifi
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            val target = offlineRedirect(ref.definingClass, ref, mockWifi) ?: continue
            val newRef = ImmutableMethodReference(HELPER_PKG + "SpoofWifiPatch;", target.method, target.params, ref.returnType)
            val newOpcode = when (ins) {
                is org.jf.dexlib2.iface.instruction.formats.Instruction3rc -> Opcode.INVOKE_STATIC_RANGE
                else -> Opcode.INVOKE_STATIC
            }
            edit.retargetInvoke(i, newOpcode, newRef)
        }
    }

    private fun spoofInstallSource(edit: MethodEdit) {
        val installer = opt.installerPackageName
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            val owner = ref.definingClass
            val isStringSource =
                (owner == "Landroid/content/pm/PackageManager;" && ref.name == "getInstallerPackageName" &&
                    ref.parameterTypes == listOf("Ljava/lang/String;") && ref.returnType == "Ljava/lang/String;") ||
                (owner == "Landroid/content/pm/InstallSourceInfo;" && ref.parameterTypes.isEmpty() &&
                    ref.name in setOf(
                        "getInitiatingPackageName", "getInstallingPackageName",
                        "getOriginatingPackageName", "getUpdateOwnerPackageName",
                    ) && ref.returnType == "Ljava/lang/String;") ||
                (owner == "Landroid/content/pm/PackageInstaller\$SessionInfo;" && ref.parameterTypes.isEmpty() &&
                    ref.name in setOf(
                        "getInstallerPackageName", "getInstallInitiatingPackageName",
                        "getInstallOriginatingPackageName",
                    ) && ref.returnType == "Ljava/lang/String;")
            val isIntSource = owner == "Landroid/content/pm/InstallSourceInfo;" &&
                ref.name == "getPackageSource" && ref.parameterTypes.isEmpty() && ref.returnType == "I"
            when {
                isStringSource -> {
                    val next = edit.insns.getOrNull(i + 1)
                    if (next?.opcode == Opcode.MOVE_RESULT_OBJECT) {
                        val dest = (next as OneRegisterInstruction).registerA
                        edit.replaceOne(i + 1, ImmutableInstruction21c(Opcode.CONST_STRING, dest, ImmutableStringReference(installer)))
                    }
                }
                isIntSource -> {
                    val next = edit.insns.getOrNull(i + 1)
                    if (next?.opcode == Opcode.MOVE_RESULT) {
                        val dest = (next as OneRegisterInstruction).registerA
                        edit.replaceOne(i + 1, ImmutableInstruction11n(Opcode.CONST_4, dest, 2))
                    }
                }
            }
        }
    }

    private fun spoofDeviceIdentity(edit: MethodEdit) {
        val values = config.spoofValues
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            // Build static fields -> const-string (same 2-unit size).
            if (ins.opcode == Opcode.SGET_OBJECT) {
                val field = instructionField(ins) ?: continue
                if (field.definingClass == "Landroid/os/Build;" && opt.enableDevice) {
                    val replacement = when (field.name) {
                        "MANUFACTURER" -> values.deviceManufacturer
                        "BRAND" -> values.deviceBrand
                        "MODEL" -> values.deviceModel
                        "DEVICE" -> values.deviceCodename
                        "FINGERPRINT" -> values.deviceFingerprint
                        "PRODUCT" -> values.deviceCodename
                        "HARDWARE" -> values.deviceCodename
                        "BOARD" -> values.deviceCodename
                        "DISPLAY" -> "AP4A.${values.deviceCodename}"
                        "BOOTLOADER" -> "unknown"
                        "ID" -> "AP4A"
                        else -> null
                    } ?: continue
                    val reg = (ins as OneRegisterInstruction).registerA
                    edit.replaceOne(i, ImmutableInstruction21c(Opcode.CONST_STRING, reg, ImmutableStringReference(replacement)))
                }
                if (field.definingClass == "Landroid/os/Build\$VERSION;" && opt.spoofVersion && field.name == "RELEASE") {
                    val reg = (ins as OneRegisterInstruction).registerA
                    edit.replaceOne(i, ImmutableInstruction21c(Opcode.CONST_STRING, reg, ImmutableStringReference("15")))
                }
                continue
            }
            if (ins.opcode == Opcode.SGET && instructionField(ins)?.definingClass == "Landroid/os/Build\$VERSION;" &&
                opt.spoofSdk && instructionField(ins)?.name == "SDK_INT") {
                val reg = (ins as OneRegisterInstruction).registerA
                edit.replaceOne(i, ImmutableInstruction21s(Opcode.CONST_16, reg, 35))
                continue
            }
            val ref = instructionRef(ins) ?: continue
            val owner = ref.definingClass
            // Settings.Secure/System android_id
            if (ref.name == "getString" && owner in setOf("Landroid/provider/Settings\$Secure;", "Landroid/provider/Settings\$System;") &&
                ref.parameterTypes == listOf("Landroid/content/ContentResolver;", "Ljava/lang/String;") &&
                ref.returnType == "Ljava/lang/String;") {
                val args = argRegisters(ins) ?: continue
                val keyReg = args.lastOrNull() ?: continue
                val keyIdx = findDefinition(edit.insns, i, keyReg)
                val key = keyIdx?.let { instructionString(edit.insns[it]) }
                if (key == "android_id") {
                    if (opt.enableAndroidId) edit.replaceStringResult(i, values.androidId)
                    continue
                }
            }
            // MAC addresses
            if (ref.name == "getMacAddress" && owner == "Landroid/net/wifi/WifiInfo;" && ref.returnType == "Ljava/lang/String;") {
                if (opt.enableMac) edit.replaceStringResult(i, values.mac)
                continue
            }
            if (ref.name == "getAddress" && owner == "Landroid/bluetooth/BluetoothAdapter;" && ref.returnType == "Ljava/lang/String;") {
                if (opt.enableMac) edit.replaceStringResult(i, values.mac)
                continue
            }
            if (ref.name == "getHardwareAddress" && owner == "Ljava/net/NetworkInterface;" && ref.returnType == "[B") {
                if (opt.enableMac) {
                    // null is better than the real hardware address for identity spoofing
                    val next = edit.insns.getOrNull(i + 1)
                    if (next?.opcode == Opcode.MOVE_RESULT_OBJECT) {
                        val dest = (next as OneRegisterInstruction).registerA
                        edit.replaceRange(i, 2, listOf(
                            ImmutableInstruction11n(Opcode.CONST_4, dest, 0),
                            ImmutableInstruction10x(Opcode.NOP),
                            ImmutableInstruction10x(Opcode.NOP),
                            ImmutableInstruction10x(Opcode.NOP),
                        ))
                    }
                }
                continue
            }
            // Device serial / radio
            if (ref.name == "getSerial" && owner == "Landroid/os/Build;" && ref.returnType == "Ljava/lang/String;") {
                if (opt.enableDevice) edit.replaceStringResult(i, values.serial)
                continue
            }
            if (ref.name == "getRadioVersion" && owner == "Landroid/os/Build;" && ref.returnType == "Ljava/lang/String;") {
                if (opt.enableDevice) edit.replaceStringResult(i, values.radioVersion)
                continue
            }
            // SIM / telephony string getters
            if (opt.enableSim && owner == "Landroid/telephony/TelephonyManager;" && ref.returnType == "Ljava/lang/String;") {
                val value = when (ref.name) {
                    "getSimOperator" -> values.simOperator
                    "getSimOperatorName", "getSimCarrierIdName" -> values.simOperatorName
                    "getSimCountryIso", "getNetworkCountryIso" -> values.simCountry
                    "getSimSerialNumber" -> values.simSerial
                    "getSubscriberId" -> values.subscriberId
                    "getLine1Number" -> values.line1Number
                    "getDeviceId", "getImei", "getMeid" -> values.deviceId
                    else -> null
                }
                if (value != null) { edit.replaceStringResult(i, value); continue }
            }
            if (opt.enableSim && owner == "Landroid/telephony/SubscriptionInfo;" && ref.returnType == "Ljava/lang/String;") {
                val value = when (ref.name) {
                    "getIccId" -> values.simSerial
                    "getCarrierName", "getDisplayName" -> values.simOperatorName
                    "getCountryIso" -> values.simCountry
                    "getMccString" -> values.mcc
                    "getMncString" -> values.mnc
                    else -> null
                }
                if (value != null) { edit.replaceStringResult(i, value); continue }
            }
            if (opt.enableSim && owner in setOf("Landroid/telephony/TelephonyManager;", "Landroid/telephony/SubscriptionInfo;") &&
                ref.returnType == "I" && ref.name.contains("State", true)) {
                edit.replaceIntResult(i, 5) // SIM_STATE_READY / service state home
                continue
            }
            // SystemProperties get / getBoolean etc for telephony keys
            if (opt.enableSim && owner == "Landroid/os/SystemProperties;" && ref.returnType == "Ljava/lang/String;") {
                val args = argRegisters(ins) ?: continue
                val keyReg = args.lastOrNull() ?: continue
                val keyIdx = findDefinition(edit.insns, i, keyReg)
                val key = keyIdx?.let { instructionString(edit.insns[it]) }.orEmpty()
                val value = when {
                    key.contains("gsm.sim.operator.alpha") || key.contains("gsm.operator.alpha") -> values.simOperatorName
                    key.contains("gsm.sim.operator.iso-country") || key.contains("gsm.operator.iso-country") -> values.simCountry
                    key.contains("gsm.sim.operator.numeric") || key.contains("gsm.operator.numeric") -> values.simOperator
                    key.contains("ril.serialnumber") || key.contains("ro.serialno") -> values.simSerial
                    key.contains("ro.product.manufacturer") && opt.enableDevice -> values.deviceManufacturer
                    key.contains("ro.product.brand") && opt.enableDevice -> values.deviceBrand
                    key.contains("ro.product.model") && opt.enableDevice -> values.deviceModel
                    key.contains("ro.product.device") && opt.enableDevice -> values.deviceCodename
                    key.contains("ro.build.fingerprint") && opt.enableDevice -> values.deviceFingerprint
                    key.contains("ro.build.tags") && opt.spoofBuild -> "test-keys"
                    else -> null
                }
                if (value != null) edit.replaceStringResult(i, value)
                continue
            }
        }
    }

    private fun customFont(edit: MethodEdit) {
        val family = opt.fontFamily
        val field = when (family) {
            "monospace" -> "MONOSPACE"
            "serif" -> "SERIF"
            else -> "SANS_SERIF"
        }
        val typeface = "Landroid/graphics/Typeface;"
        val staticFields = setOf("DEFAULT", "DEFAULT_BOLD", "SANS_SERIF", "SERIF", "MONOSPACE")
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            if (ins.opcode == Opcode.SGET_OBJECT) {
                val f = instructionField(ins) ?: continue
                if (f.definingClass == typeface && f.name in staticFields) {
                    edit.replaceOne(i, ImmutableInstruction21c(Opcode.SGET_OBJECT,
                        (ins as OneRegisterInstruction).registerA,
                        ImmutableFieldReference(typeface, field, typeface)))
                }
                continue
            }
            val ref = instructionRef(ins) ?: continue
            if (ref.definingClass == typeface && ref.name == "create" &&
                ref.parameterTypes == listOf("Ljava/lang/String;", "I") &&
                ref.returnType == typeface) {
                val args = argRegisters(ins) ?: continue
                val familyReg = args.getOrNull(0) ?: continue
                for (j in i - 1 downTo 0) {
                    val old = edit.insns[j]
                    if (writesRegister(old, familyReg)) {
                        if (old.opcode == Opcode.CONST_STRING || old.opcode == Opcode.CONST_STRING_JUMBO) {
                            edit.replaceOne(j, ImmutableInstruction21c(Opcode.CONST_STRING, familyReg, ImmutableStringReference(family)))
                        }
                        break
                    }
                    if (old.opcode.name.startsWith("IF_") || old.opcode == Opcode.GOTO ||
                        old.opcode == Opcode.RETURN || old.opcode == Opcode.RETURN_OBJECT) break
                }
            }
        }
    }

    private fun forceRefreshRate(edit: MethodEdit) {
        if (!opt.patchSurface) return
        val bits = java.lang.Float.floatToIntBits(opt.targetHz.toFloat())
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            if (ref.definingClass == "Landroid/view/Surface;" && ref.name == "setFrameRate" &&
                ref.parameterTypes.isNotEmpty() && ref.parameterTypes[0] == "F") {
                val args = argRegisters(ins) ?: continue
                val rateReg = args.getOrNull(1) ?: continue
                val idx = findDefinition(edit.insns, i, rateReg) ?: continue
                val old = edit.insns[idx]
                val replacement: Instruction? = when (old.opcode) {
                    Opcode.CONST_HIGH16 -> if ((bits and 0xFFFF) == 0) ImmutableInstruction21ih(Opcode.CONST_HIGH16, rateReg, bits) else null
                    Opcode.CONST_16, Opcode.CONST_4, Opcode.CONST -> {
                        if (old.codeUnits == 3) ImmutableInstruction31i(Opcode.CONST, rateReg, bits)
                        else if (old.codeUnits == 2 && (bits and 0xFFFF) == 0) ImmutableInstruction21ih(Opcode.CONST_HIGH16, rateReg, bits)
                        else null
                    }
                    Opcode.MOVE_RESULT -> null
                    else -> null
                }
                if (replacement != null && replacement.codeUnits == old.codeUnits) edit.replaceOne(idx, replacement)
            }
        }
    }

    private fun skipSplashDelays(edit: MethodEdit) {
        if (!opt.convertDelays) return
        val cd = edit.classDef
        val superName = cd.superclass ?: return
        // Morphe processSplashClass: class name contains splash/launch/... AND extends Activity/Fragment.
        val splashClass = splashClassRegex.containsMatchIn(cd.type) &&
            (superName.contains("Activity") || superName.contains("Fragment"))
        if (!splashClass) return
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            if (ref.definingClass == "Ljava/lang/Thread;" && ref.name == "sleep") {
                edit.nopRange(i, 1)
                continue
            }
            val isPost = (ref.name == "postDelayed" || ref.name == "postAtTime") &&
                (ref.definingClass == "Landroid/os/Handler;" || ref.definingClass == "Landroid/view/View;")
            if (isPost) {
                val args = argRegisters(ins) ?: continue
                val runnable = args.getOrNull(1) ?: continue // args[0] is receiver (Handler/View)
                val runRef = ImmutableMethodReference("Ljava/lang/Runnable;", "run", emptyList(), "V")
                val newInvoke = ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, runnable, 0, 0, 0, 0, runRef)
                // replace original invoke (3 units) with run() invoke; then move-result -> const/4 1
                if (edit.replaceOne(i, newInvoke)) {
                    val next = edit.insns.getOrNull(i + 1)
                    if (next?.opcode == Opcode.MOVE_RESULT) {
                        val dest = (next as OneRegisterInstruction).registerA
                        edit.replaceOne(i + 1, ImmutableInstruction11n(Opcode.CONST_4, dest, 1))
                    }
                }
            }
        }
    }

    private fun stripVpn(edit: MethodEdit) {
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            if (ref.definingClass == "Landroid/net/NetworkCapabilities;" && ref.name == "hasTransport" &&
                ref.parameterTypes == listOf("I") && ref.returnType == "Z") {
                val args = argRegisters(ins) ?: continue
                val arg = args.getOrNull(1) ?: continue
                val idx = findDefinition(edit.insns, i, arg)
                val value = idx?.let { constNarrow(edit.insns[it]) }
                if (value == 4) edit.replaceBooleanResult(i, false)
                continue
            }
            if (ref.definingClass == "Landroid/net/NetworkCapabilities;" && ref.name == "hasCapability" &&
                ref.parameterTypes == listOf("I") && ref.returnType == "Z") {
                val args = argRegisters(ins) ?: continue
                val arg = args.getOrNull(1) ?: continue
                val idx = findDefinition(edit.insns, i, arg)
                val value = idx?.let { constNarrow(edit.insns[it]) }
                if (value == 15) edit.replaceBooleanResult(i, true)
                continue
            }
        }
        if (opt.stripInterfaceChecks) {
            for (i in edit.insns.indices.reversed()) {
                if (!edit.isAlive()) return
                val old = edit.insns[i]
                if (old.opcode == Opcode.CONST_STRING) {
                    val ref = (old as ReferenceInstruction).reference as? StringReference ?: continue
                    if (ref.string in TUN_NAMES) {
                        val reg = (old as OneRegisterInstruction).registerA
                        edit.replaceOne(i, ImmutableInstruction21c(Opcode.CONST_STRING, reg, ImmutableStringReference("zzz")))
                    }
                }
            }
        }
    }

    /** Scans backward up to [window] instructions for a const-string, like Morphe's DRM prop lookup. */
    private fun nearbyString(insns: List<Instruction>, before: Int, window: Int = 5): String? {
        for (j in before downTo maxOf(0, before - window)) {
            val s = instructionString(insns[j])
            if (s != null) return s
        }
        return null
    }

    private fun spoofDrm(edit: MethodEdit) {
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            if (ref.definingClass == "Landroid/media/MediaDrm;" && ref.name == "getPropertyString" &&
                ref.returnType == "Ljava/lang/String;") {
                val keyReg = argRegisters(ins)?.lastOrNull() ?: continue
                val key = findDefinition(edit.insns, i, keyReg)?.let { instructionString(edit.insns[it]) }
                    ?: nearbyString(edit.insns, i - 1)
                val value = when (key) {
                    "securityLevel" -> opt.securityLevel
                    "hdcpLevel", "maxHdcpLevel" -> opt.hdcpLevel
                    else -> null
                }
                if (value != null) edit.replaceStringResult(i, value)
                continue
            }
            if (ref.definingClass == "Landroid/media/MediaDrm;" && ref.name == "getPropertyByteArray" &&
                ref.returnType == "[B") {
                val keyReg = argRegisters(ins)?.lastOrNull() ?: continue
                val key = findDefinition(edit.insns, i, keyReg)?.let { instructionString(edit.insns[it]) }
                    ?: nearbyString(edit.insns, i - 1)
                if (key in setOf("provisioningUniqueId", "deviceUniqueId")) {
                    val next = edit.insns.getOrNull(i + 1)
                    if (next?.opcode == Opcode.MOVE_RESULT_OBJECT) {
                        val dest = (next as OneRegisterInstruction).registerA
                        // invoke (3) + move-result-object (1) = 4 units -> empty byte[] (3 units + nop).
                        val replacement = listOf<Instruction>(
                            ImmutableInstruction11n(Opcode.CONST_4, dest, 0),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, dest, dest,
                                ImmutableTypeReference("[B")),
                            ImmutableInstruction10x(Opcode.NOP),
                        )
                        edit.replaceRange(i, 2, replacement)
                    }
                }
                continue
            }
            if (ref.definingClass == "Landroid/media/MediaDrm;" && ref.name == "isCryptoSchemeSupported" &&
                ref.returnType == "Z") {
                edit.replaceBooleanResult(i, true)
                continue
            }
        }
    }

    private fun fixFirebase(edit: MethodEdit) {
        val sha1 = config.certificateSha1 ?: opt.manualCertSha1?.uppercase() ?: return
        if (edit.method.name == "getFingerprintHashForPackage" && edit.method.returnType == "Ljava/lang/String;") {
            edit.returnString(sha1)
            return
        }
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            if (ref.name == "addRequestProperty" || ref.name == "setRequestProperty") {
                // Only inside openHttpUrlConnection-like methods carrying X-Android-Cert.
                val hasCertHeader = edit.insns.any { instructionString(it) == "X-Android-Cert" }
                if (!hasCertHeader) continue
                val args = argRegisters(ins) ?: continue
                if (args.size < 3) continue // receiver, header, value
                val valueReg = args[2]
                val idx = findDefinition(edit.insns, i, valueReg) ?: continue
                val old = edit.insns[idx]
                if (old.opcode == Opcode.CONST_STRING) {
                    val reg = (old as OneRegisterInstruction).registerA
                    edit.replaceOne(idx, ImmutableInstruction21c(Opcode.CONST_STRING, reg, ImmutableStringReference(sha1)))
                } else if (old.opcode == Opcode.MOVE_RESULT_OBJECT && idx > 0) {
                    // replace preceding invoke + move-result with const-string dest
                    val invokeIdx = idx - 1
                    val invoke = edit.insns[invokeIdx]
                    val total = invoke.codeUnits + old.codeUnits
                    val replacement = ArrayList<Instruction>()
                    replacement += ImmutableInstruction21c(Opcode.CONST_STRING, valueReg, ImmutableStringReference(sha1))
                    replacement += nopList(total - 2)
                    if (replacement.sumOf { it.codeUnits } == total) edit.replaceRange(invokeIdx, 2, replacement)
                }
            }
        }
    }

    private fun gmsStrings(edit: MethodEdit) {
        val vendor = UniversalManifestSupport.normalizeGmsVendor(opt.gmsCoreVendor)
        val group = UniversalManifestSupport.gmsVendorGroup(vendor)
        val c2dm = if (!vendor.contains("microg") && !vendor.startsWith("com.google")) "$group.android.c2dm" else null
        val locationFrom = "com.google.android.location.internal.GoogleLocationManagerService.START"
        val locationTo = if (vendor == "com.google.android.gms" || vendor.startsWith("org.microg.gms")) locationFrom
            else locationFrom.replace("com.google", group)
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val old = edit.insns[i]
            if (old.opcode == Opcode.CONST_STRING) {
                val ref = (old as ReferenceInstruction).reference as? StringReference ?: continue
                val value = ref.string
                val replacement = gmsStringReplacement(value, vendor, group, c2dm, locationFrom, locationTo)
                if (replacement != null && replacement != value) {
                    val reg = (old as OneRegisterInstruction).registerA
                    edit.replaceOne(i, ImmutableInstruction21c(Opcode.CONST_STRING, reg, ImmutableStringReference(replacement)))
                }
            }
        }
    }

    private fun gmsStringReplacement(
        value: String,
        vendor: String,
        group: String,
        c2dm: String?,
        locationFrom: String,
        locationTo: String,
    ): String? {
        if (value == "com.google.android.gms" || value.startsWith("com.google.android.gms.")) {
            return vendor + value.removePrefix("com.google.android.gms")
        }
        if (value == "com.google.android.gsf" || value.startsWith("com.google.android.gsf.")) {
            return "$group.android.gsf" + value.removePrefix("com.google.android.gsf")
        }
        if (value == "com.google.android.c2dm" || value.startsWith("com.google.android.c2dm.")) {
            return "$group.android.c2dm" + value.removePrefix("com.google.android.c2dm")
        }
        if (value == locationFrom) return locationTo
        if (value in GMS_PERMISSIONS && !vendor.contains("microg") && !vendor.startsWith("com.google")) {
            return value.replace("com.google", group)
        }
        if (value.startsWith("com.google.android.gms.permission.") || value.startsWith("com.google.android.gms.auth.")) {
            return if (value in GMS_PERMISSIONS) value.replace("com.google", group) else value
        }
        return null
    }

    private fun cleanupDex(edit: MethodEdit) {
        if (!opt.stripLogging) return
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val ref = instructionRef(ins) ?: continue
            val isLog = ref.definingClass == "Landroid/util/Log;" && ref.name in LOG_METHODS &&
                ref.returnType == "I"
            val isPrint = ref.definingClass == "Ljava/lang/Throwable;" && ref.name == "printStackTrace" &&
                ref.returnType == "V"
            if (isLog) {
                val next = edit.insns.getOrNull(i + 1)
                if (next?.opcode == Opcode.MOVE_RESULT) {
                    val dest = (next as OneRegisterInstruction).registerA
                    edit.replaceRange(i, 2, listOf(
                        ImmutableInstruction11n(Opcode.CONST_4, dest, 0),
                        ImmutableInstruction10x(Opcode.NOP),
                        ImmutableInstruction10x(Opcode.NOP),
                        ImmutableInstruction10x(Opcode.NOP),
                    ))
                } else {
                    edit.nopRange(i, 1)
                }
            } else if (isPrint) {
                edit.nopRange(i, 1)
            }
        }
    }

    private fun spoofRootEnv(edit: MethodEdit) {
        val values = config.spoofValues
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            if (ins.opcode == Opcode.SGET_OBJECT) {
                val field = instructionField(ins) ?: continue
                if (field.definingClass == "Landroid/os/Build;" && opt.spoofBuild) {
                    val replacement = when (field.name) {
                        "TAGS" -> "test-keys"
                        "USER" -> "root"
                        "HOST" -> "buildbot"
                        "TYPE" -> "user"
                        else -> null
                    } ?: continue
                    val reg = (ins as OneRegisterInstruction).registerA
                    edit.replaceOne(i, ImmutableInstruction21c(Opcode.CONST_STRING, reg, ImmutableStringReference(replacement)))
                }
                continue
            }
            if (ins.opcode == Opcode.CONST_STRING) {
                val ref = (ins as ReferenceInstruction).reference as? StringReference ?: continue
                val value = ref.string
                val looksSu = value in SU_PATHS || value.endsWith("/su") || value == "su" ||
                    value.lowercase().contains("magisk") || value.lowercase().contains("superuser") ||
                    value.lowercase().contains("supersu")
                if (looksSu) {
                    val reg = (ins as OneRegisterInstruction).registerA
                    // Replace su path check strings with an impossible path, keeping size? The new
                    // string may be shorter/longer but const-string is always 2 units.
                    edit.replaceOne(i, ImmutableInstruction21c(Opcode.CONST_STRING, reg,
                        ImmutableStringReference("/system/bin/xtest_nonexistent_su")))
                }
                continue
            }
            val ref = instructionRef(ins) ?: continue
            if (ref.definingClass == "Ljava/io/File;" && ref.name in setOf("exists", "canExecute", "isFile", "isDirectory") &&
                ref.parameterTypes.isEmpty() && ref.returnType == "Z") {
                val hasSu = edit.insns.any { other ->
                    val s = instructionString(other) ?: return@any false
                    s in SU_PATHS || s.endsWith("/su")
                }
                if (hasSu) {
                    edit.replaceBooleanResult(i, true)
                }
            }
        }
        // plain `which su` method names
        val m = edit.method
        if (m.returnType == "Z" && (m.name.contains("su", true) && (m.name.contains("which", true) || m.name.contains("binary", true)))) {
            edit.returnBoolean(true)
        }
    }

    private fun changeVersionDex(edit: MethodEdit) {
        val cd = edit.classDef
        if (!cd.type.endsWith("/BuildConfig;")) return
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val ins = edit.insns[i]
            val field = instructionField(ins) ?: continue
            if (field.definingClass != cd.type) continue
            when (field.name) {
                "VERSION_NAME" -> if (opt.versionName != "Current" && ins.opcode == Opcode.SPUT_OBJECT) {
                    val valueReg = (ins as OneRegisterInstruction).registerA
                    val idx = findDefinition(edit.insns, i, valueReg)
                    if (idx != null) {
                        val old = edit.insns[idx]
                        if (old.opcode == Opcode.CONST_STRING) {
                            val reg = (old as OneRegisterInstruction).registerA
                            edit.replaceOne(idx, ImmutableInstruction21c(Opcode.CONST_STRING, reg, ImmutableStringReference(opt.versionName)))
                        }
                    }
                }
                "VERSION_CODE" -> if (opt.versionCode != "Current" && ins.opcode in setOf(Opcode.SPUT, Opcode.SPUT_BOOLEAN)) {
                    val code = opt.versionCode.toIntOrNull() ?: return
                    val valueReg = (ins as OneRegisterInstruction).registerA
                    val idx = findDefinition(edit.insns, i, valueReg)
                    if (idx != null) {
                        val old = edit.insns[idx]
                        val const = immutableConstLike(old, valueReg, code)
                        if (const != null && const.codeUnits == old.codeUnits) edit.replaceOne(idx, const)
                    }
                }
            }
        }
    }

    private fun changePackageDex(edit: MethodEdit) {
        val from = config.originalPackage
        val to = config.effectivePackage
        if (from == to) return
        for (i in edit.insns.indices.reversed()) {
            if (!edit.isAlive()) return
            val old = edit.insns[i]
            if (old.opcode == Opcode.CONST_STRING) {
                val ref = (old as ReferenceInstruction).reference as? StringReference ?: continue
                if (ref.string == from) {
                    edit.replaceOne(i, ImmutableInstruction21c(Opcode.CONST_STRING,
                        (old as OneRegisterInstruction).registerA, ImmutableStringReference(to)))
                }
            }
        }
    }

}

/** Small duplicate of the GMS vendor string helpers usable from the dex transformer. */
private object UniversalManifestSupport {
    fun gmsVendorGroup(vendor: String): String = when {
        vendor.endsWith(".android.gms") -> vendor.removeSuffix(".android.gms")
        vendor.endsWith(".manager") -> vendor.removeSuffix(".manager")
        else -> vendor
    }
    fun normalizeGmsVendor(vendor: String): String =
        if (vendor.endsWith(".android.gms") || vendor.endsWith(".manager") || vendor.endsWith(".gms")) vendor
        else "$vendor.android.gms"
}

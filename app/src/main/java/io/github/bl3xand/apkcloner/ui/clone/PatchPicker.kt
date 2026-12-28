package io.github.bl3xand.apkcloner.ui.clone

import android.content.Context
import com.google.android.material.R as MaterialR
import com.google.android.material.materialswitch.MaterialSwitch
import io.github.bl3xand.apkcloner.R
import io.github.bl3xand.apkcloner.clone.dex.PatchIds
import io.github.bl3xand.apkcloner.ui.Spacing
import io.github.bl3xand.apkcloner.ui.add
import io.github.bl3xand.apkcloner.ui.column
import io.github.bl3xand.apkcloner.ui.label
import io.github.bl3xand.apkcloner.ui.showSheet
import io.github.bl3xand.apkcloner.ui.switchRow

/** The patches a clone can be built with: a stable [id] for the metadata, and UI text. */
data class ClonePatch(
    val id: String,
    val label: String,
    val note: String,
    /** The switch cannot move while another patch implies this one; the row says whose it is. */
    val impliedBy: String? = null,
)

/**
 * What one flip of a patch's switch does to the set. The only rules are the lattice's own:
 * mimicry includes the signature substitution - switched on, it takes the substitution with it
 * and the substitution's own row is held on by it; switched off, the substitution falls back to
 * whatever the user leaves it at. Nothing else follows from anything: the ids a stored set may
 * hold that the picker offers no row for (an older set, a legacy bypass) ride along untouched,
 * and no combination is rewritten into another, so a set read by two readers at once cannot
 * disagree about what it says.
 *
 * Returns the next set and the ids whose rows must be shown as held (the substitution under
 * mimicry): a purely derived view of the same set, never a second source of truth.
 */
fun patchToggled(set: Set<String>, id: String, on: Boolean): Pair<Set<String>, Set<String>> {
    val current = set.toMutableSet()
    if (on) {
        current.add(id)
        if (id == PatchIds.MIMICRY) current.add(PatchIds.SPOOF_SIGNATURE)
    } else {
        current.remove(id)
    }
    val held = if (PatchIds.MIMICRY in current && PatchIds.SPOOF_SIGNATURE in current) {
        setOf(PatchIds.SPOOF_SIGNATURE)
    } else {
        emptySet()
    }
    return current.toSet() to held
}

/**
 * Lets the user pick the patches a clone is built with, in a sheet of its own - the same pattern
 * as the permissions picker. Every patch is opt-in; [onDone] gets the chosen patch ids once the
 * choice is confirmed. A stored set may hold ids the picker no longer offers a row for - they
 * ride along untouched, and keep building as they always did.
 */
fun Context.pickClonePatches(
    patches: List<ClonePatch>,
    chosen: Set<String>,
    onCancel: (() -> Unit)? = null,
    onDone: (Set<String>) -> Unit,
) {
    val current = chosen.toMutableSet()
    val held = mutableSetOf<String>()
    fun deriveHeld() {
        held.clear()
        // The rows a patch holds on arrive derived from the set, the same way every later
        // re-render derives them: one rule, one place.
        if (PatchIds.MIMICRY in current && PatchIds.SPOOF_SIGNATURE in current) held.add(PatchIds.SPOOF_SIGNATURE)
    }
    deriveHeld()
    val list = column(Spacing.SHEET)
    list.add(label(getString(R.string.clone_patches_hint), colorAttr = MaterialR.attr.colorOnSurfaceVariant))
    // The rows are built once; what a flip changes is read back into them, switch by switch,
    // so the sheet always shows the set as the one rule derives it - held rows included.
    val switches = HashMap<String, MaterialSwitch>()
    for (patch in patches) {
        val row = switchRow(patch.label, patch.id in current, patch.note, enabled = patch.impliedBy == null || patch.id !in held) { checked ->
            val (next, nowHeld) = patchToggled(current, patch.id, checked)
            current.clear()
            current.addAll(next)
            held.clear()
            held.addAll(nowHeld)
            patches.forEach { p ->
                switches[p.id]?.isChecked = p.id in current
                switches[p.id]?.isEnabled = p.impliedBy == null || p.id !in held
            }
        }
        (row.getChildAt(row.childCount - 1) as? MaterialSwitch)?.let { switches[patch.id] = it }
        list.add(row)
    }
    var done = false
    showSheet(
        getString(R.string.clone_patches), content = list,
        positive = getString(R.string.button_done), negative = getString(android.R.string.cancel),
        onDismiss = { if (!done) onCancel?.invoke() },
    ) {
        done = true
        onDone(current.toSet())
        true
    }
}

/** The label of the button that opens the picker: how many patches are on, if any. */
fun Context.clonePatchesLabel(on: Int, total: Int): String =
    if (on == 0) getString(R.string.clone_patches) else getString(R.string.clone_patches_on, on, total)

/**
 * Every patch the picker offers, in the order they are offered in. Four legacy switches first -
 * exit suppression, the package-name alias, the signature substitution, and mimicry - then the
 * universal Lustx / Morphe-custom patches, each opt-in and independent of the others. A stored
 * set may hold ids the picker no longer offers a row for - they ride along untouched.
 */
fun Context.clonePatches(): List<ClonePatch> = listOf(
    // PatchIds.BYPASS is kept for the metadata of clones made before this split; it is not
    // offered as a row - BYPASS is KEEP_ALIVE's subset.
    ClonePatch(
        id = PatchIds.KEEP_ALIVE,
        label = getString(R.string.clone_keep_alive),
        note = getString(R.string.clone_keep_alive_note),
    ),
    ClonePatch(
        id = PatchIds.RENAME_ALIAS,
        label = getString(R.string.clone_rename_alias),
        note = getString(R.string.clone_rename_alias_note),
    ),
    ClonePatch(
        id = PatchIds.SPOOF_SIGNATURE,
        label = getString(R.string.clone_spoof_signature),
        note = getString(R.string.clone_spoof_signature_note),
        impliedBy = PatchIds.MIMICRY,
    ),
    ClonePatch(
        id = PatchIds.MIMICRY,
        label = getString(R.string.clone_mimicry),
        note = getString(R.string.clone_mimicry_note),
    ),
    // ---- Universal patches (Lustx + Morphe-custom), adapted natively -----------------------
    ClonePatch(
        id = PatchIds.REMOVE_PAIR_IP,
        label = getString(R.string.clone_patch_remove_pair_ip),
        note = getString(R.string.clone_patch_remove_pair_ip_note),
    ),
    ClonePatch(
        id = PatchIds.ROOT_BEER_BYPASS,
        label = getString(R.string.clone_patch_root_beer_bypass),
        note = getString(R.string.clone_patch_root_beer_bypass_note),
    ),
    ClonePatch(
        id = PatchIds.SPOOF_ROOTED_ENVIRONMENT,
        label = getString(R.string.clone_patch_spoof_rooted_environment),
        note = getString(R.string.clone_patch_spoof_rooted_environment_note),
    ),
    ClonePatch(
        id = PatchIds.BYPASS_ROOT_EMULATOR,
        label = getString(R.string.clone_patch_bypass_root_emulator),
        note = getString(R.string.clone_patch_bypass_root_emulator_note),
    ),
    ClonePatch(
        id = PatchIds.ALLOW_TEXT_SELECTION,
        label = getString(R.string.clone_patch_allow_text_selection),
        note = getString(R.string.clone_patch_allow_text_selection_note),
    ),
    ClonePatch(
        id = PatchIds.ALLOW_SCREENSHOTS,
        label = getString(R.string.clone_patch_allow_screenshots),
        note = getString(R.string.clone_patch_allow_screenshots_note),
    ),
    ClonePatch(
        id = PatchIds.BYPASS_SCREENSHOT,
        label = getString(R.string.clone_patch_bypass_screenshot),
        note = getString(R.string.clone_patch_bypass_screenshot_note),
    ),
    ClonePatch(
        id = PatchIds.ALLOW_SCREEN_RECORDING,
        label = getString(R.string.clone_patch_allow_screen_recording),
        note = getString(R.string.clone_patch_allow_screen_recording_note),
    ),
    ClonePatch(
        id = PatchIds.BYPASS_SCREEN_RECORDING,
        label = getString(R.string.clone_patch_bypass_screen_recording),
        note = getString(R.string.clone_patch_bypass_screen_recording_note),
    ),
    ClonePatch(
        id = PatchIds.HIDE_APP_ICON,
        label = getString(R.string.clone_patch_hide_app_icon),
        note = getString(R.string.clone_patch_hide_app_icon_note),
    ),
    ClonePatch(
        id = PatchIds.RENAME_APP_LABEL,
        label = getString(R.string.clone_patch_rename_app_label),
        note = getString(R.string.clone_patch_rename_app_label_note),
    ),
    ClonePatch(
        id = PatchIds.DISABLE_BOOT_START,
        label = getString(R.string.clone_patch_disable_boot_start),
        note = getString(R.string.clone_patch_disable_boot_start_note),
    ),
    ClonePatch(
        id = PatchIds.SKIP_SPLASH,
        label = getString(R.string.clone_patch_skip_splash),
        note = getString(R.string.clone_patch_skip_splash_note),
    ),
    ClonePatch(
        id = PatchIds.CUSTOM_FONT,
        label = getString(R.string.clone_patch_custom_font),
        note = getString(R.string.clone_patch_custom_font_note),
    ),
    ClonePatch(
        id = PatchIds.FORCE_REFRESH_RATE,
        label = getString(R.string.clone_patch_force_refresh_rate),
        note = getString(R.string.clone_patch_force_refresh_rate_note),
    ),
    ClonePatch(
        id = PatchIds.HIDE_NAVIGATION_BAR,
        label = getString(R.string.clone_patch_hide_navigation_bar),
        note = getString(R.string.clone_patch_hide_navigation_bar_note),
    ),
    ClonePatch(
        id = PatchIds.SHOW_STATUS_BAR,
        label = getString(R.string.clone_patch_show_status_bar),
        note = getString(R.string.clone_patch_show_status_bar_note),
    ),
    ClonePatch(
        id = PatchIds.IMMERSIVE_FULLSCREEN,
        label = getString(R.string.clone_patch_immersive_fullscreen),
        note = getString(R.string.clone_patch_immersive_fullscreen_note),
    ),
    ClonePatch(
        id = PatchIds.TOAST_ON_LAUNCH,
        label = getString(R.string.clone_patch_toast_on_launch),
        note = getString(R.string.clone_patch_toast_on_launch_note),
    ),
    ClonePatch(
        id = PatchIds.CHANGE_VERSION,
        label = getString(R.string.clone_patch_change_version),
        note = getString(R.string.clone_patch_change_version_note),
    ),
    ClonePatch(
        id = PatchIds.CHANGE_PACKAGE_NAME,
        label = getString(R.string.clone_patch_change_package_name),
        note = getString(R.string.clone_patch_change_package_name_note),
    ),
    ClonePatch(
        id = PatchIds.FORCE_OFFLINE,
        label = getString(R.string.clone_patch_force_offline),
        note = getString(R.string.clone_patch_force_offline_note),
    ),
    ClonePatch(
        id = PatchIds.SPOOF_INSTALL_SOURCE,
        label = getString(R.string.clone_patch_spoof_install_source),
        note = getString(R.string.clone_patch_spoof_install_source_note),
    ),
    ClonePatch(
        id = PatchIds.SPOOF_DEVICE_IDENTITY,
        label = getString(R.string.clone_patch_spoof_device_identity),
        note = getString(R.string.clone_patch_spoof_device_identity_note),
    ),
    ClonePatch(
        id = PatchIds.SPOOF_DRM_LEVEL,
        label = getString(R.string.clone_patch_spoof_drm_level),
        note = getString(R.string.clone_patch_spoof_drm_level_note),
    ),
    ClonePatch(
        id = PatchIds.STRIP_VPN_CHECKS,
        label = getString(R.string.clone_patch_strip_vpn_checks),
        note = getString(R.string.clone_patch_strip_vpn_checks_note),
    ),
    ClonePatch(
        id = PatchIds.DISABLE_ADS,
        label = getString(R.string.clone_patch_disable_ads),
        note = getString(R.string.clone_patch_disable_ads_note),
    ),
    ClonePatch(
        id = PatchIds.REMOVE_RATE_US,
        label = getString(R.string.clone_patch_remove_rate_us),
        note = getString(R.string.clone_patch_remove_rate_us_note),
    ),
    ClonePatch(
        id = PatchIds.FORCED_UPDATE_BYPASS,
        label = getString(R.string.clone_patch_forced_update_bypass),
        note = getString(R.string.clone_patch_forced_update_bypass_note),
    ),
    ClonePatch(
        id = PatchIds.TELEMETRY_KILL,
        label = getString(R.string.clone_patch_telemetry_kill),
        note = getString(R.string.clone_patch_telemetry_kill_note),
    ),
    ClonePatch(
        id = PatchIds.UNIVERSAL_CLEANUP,
        label = getString(R.string.clone_patch_universal_cleanup),
        note = getString(R.string.clone_patch_universal_cleanup_note),
    ),
    ClonePatch(
        id = PatchIds.FIX_FIREBASE_CERT_HASH,
        label = getString(R.string.clone_patch_fix_firebase_cert_hash),
        note = getString(R.string.clone_patch_fix_firebase_cert_hash_note),
    ),
    ClonePatch(
        id = PatchIds.OVERRIDE_CERTIFICATE_PINNING,
        label = getString(R.string.clone_patch_override_certificate_pinning),
        note = getString(R.string.clone_patch_override_certificate_pinning_note),
    ),
    ClonePatch(
        id = PatchIds.CUSTOM_NETWORK_SECURITY_CONFIG,
        label = getString(R.string.clone_patch_custom_network_security_config),
        note = getString(R.string.clone_patch_custom_network_security_config_note),
    ),
    ClonePatch(
        id = PatchIds.PROVIDE_ORIGINAL_CERTIFICATE,
        label = getString(R.string.clone_patch_provide_original_certificate),
        note = getString(R.string.clone_patch_provide_original_certificate_note),
    ),
    ClonePatch(
        id = PatchIds.GMS_CORE_SUPPORT,
        label = getString(R.string.clone_patch_gms_core_support),
        note = getString(R.string.clone_patch_gms_core_support_note),
    ),
    ClonePatch(
        id = PatchIds.REMOVE_PRIVACY_PERMISSIONS,
        label = getString(R.string.clone_patch_remove_privacy_permissions),
        note = getString(R.string.clone_patch_remove_privacy_permissions_note),
    ),
    ClonePatch(
        id = PatchIds.STRIP_SENSITIVE_PERMISSIONS,
        label = getString(R.string.clone_patch_strip_sensitive_permissions),
        note = getString(R.string.clone_patch_strip_sensitive_permissions_note),
    ),
)
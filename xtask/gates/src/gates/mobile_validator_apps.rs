//! Static gate: Android Mobile validator, F-Droid reproducible APK
//! recipe, and iOS `MobileOpportunistic` validator.

use std::path::Path;

fn read_rel(root: &Path, rel: &str) -> Result<String, String> {
    let p = root.join(rel);
    std::fs::read_to_string(&p).map_err(|e| format!("cannot read `{rel}`: {e}"))
}

/// The source before its test module. A `#[cfg(test)]` on a single item
/// above the module (a test-only helper) does not end the production text.
fn strip_cfg_test(src: &str) -> &str {
    let module = [
        "#[cfg(test)]\nmod ",
        "#[cfg(test)]\npub mod ",
        "#[cfg(test)]\npub(crate) mod ",
    ]
    .iter()
    .filter_map(|m| src.find(m))
    .min();
    match module {
        Some(idx) => src.get(..idx).unwrap_or(src),
        None => src,
    }
}

/// The duty core both applications link through the FFI crate.
const DUTY_CORE: &str = "mobile/core/src/duty.rs";

/// What the duty core never lets a shell do: clear the thermal pause, hold
/// more than its class may, or fill the last free bytes of the phone.
const DUTY_REFUSALS: &[&str] = &[
    "\"mobile_thermal_pause_locked\"",
    "\"mobile_quota_above_class_cap\"",
    "\"mobile_free_space_floor\"",
];

fn check(root: &Path) -> Result<String, String> {
    let manifest = read_rel(root, "mobile/android/app/src/main/AndroidManifest.xml")?;
    if manifest.contains("REQUEST_IGNORE_BATTERY_OPTIMIZATIONS") {
        return Err(String::from(
            "`AndroidManifest.xml` must never declare `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`",
        ));
    }
    for required in [
        "FOREGROUND_SERVICE_SPECIAL_USE",
        "android:foregroundServiceType=\"specialUse\"",
        "android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE",
        "android:allowBackup=\"false\"",
    ] {
        if !manifest.contains(required) {
            return Err(format!(
                "`AndroidManifest.xml` missing required declaration `{required}`"
            ));
        }
    }

    let gradle = read_rel(root, "mobile/android/app/build.gradle.kts")?;
    for required in [
        "minSdk = 29",
        "targetSdk = 36",
        "ndkVersion = \"27.2.12479018\"",
        "includeInApk = false",
    ] {
        if !gradle.contains(required) {
            return Err(format!(
                "`mobile/android/app/build.gradle.kts` missing `{required}`"
            ));
        }
    }
    for banned in ["firebase", "play-services-ads", "crashlytics", "sentry"] {
        if gradle.to_ascii_lowercase().contains(banned) {
            return Err(format!(
                "`mobile/android/app/build.gradle.kts` links banned third-party SDK `{banned}`"
            ));
        }
    }

    let fdroid = read_rel(root, "mobile/android/fdroid/network.budlum.validator.yml")?;
    if !fdroid.contains("ndk: 27.2.12479018") {
        return Err(String::from(
            "`mobile/android/fdroid/network.budlum.validator.yml` must pin `ndk: 27.2.12479018`",
        ));
    }

    let plist = read_rel(root, "mobile/ios/Info.plist")?;
    for required in [
        "BGTaskSchedulerPermittedIdentifiers",
        "xyz.budlum.validator.audit",
        "<string>16.0</string>",
    ] {
        if !plist.contains(required) {
            return Err(format!("`mobile/ios/Info.plist` missing `{required}`"));
        }
    }

    let ios_engine = read_rel(
        root,
        "mobile/ios/Sources/BudlumValidator/OpportunisticValidatorEngine.swift",
    )?;
    for required in [
        "MobileOpportunistic",
        "maxQuotaBytes: UInt64 = 8 * gib",
        "requiresExternalPower: Bool = true",
        "isExcludedFromBackup = true",
    ] {
        if !ios_engine.contains(required) {
            return Err(format!(
                "`OpportunisticValidatorEngine.swift` missing `{required}`"
            ));
        }
    }

    let duty = read_rel(root, DUTY_CORE)?;
    let duty = strip_cfg_test(&duty);
    if let Some(missing) = DUTY_REFUSALS.iter().find(|code| !duty.contains(**code)) {
        return Err(format!("`{DUTY_CORE}` missing refusal `{missing}`"));
    }

    for doc in [
        "mobile/android/PLAY_DECLARATION.md",
        "mobile/ios/APP_STORE_REVIEW_NOTES.md",
    ] {
        if read_rel(root, doc)?.trim().is_empty() {
            return Err(format!("`{doc}` is empty"));
        }
    }

    Ok(String::from(
        "mobile-validator-apps OK: Android targetSdk 36 specialUse FGS, F-Droid NDK recipe, iOS MobileOpportunistic 8 GiB cap, and the refusals of the duty core verified.",
    ))
}

/// Run the gate against `root`.
///
/// # Errors
///
/// Returns an error string when any Android, F-Droid, or iOS invariant fails.
pub fn run(root: &Path) -> Result<String, String> {
    check(root)
}

/// Run positive and negative synthetic canary checks.
///
/// # Errors
///
/// Returns an error string if the positive fixture fails or any negative fixture passes.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-mobile-apps")?;
    let res = (|| -> Result<String, String> {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };

        let clean_manifest = "<manifest><uses-permission android:name=\"android.permission.FOREGROUND_SERVICE_SPECIAL_USE\"/><application android:allowBackup=\"false\"><service android:foregroundServiceType=\"specialUse\"><property android:name=\"android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE\"/></service></application></manifest>";
        let clean_gradle =
            "minSdk = 29\ntargetSdk = 36\nndkVersion = \"27.2.12479018\"\nincludeInApk = false\n";
        let clean_fdroid = "ndk: 27.2.12479018\n";
        let clean_plist = "<plist><key>BGTaskSchedulerPermittedIdentifiers</key><string>xyz.budlum.validator.audit</string><string>16.0</string></plist>";
        let clean_ios = "case mobileOpportunistic = \"MobileOpportunistic\"\npublic static let maxQuotaBytes: UInt64 = 8 * gib\nrequiresExternalPower: Bool = true\nisExcludedFromBackup = true\n";
        let clean_duty = format!("fn refusals() {{ {} }}\n", DUTY_REFUSALS.join(" "));

        put(
            "mobile/android/app/src/main/AndroidManifest.xml",
            clean_manifest,
        )?;
        put("mobile/android/app/build.gradle.kts", clean_gradle)?;
        put(
            "mobile/android/fdroid/network.budlum.validator.yml",
            clean_fdroid,
        )?;
        put("mobile/ios/Info.plist", clean_plist)?;
        put(
            "mobile/ios/Sources/BudlumValidator/OpportunisticValidatorEngine.swift",
            clean_ios,
        )?;
        put(DUTY_CORE, &clean_duty)?;
        put("mobile/android/PLAY_DECLARATION.md", "# Declaration\n")?;
        put("mobile/ios/APP_STORE_REVIEW_NOTES.md", "# Review Notes\n")?;

        check(&dir).map_err(|e| format!("clean canary failed: {e}"))?;

        // Negative canary 1: REQUEST_IGNORE_BATTERY_OPTIMIZATIONS must be rejected.
        put(
            "mobile/android/app/src/main/AndroidManifest.xml",
            &format!("{clean_manifest}\nREQUEST_IGNORE_BATTERY_OPTIMIZATIONS"),
        )?;
        if check(&dir).is_ok() {
            return Err(String::from(
                "negative canary 1 passed despite REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
            ));
        }
        put(
            "mobile/android/app/src/main/AndroidManifest.xml",
            clean_manifest,
        )?;

        // Negative canary 2: banned Firebase SDK in Gradle file must be rejected.
        put(
            "mobile/android/app/build.gradle.kts",
            &format!("{clean_gradle}\nimplementation(\"com.google.firebase:firebase-analytics\")"),
        )?;
        if check(&dir).is_ok() {
            return Err(String::from(
                "negative canary 2 passed despite banned Firebase SDK",
            ));
        }

        put("mobile/android/app/build.gradle.kts", clean_gradle)?;

        // Negative canary 3: a refusal only a test names is no refusal.
        put(
            DUTY_CORE,
            &format!("#[cfg(test)]\nmod tests {{ {clean_duty} }}\n"),
        )?;
        if check(&dir).is_ok() {
            return Err(String::from(
                "negative canary 3 passed without the refusals of the duty core",
            ));
        }

        Ok(String::from(
            "mobile-validator-apps canary OK: positive tree passed; 3 negative fixtures rejected.",
        ))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    res
}

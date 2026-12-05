//! Static gate: Android Mobile validator, F-Droid reproducible APK
//! recipe, and iOS `MobileOpportunistic` validator.

use std::path::Path;

fn read_rel(root: &Path, rel: &str) -> Result<String, String> {
    let p = root.join(rel);
    std::fs::read_to_string(&p).map_err(|e| format!("cannot read `{rel}`: {e}"))
}

fn strip_cfg_test(src: &str) -> &str {
    match src.find("#[cfg(test)]") {
        Some(idx) => src.get(..idx).unwrap_or(src),
        None => src,
    }
}

/// The validator app carries no `garden` application package: that layer is a
/// separate product, and a source file that names it does not compile here.
///
/// # Errors
///
/// A missing or unreadable Kotlin source tree, or a file naming the package.
fn refuse_garden_package(root: &Path) -> Result<(), String> {
    let kotlin_root = root.join("mobile/android/app/src");
    if !kotlin_root.is_dir() {
        return Err(format!(
            "the Kotlin source root `{}` does not exist; nothing under it would be checked",
            kotlin_root.display()
        ));
    }
    let mut stack = vec![kotlin_root];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| format!("cannot read `{}`: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "kt") {
                let body = std::fs::read_to_string(&path)
                    .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
                if body.contains("network.budlum.validator.garden") {
                    return Err(format!(
                        "`{}` references the `network.budlum.validator.garden` package, which \
                         is not part of the validator app",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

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
        "android.intent.category.LAUNCHER",
    ] {
        if !manifest.contains(required) {
            return Err(format!(
                "`AndroidManifest.xml` missing required declaration `{required}`"
            ));
        }
    }

    refuse_garden_package(root)?;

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

    let runtime_prod =
        strip_cfg_test(&read_rel(root, "src/registry/mobile_runtime.rs")?).to_string();
    for needle in [
        "MobileValidatorController",
        "run_ios_bg_processing_task",
        "verify_reproducible_apk_builds",
    ] {
        if !runtime_prod.contains(needle) {
            return Err(format!(
                "`src/registry/mobile_runtime.rs` missing `{needle}`"
            ));
        }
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
        "mobile-validator-apps OK: Android targetSdk 36 specialUse FGS, F-Droid NDK recipe, iOS MobileOpportunistic 8 GiB cap, and mobile runtime verified.",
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

        let clean_manifest = "<manifest><uses-permission android:name=\"android.permission.FOREGROUND_SERVICE_SPECIAL_USE\"/><application android:allowBackup=\"false\"><activity><intent-filter><category android:name=\"android.intent.category.LAUNCHER\"/></intent-filter></activity><service android:foregroundServiceType=\"specialUse\"><property android:name=\"android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE\"/></service></application></manifest>";
        let clean_gradle =
            "minSdk = 29\ntargetSdk = 36\nndkVersion = \"27.2.12479018\"\nincludeInApk = false\n";
        let clean_fdroid = "ndk: 27.2.12479018\n";
        let clean_plist = "<plist><key>BGTaskSchedulerPermittedIdentifiers</key><string>xyz.budlum.validator.audit</string><string>16.0</string></plist>";
        let clean_ios = "case mobileOpportunistic = \"MobileOpportunistic\"\npublic static let maxQuotaBytes: UInt64 = 8 * gib\nrequiresExternalPower: Bool = true\nisExcludedFromBackup = true\n";
        let clean_rt = "pub struct MobileValidatorController;\npub fn run_ios_bg_processing_task() {}\npub fn verify_reproducible_apk_builds() {}\n";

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
        put("src/registry/mobile_runtime.rs", clean_rt)?;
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

        // Negative canary 3: a manifest without a launcher activity must be rejected.
        put(
            "mobile/android/app/src/main/AndroidManifest.xml",
            &clean_manifest.replace("android.intent.category.LAUNCHER", "DEFAULT"),
        )?;
        if check(&dir).is_ok() {
            return Err(String::from(
                "negative canary 3 passed despite a manifest with no launcher activity",
            ));
        }
        put(
            "mobile/android/app/src/main/AndroidManifest.xml",
            clean_manifest,
        )?;

        // Negative canary 4: a Kotlin source naming the removed package must be rejected.
        put(
            "mobile/android/app/src/main/java/Stale.kt",
            "import network.budlum.validator.garden.GardenTheme\n",
        )?;
        if check(&dir).is_ok() {
            return Err(String::from(
                "negative canary 4 passed despite a reference to the removed garden package",
            ));
        }

        Ok(String::from(
            "mobile-validator-apps canary OK: positive tree passed; 4 negative fixtures rejected.",
        ))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    res
}

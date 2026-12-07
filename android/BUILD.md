# RMP v0.6 — Building the Android app

> **Honest status: the app has never been compiled here and never run
> on a phone.** There is no Android SDK on the machine where v0.6 was
> written, and no phone was available. What *was* compiled and tested
> here is the `:core` module (pure Kotlin/JVM, 126 tests — see below).
> The `:app` module (BLE + Wi-Fi Direct + UI) is written against the
> Android SDK 34 APIs and marked with `VERIFY IN ANDROID STUDIO`
> where a signature was uncertain. Build it in Android Studio and
> resolve those items before claiming anything works.

## What you need

- Android Studio (Hedgehog or newer) with Android SDK 34.
- JDK 17 (the Gradle toolchain is 17; the project was developed
  against Temurin 17.0.21).
- Two Android phones, API 26+ (Android 8.0), one with BLE and one
  with Wi-Fi Direct at minimum — ideally both with both radios.
- The Gradle wrapper downloads Gradle 8.5 on first run (internet
  required). There is no `gradlew` binary in the repo, only
  `gradle/wrapper/gradle-wrapper.properties`; run `./gradlew` from
  `android/` and let the wrapper fetch it, or open the `android/`
  folder in Android Studio and let it do the same.

## Build the core only (no Android SDK needed)

The `:core` module is pure Kotlin/JVM. It was built and tested here
with `kotlinc` directly (same versions as the Gradle files: Kotlin
1.9.22, JUnit 5.10.2):

```bash
# JDK 17 + kotlinc 1.9.22 + junit-platform-console-standalone 1.10.2
kotlinc -jvm-target 17 -d /tmp/rmp-build/main \
  core/src/main/kotlin/br/dev/scorpioncode/rmp/*.kt
kotlinc -jvm-target 17 \
  -cp "/tmp/rmp-build/main:junit-platform-console-standalone-1.10.2.jar" \
  -d /tmp/rmp-build/test \
  core/src/test/kotlin/br/dev/scorpioncode/rmp/*.kt
java -jar junit-platform-console-standalone-1.10.2.jar \
  --class-path "/tmp/rmp-build/main:/tmp/rmp-build/test:core/src/test/resources:/path/to/kotlin-stdlib.jar" \
  --scan-class-path /tmp/rmp-build/test
# Verified Dec/2026: 126 tests found, 126 successful, 0 failed.
# (kotlin-stdlib.jar is required on the runtime classpath — without
# it every test fails with NoClassDefFoundError: kotlin/jvm/internal/Intrinsics.)
```

In Android Studio the same tests run as the `:core` unit tests
(`./gradlew :core:test`). The Gradle build itself has **not** been
run anywhere yet — run it first and fix whatever it complains about
before trusting it.

## Build the app (Android Studio, SDK 34)

1. Open the `android/` folder in Android Studio (not the repo root).
2. Let it sync Gradle and download the SDK components it asks for.
3. Resolve every `VERIFY IN ANDROID STUDIO` marker in
   `app/src/main/java/br/dev/scorpioncode/rmp/transport/` and in
   `AndroidManifest.xml` (6 items: BLE `sendResponse` /
   `notifyCharacteristicChanged` / `writeCharacteristic` signatures,
   Wi-Fi Direct `EXTRA_WIFI_P2P_INFO` and `WifiP2pConfig` on API 34,
   and whether the foreground service also needs `dataSync`).
4. Add a launcher icon (Android Studio > Image Asset) and restore
   `android:icon="@mipmap/ic_launcher"` in the manifest (it was
   removed because `res/mipmap` is empty).
5. `./gradlew :app:assembleDebug`, install the APK on two phones.

## Regenerate the cross-language vectors

`scripts/gen_vectors.py` generates `core/src/test/resources/vectors.json`
from the real Python implementation (fixed keys, deterministic —
running it twice produces identical output). Re-run it whenever the
Python wire format changes, then re-run the Kotlin tests:

```bash
cd ~/workspace/mensageiro-mesh  # repo root
.venv/bin/python android/scripts/gen_vectors.py
```

## Project layout

```
android/
  settings.gradle.kts / build.gradle.kts / gradle.properties
  gradle/wrapper/gradle-wrapper.properties   (Gradle 8.5)
  core/            pure Kotlin/JVM port of rmp/ (packet, CBOR, crypto,
                   fragment, ACK, presence, MeshNode) + 126 tests
  core/README.md   wire-format contract (read before touching :core)
  app/             Android app: BLE + Wi-Fi Direct transports,
                   foreground MeshService, one-screen UI
  app/Battery.md   battery notes + field-test table
  scripts/
    gen_vectors.py cross-language test vectors (Python -> Kotlin)
```

## What is NOT built here

- The `:app` module has never been compiled (no Android SDK on the
  build machine). The 6 `VERIFY IN ANDROID STUDIO` items are the
  known-uncertain API signatures; there may be more.
- Nothing has run on a phone. The field test in
  `docs/FIELD_TEST.md` is the first thing to run once the app builds.
- `PacketStore` in the Kotlin port is in-memory only (the Python
  reference persists it to a JSON file). File persistence on Android
  is future work.

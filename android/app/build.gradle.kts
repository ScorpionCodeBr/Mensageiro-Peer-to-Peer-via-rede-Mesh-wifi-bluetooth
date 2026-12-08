// RMP :app — the Android app (v0.6): real BLE + Wi-Fi Direct transports
// and a one-screen UI, on top of :core. Needs the Android SDK
// (see android/BUILD.md); it cannot be built on a plain JVM.
plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "br.dev.scorpioncode.rmp"
    compileSdk = 34

    defaultConfig {
        applicationId = "br.dev.scorpioncode.rmp"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "0.6.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation(project(":core"))
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
}

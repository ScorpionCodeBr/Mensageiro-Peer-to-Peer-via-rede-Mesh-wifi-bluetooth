// ResilientMesh Protocol (RMP) — Android project, v0.6.
// Two modules: :core is pure Kotlin/JVM (no Android APIs) so it can be
// compiled and tested on any machine with a JDK; :app is the Android app
// (BLE + Wi-Fi Direct transports, one-screen UI) and needs the Android SDK.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "rmp-android"
include(":core")
include(":app")

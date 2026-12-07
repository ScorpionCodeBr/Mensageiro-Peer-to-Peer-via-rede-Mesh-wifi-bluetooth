// RMP :core — pure Kotlin/JVM, no Android APIs.
// This module ports the Python reference implementation (rmp/) to Kotlin
// with byte-identical wire formats (see core README). It compiles and
// tests with a plain JDK + kotlinc, no Android SDK needed.
plugins {
    kotlin("jvm")
}

group = "br.dev.scorpioncode.rmp"
version = "0.6.0"

kotlin {
    jvmToolchain(17)
}

dependencies {
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.junit.jupiter:junit-jupiter-params:5.10.2")
}

tasks.test {
    useJUnitPlatform()
}

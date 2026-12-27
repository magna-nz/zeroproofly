import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.2.21" // the version Multipaz 0.103.0 is built with
    application
}

dependencies {
    implementation("org.multipaz:multipaz-jvm:0.103.0")
    implementation("org.multipaz:multipaz-longfellow-jvm:0.103.0")
    // Already Multipaz's own dependencies, at its versions; named here because Net.kt calls them.
    implementation("io.ktor:ktor-client-core:3.3.3")
    implementation("io.ktor:ktor-client-java:3.3.3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
}

// Multipaz needs Java 21 to run. No toolchain, so that an older Java can still compile this.
java { targetCompatibility = JavaVersion.VERSION_21 }

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_21
        optIn.add("kotlin.time.ExperimentalTime") // Multipaz's API uses kotlin.time.Instant
    }
}

dependencyLocking {
    lockAllConfigurations()
}

application {
    mainClass.set("zeroproofly.interop.MainKt")
}

plugins {
    id("com.android.application") version "8.10.1" // the newest that works with Gradle 8.12
    kotlin("android") version "2.2.21" // the version Multipaz 0.103.0 is built with
}

android {
    namespace = "zeroproofly.wallet"
    compileSdk = 35
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "zeroproofly.wallet.test"
        minSdk = 26 // Multipaz's own lowest
        targetSdk = 35
        versionName = "test"
        versionCode = 1
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") } // The only ones that Multipaz can make proofs on.
    }

    buildFeatures { buildConfig = true }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging { resources { excludes += listOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF", "META-INF/{AL2.0,LGPL2.1}") } }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        optIn.add("kotlin.time.ExperimentalTime") // Multipaz's API uses kotlin.time.Instant
    }
}

dependencies {
    implementation("org.multipaz:multipaz-android:0.103.0")
    implementation("org.multipaz:multipaz-longfellow-android:0.103.0")
    // Already Multipaz's own dependencies, at its versions; named here because the app calls them.
    implementation("io.ktor:ktor-client-core:3.3.3")
    implementation("io.ktor:ktor-client-okhttp:3.3.3")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    testImplementation(kotlin("test-junit"))
}

dependencyLocking {
    lockAllConfigurations()
}

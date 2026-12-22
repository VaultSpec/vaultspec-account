// The Kotlin client against a running Cloud with version 2 on, on the desktop JVM with the host build of the core.
// ../../../pass-android/gradlew -p ffi/kotlin/LiveCheck run --args=http://127.0.0.1:8095
plugins {
    kotlin("jvm") version "2.4.21"
    application
}

kotlin { jvmToolchain(21) }

sourceSets["main"].kotlin.srcDir("../../dist/android/vaultspec-account/src/main/kotlin")

dependencies {
    implementation("net.java.dev.jna:jna:5.17.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    implementation("org.json:json:20250517")
}

application {
    mainClass.set("LiveCheckKt")
    applicationDefaultJvmArgs = listOf("-Djna.library.path=${rootDir}/../../target/release")
}

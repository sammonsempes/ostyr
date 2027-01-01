plugins {
    id("com.android.application") version "9.5.3" apply false
    id("org.jlleitschuh.gradle.ktlint") version "14.2.0" apply false
    id("dev.detekt") version "2.0.0-alpha.7" apply false
}

val buildRoot = providers.environmentVariable("DPC_BUILD_ROOT").orElse(rootDir.resolve("../../target/android").path)

allprojects {
    layout.buildDirectory = file(buildRoot.get()).resolve("dpc").resolve(name)
}

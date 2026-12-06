import org.gradle.testing.jacoco.plugins.JacocoTaskExtension

plugins {
    id("com.android.application")
    jacoco
    id("org.jlleitschuh.gradle.ktlint")
    id("dev.detekt")
}

val signingStore = providers.gradleProperty("dpcSigningStore")
val signingPassword = providers.gradleProperty("dpcSigningPassword")
val signingAlias = providers.gradleProperty("dpcSigningAlias")

jacoco {
    toolVersion = "0.8.16"
}

val robolectricAndroidAll: Configuration by configurations.creating
val robolectricDir = layout.buildDirectory.dir("robolectric-android-all")
val testHome = file("${layout.buildDirectory.get()}/test-home")
val robolectricJars =
    tasks.register<Sync>("robolectricJars") {
        from(robolectricAndroidAll)
        into(robolectricDir)
    }

android {
    namespace = "org.ostyr.dpc"
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "org.ostyr.dpc"
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }

    signingConfigs {
        create("lab") {
            if (signingStore.isPresent) {
                storeFile = file(signingStore.get())
                storePassword = signingPassword.get()
                keyAlias = signingAlias.get()
                keyPassword = signingPassword.get()
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            vcsInfo.include = false
            if (signingStore.isPresent) {
                signingConfig = signingConfigs.getByName("lab")
            }
        }
        debug {
            enableUnitTestCoverage = true
        }
    }

    testCoverage {
        jacocoVersion = "0.8.16"
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all { test ->
                test.dependsOn(robolectricJars)
                test.systemProperty("robolectric.offline", "true")
                test.systemProperty("robolectric.dependency.dir", robolectricDir.get().asFile.path)
                test.systemProperty("user.home", testHome.path)
                test.extensions.configure<JacocoTaskExtension> {
                    isIncludeNoLocationClasses = true
                    excludes = listOf("jdk.internal.*")
                }
            }
        }
    }
}

kotlin {
    compilerOptions {
        allWarningsAsErrors = true
    }
}

ktlint {
    ignoreFailures = false
}

detekt {
    buildUponDefaultConfig = true
    ignoreFailures = false
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.16.1")
    robolectricAndroidAll("org.robolectric:android-all-instrumented:16-robolectric-13921718-i7")
}

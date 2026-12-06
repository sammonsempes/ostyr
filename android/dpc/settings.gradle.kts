pluginManagement {
    repositories {
        exclusiveContent {
            forRepository { gradlePluginPortal() }
            filter {
                includeGroup("org.jlleitschuh.gradle")
                includeGroup("org.jlleitschuh.gradle.ktlint")
            }
        }
        google {
            content {
                includeGroupByRegex("(com\\.android|androidx|com\\.google)(\\..*)?")
            }
        }
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        maven {
            url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
            content {
                includeGroup("org.robolectric")
            }
        }
        google {
            content {
                includeGroupByRegex("(com\\.android|androidx|com\\.google)(\\..*)?")
            }
        }
        mavenCentral()
    }
}

rootProject.name = "ostyr-dpc"
include(":app")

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

rootProject.name = "coval-android"
include(
    ":core-transport",
    ":core-session",
    ":core-media",
    ":core-capabilities",
    ":tier2-agent",
    ":app"
)

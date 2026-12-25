plugins {
    id("com.android.library")
}

android {
    namespace = "dev.coval.core.session"
    compileSdk {
        version = release(37) { minorApiLevel = 1 }
    }

    defaultConfig {
        minSdk = 31
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    api(project(":core-transport"))
    testImplementation("junit:junit:4.13.2")
}

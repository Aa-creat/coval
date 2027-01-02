import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

fun resolveInstalledNdkVersion(minMajor: Int = 27, minMinor: Int = 2): String? {
    val override = providers.gradleProperty("coval.ndkVersion").orNull?.trim()
    if (!override.isNullOrEmpty()) return override

    val localPropsFile = rootProject.file("local.properties")
    val localSdkDir = if (localPropsFile.isFile) {
        Properties().apply { localPropsFile.inputStream().use(::load) }.getProperty("sdk.dir")
    } else {
        null
    }
    val sdkDirPath = localSdkDir
        ?: System.getenv("ANDROID_HOME")
        ?: System.getenv("ANDROID_SDK_ROOT")
        ?: return null

    val ndkRoot = file("$sdkDirPath/ndk")
    if (!ndkRoot.isDirectory) return null

    return ndkRoot.listFiles()
        ?.asSequence()
        ?.filter { it.isDirectory }
        ?.mapNotNull { dir ->
            val parts = dir.name.split('.').map { it.toIntOrNull() }
            if (parts.size >= 2 && parts.all { it != null }) {
                val nums = parts.map { it!! }
                val major = nums[0]
                val minor = nums[1]
                val patch = nums.getOrElse(2) { 0 }
                if (major > minMajor || (major == minMajor && minor >= minMinor)) {
                    Triple(listOf(major, minor, patch), dir.name, dir)
                } else null
            } else null
        }
        ?.sortedWith(compareBy({ it.first[0] }, { it.first[1] }, { it.first[2] }))
        ?.firstOrNull()
        ?.second
}

android {
    namespace = "dev.coval.app"
    compileSdk {
        version = release(37) { minorApiLevel = 1 }
    }
    resolveInstalledNdkVersion(minMajor = 27, minMinor = 2)?.let {
        ndkVersion = it
    }

    defaultConfig {
        applicationId = "dev.coval.app"
        minSdk = 31
        targetSdk = 37
        versionCode = System.getenv("COVAL_VERSION_CODE")?.toIntOrNull() ?: 50000
        versionName = System.getenv("COVAL_VERSION_NAME")?.takeIf { it.isNotBlank() } ?: "5.0.0-alpha.0"
        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    val releaseKeystorePath = System.getenv("ANDROID_KEYSTORE_PATH").orEmpty()
    val releaseKeystorePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD").orEmpty()
    val releaseKeyAlias = System.getenv("ANDROID_KEY_ALIAS").orEmpty()
    val releaseKeyPassword = System.getenv("ANDROID_KEY_PASSWORD").orEmpty()
    val hasReleaseSigning = releaseKeystorePath.isNotBlank() &&
        file(releaseKeystorePath).exists() &&
        releaseKeystorePassword.isNotBlank() &&
        releaseKeyAlias.isNotBlank() &&
        releaseKeyPassword.isNotBlank()

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core-transport"))
    implementation(project(":core-session"))
    implementation(project(":core-media"))
    implementation(project(":core-capabilities"))
    implementation(project(":tier2-agent"))

    val composeBom = platform("androidx.compose:compose-bom:2026.12.00")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    testImplementation("junit:junit:4.13.2")
}

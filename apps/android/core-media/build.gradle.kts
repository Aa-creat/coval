import java.util.Properties

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.plugin.serialization")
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
    namespace = "dev.coval.core.media"
    compileSdk {
        version = release(37) { minorApiLevel = 1 }
    }
    resolveInstalledNdkVersion(minMajor = 27, minMinor = 2)?.let {
        ndkVersion = it
    }

    defaultConfig {
        minSdk = 31
        ndk {
            abiFilters += listOf("arm64-v8a")
        }
        externalNativeBuild {
            cmake {
                targets += "coval_rtc"
                cppFlags += "-std=c++20"
                arguments += listOf("-DANDROID_STL=c++_shared")
                providers.gradleProperty("coval.fetchContentBaseDir").orNull?.trim()?.takeIf { it.isNotEmpty() }?.let { baseDir ->
                    val normalized = baseDir.replace('\\', '/')
                    arguments += listOf(
                        "-DFETCHCONTENT_SOURCE_DIR_MBEDTLS=$normalized/mbedtls",
                        "-DFETCHCONTENT_SOURCE_DIR_OPUS=$normalized/opus",
                        "-DFETCHCONTENT_SOURCE_DIR_LIBDATACHANNEL=$normalized/libdatachannel",
                    )
                }
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core-transport"))
    testImplementation("junit:junit:4.13.2")
}

# Keep JNI native methods and C++ -> Kotlin callback entry points
-keep class dev.coval.core.media.CovalRtcNative { *; }
-keep class dev.coval.core.media.CovalRtcNative$* { *; }

# Keep kotlinx.serialization generated serializers and companions
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class dev.coval.**$$serializer { *; }
-keepclassmembers class dev.coval.** {
    *** Companion;
}
-keepclasseswithmembers class dev.coval.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Reflective PQC JDK/Android API probes (gracefully guarded at runtime)
-dontwarn javax.crypto.KEM
-dontwarn javax.crypto.KEM$*
-dontwarn java.security.spec.NamedParameterSpec
-dontwarn jdk.net.ExtendedSocketOptions

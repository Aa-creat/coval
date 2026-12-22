#include <jni.h>
#include <android/log.h>
#include <android/multinetwork.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <rtc/rtc.h>
#include <opus.h>

#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>

namespace {

constexpr const char* kLogTag = "CovalRtcJni";
constexpr int kCongestionControlRtcc = 3;

std::shared_mutex g_routeMutex;
std::unordered_map<std::string, uint64_t> g_ipToNetHandle;
std::once_flag g_sctpInitOnce;

std::string ExtractIpLiteral(const struct sockaddr* addr) {
    if (!addr) return {};
    char buf[INET6_ADDRSTRLEN] = {};
    if (addr->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    } else if (addr->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(addr);
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    }
    return {};
}

} // namespace

extern "C" int __real_bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen);

extern "C" int __wrap_bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen) {
    const std::string ip = ExtractIpLiteral(addr);
    if (!ip.empty()) {
        uint64_t netHandle = 0;
        {
            std::shared_lock<std::shared_mutex> lock(g_routeMutex);
            auto it = g_ipToNetHandle.find(ip);
            if (it != g_ipToNetHandle.end()) {
                netHandle = it->second;
            }
        }
        if (netHandle != 0) {
            int rc = android_setsocknetwork(static_cast<net_handle_t>(netHandle), sockfd);
            if (rc != 0) {
                __android_log_print(ANDROID_LOG_WARN, kLogTag,
                    "android_setsocknetwork failed for %s: rc=%d", ip.c_str(), rc);
            }
        }
    }
    return __real_bind(sockfd, addr, addrlen);
}

extern "C" JNIEXPORT void JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeInitLowLatencySctp(JNIEnv* /*env*/, jobject /*thiz*/) {
    std::call_once(g_sctpInitOnce, []() {
        rtcSctpSettings settings{};
        settings.congestionControlModule = kCongestionControlRtcc;
        settings.initialRetransmitTimeoutMs = 80;
        settings.minRetransmitTimeoutMs = 40;
        settings.maxRetransmitTimeoutMs = 1000;
        settings.delayedSackTimeMs = 5;
        rtcSetSctpSettings(&settings);
    });
}

extern "C" JNIEXPORT void JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeRegisterLocalIpNetwork(
    JNIEnv* env,
    jobject /*thiz*/,
    jstring ipAddress,
    jlong networkHandle) {
    if (!ipAddress) return;
    const char* rawIp = env->GetStringUTFChars(ipAddress, nullptr);
    if (!rawIp) return;
    std::string key(rawIp);
    env->ReleaseStringUTFChars(ipAddress, rawIp);

    std::unique_lock<std::shared_mutex> lock(g_routeMutex);
    if (networkHandle == 0) {
        g_ipToNetHandle.erase(key);
    } else {
        g_ipToNetHandle[key] = static_cast<uint64_t>(networkHandle);
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusVersion(JNIEnv* env, jobject /*thiz*/) {
    const char* ver = opus_get_version_string();
    return env->NewStringUTF(ver ? ver : "unknown");
}

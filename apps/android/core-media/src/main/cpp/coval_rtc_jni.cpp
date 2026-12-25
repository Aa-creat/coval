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
#include <vector>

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

std::string JStringToStdString(JNIEnv* env, jstring value) {
    if (!value) return {};
    const char* raw = env->GetStringUTFChars(value, nullptr);
    if (!raw) return {};
    std::string out(raw);
    env->ReleaseStringUTFChars(value, raw);
    return out;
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
    const std::string key = JStringToStdString(env, ipAddress);
    if (key.empty()) return;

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

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeCreatePeerConnection(
    JNIEnv* env,
    jobject /*thiz*/,
    jstring bindAddress,
    jobjectArray iceServers) {
    std::string bindIp = JStringToStdString(env, bindAddress);
    std::vector<std::string> serverStorage;
    std::vector<const char*> serverPtrs;
    if (iceServers) {
        jsize count = env->GetArrayLength(iceServers);
        serverStorage.reserve(static_cast<size_t>(count));
        serverPtrs.reserve(static_cast<size_t>(count));
        for (jsize i = 0; i < count; ++i) {
            auto jstr = static_cast<jstring>(env->GetObjectArrayElement(iceServers, i));
            std::string s = JStringToStdString(env, jstr);
            if (jstr) env->DeleteLocalRef(jstr);
            if (!s.empty()) serverStorage.push_back(std::move(s));
        }
        for (const auto& s : serverStorage) serverPtrs.push_back(s.c_str());
    }

    rtcConfiguration cfg{};
    cfg.iceServers = serverPtrs.empty() ? nullptr : serverPtrs.data();
    cfg.iceServersCount = static_cast<int>(serverPtrs.size());
    cfg.bindAddress = bindIp.empty() ? nullptr : bindIp.c_str();
    return rtcCreatePeerConnection(&cfg);
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeSetLocalDescription(
    JNIEnv* env,
    jobject /*thiz*/,
    jint pcId,
    jstring type) {
    std::string t = JStringToStdString(env, type);
    return rtcSetLocalDescription(pcId, t.empty() ? nullptr : t.c_str());
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeSetRemoteDescription(
    JNIEnv* env,
    jobject /*thiz*/,
    jint pcId,
    jstring sdp,
    jstring type) {
    std::string s = JStringToStdString(env, sdp);
    std::string t = JStringToStdString(env, type);
    return rtcSetRemoteDescription(pcId, s.c_str(), t.c_str());
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeAddRemoteCandidate(
    JNIEnv* env,
    jobject /*thiz*/,
    jint pcId,
    jstring candidate,
    jstring mid) {
    std::string c = JStringToStdString(env, candidate);
    std::string m = JStringToStdString(env, mid);
    return rtcAddRemoteCandidate(pcId, c.c_str(), m.c_str());
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeCreateDataChannel(
    JNIEnv* env,
    jobject /*thiz*/,
    jint pcId,
    jstring label,
    jboolean unordered,
    jint maxRetransmits) {
    std::string lbl = JStringToStdString(env, label);
    rtcDataChannelInit init{};
    init.reliability.unordered = (unordered == JNI_TRUE);
    init.reliability.unreliable = (maxRetransmits >= 0);
    init.reliability.maxPacketLifeTime = 0;
    init.reliability.maxRetransmits = maxRetransmits >= 0 ? static_cast<unsigned int>(maxRetransmits) : 0u;
    return rtcCreateDataChannelEx(pcId, lbl.c_str(), &init);
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeSendBinary(
    JNIEnv* env,
    jobject /*thiz*/,
    jint dcId,
    jbyteArray data,
    jint length) {
    if (!data || length <= 0) return RTC_ERR_INVALID;
    jbyte* ptr = env->GetByteArrayElements(data, nullptr);
    if (!ptr) return RTC_ERR_FAILURE;
    int rc = rtcSendMessage(dcId, reinterpret_cast<const char*>(ptr), length);
    env->ReleaseByteArrayElements(data, ptr, JNI_ABORT);
    return rc;
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeGetBufferedAmount(
    JNIEnv* /*env*/,
    jobject /*thiz*/,
    jint dcId) {
    return rtcGetBufferedAmount(dcId);
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeCloseDataChannel(
    JNIEnv* /*env*/,
    jobject /*thiz*/,
    jint dcId) {
    int rc = rtcClose(dcId);
    rtcDeleteDataChannel(dcId);
    return rc;
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeClosePeerConnection(
    JNIEnv* /*env*/,
    jobject /*thiz*/,
    jint pcId) {
    int rc = rtcClosePeerConnection(pcId);
    rtcDeletePeerConnection(pcId);
    return rc;
}

extern "C" JNIEXPORT jlong JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusCreateEncoder(
    JNIEnv* /*env*/,
    jobject /*thiz*/,
    jint sampleRate,
    jint channels,
    jint bitrateBps) {
    int err = OPUS_OK;
    OpusEncoder* enc = opus_encoder_create(sampleRate, channels, OPUS_APPLICATION_RESTRICTED_LOWDELAY, &err);
    if (!enc || err != OPUS_OK) return 0;
    opus_encoder_ctl(enc, OPUS_SET_BITRATE(bitrateBps));
    opus_encoder_ctl(enc, OPUS_SET_INBAND_FEC(1));
    opus_encoder_ctl(enc, OPUS_SET_PACKET_LOSS_PERC(5));
    return reinterpret_cast<jlong>(enc);
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusEncodePcm16(
    JNIEnv* env,
    jobject /*thiz*/,
    jlong encoderHandle,
    jshortArray pcm,
    jint frameSamplesPerChannel,
    jbyteArray outPacket) {
    if (encoderHandle == 0 || !pcm || !outPacket) return -1;
    auto* enc = reinterpret_cast<OpusEncoder*>(encoderHandle);
    jsize outLen = env->GetArrayLength(outPacket);
    jshort* pcmPtr = env->GetShortArrayElements(pcm, nullptr);
    jbyte* outPtr = env->GetByteArrayElements(outPacket, nullptr);
    if (!pcmPtr || !outPtr) {
        if (pcmPtr) env->ReleaseShortArrayElements(pcm, pcmPtr, JNI_ABORT);
        if (outPtr) env->ReleaseByteArrayElements(outPacket, outPtr, JNI_ABORT);
        return -1;
    }
    int encoded = opus_encode(
        enc,
        reinterpret_cast<const opus_int16*>(pcmPtr),
        frameSamplesPerChannel,
        reinterpret_cast<unsigned char*>(outPtr),
        outLen);
    env->ReleaseShortArrayElements(pcm, pcmPtr, JNI_ABORT);
    env->ReleaseByteArrayElements(outPacket, outPtr, 0);
    return encoded;
}

extern "C" JNIEXPORT void JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusDestroyEncoder(
    JNIEnv* /*env*/,
    jobject /*thiz*/,
    jlong encoderHandle) {
    if (encoderHandle != 0) {
        opus_encoder_destroy(reinterpret_cast<OpusEncoder*>(encoderHandle));
    }
}

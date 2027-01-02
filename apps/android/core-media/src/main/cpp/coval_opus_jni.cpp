#include <jni.h>
#include <opus.h>

#include <cstdint>

namespace {

struct OpusEncoderHandle {
    OpusEncoder* enc;
    int channels;
};

struct OpusDecoderHandle {
    OpusDecoder* dec;
    int channels;
};

} // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusVersion(JNIEnv* env, jobject /*thiz*/) {
    const char* ver = opus_get_version_string();
    return env->NewStringUTF(ver ? ver : "unknown");
}

extern "C" JNIEXPORT jlong JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusCreateEncoder(
    JNIEnv* /*env*/, jobject /*thiz*/, jint sampleRate, jint channels, jint bitrateBps) {
    if (channels < 1 || channels > 2) return 0;
    int err = OPUS_OK;
    OpusEncoder* enc = opus_encoder_create(sampleRate, channels, OPUS_APPLICATION_RESTRICTED_LOWDELAY, &err);
    if (!enc || err != OPUS_OK) return 0;
    opus_encoder_ctl(enc, OPUS_SET_BITRATE(bitrateBps));
    opus_encoder_ctl(enc, OPUS_SET_INBAND_FEC(1));
    opus_encoder_ctl(enc, OPUS_SET_PACKET_LOSS_PERC(5));
    return reinterpret_cast<jlong>(new OpusEncoderHandle{ enc, static_cast<int>(channels) });
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusEncodePcm16(
    JNIEnv* env, jobject /*thiz*/, jlong encoderHandle, jshortArray pcm, jint frameSamplesPerChannel, jbyteArray outPacket) {
    if (encoderHandle == 0 || !pcm || !outPacket || frameSamplesPerChannel <= 0) return -1;
    auto* h = reinterpret_cast<OpusEncoderHandle*>(encoderHandle);
    jsize outLen = env->GetArrayLength(outPacket);
    int64_t requiredSamples = static_cast<int64_t>(frameSamplesPerChannel) * h->channels;
    if (outLen <= 0 || requiredSamples > static_cast<int64_t>(env->GetArrayLength(pcm))) return -1;
    jshort* pcmPtr = env->GetShortArrayElements(pcm, nullptr);
    jbyte* outPtr = env->GetByteArrayElements(outPacket, nullptr);
    if (!pcmPtr || !outPtr) {
        if (pcmPtr) env->ReleaseShortArrayElements(pcm, pcmPtr, JNI_ABORT);
        if (outPtr) env->ReleaseByteArrayElements(outPacket, outPtr, JNI_ABORT);
        return -1;
    }
    int encoded = opus_encode(
        h->enc,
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
    JNIEnv* /*env*/, jobject /*thiz*/, jlong encoderHandle) {
    if (encoderHandle != 0) {
        auto* h = reinterpret_cast<OpusEncoderHandle*>(encoderHandle);
        if (h->enc) opus_encoder_destroy(h->enc);
        delete h;
    }
}

extern "C" JNIEXPORT jlong JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusCreateDecoder(
    JNIEnv* /*env*/, jobject /*thiz*/, jint sampleRate, jint channels) {
    if (channels < 1 || channels > 2) return 0;
    int err = OPUS_OK;
    OpusDecoder* dec = opus_decoder_create(sampleRate, channels, &err);
    if (!dec || err != OPUS_OK) return 0;
    return reinterpret_cast<jlong>(new OpusDecoderHandle{ dec, static_cast<int>(channels) });
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusDecodePcm16(
    JNIEnv* env,
    jobject /*thiz*/,
    jlong decoderHandle,
    jbyteArray packet,
    jint packetLen,
    jshortArray outPcm,
    jint maxFrameSamplesPerChannel,
    jboolean decodeFec) {
    if (decoderHandle == 0 || !outPcm || maxFrameSamplesPerChannel <= 0) return -1;
    auto* h = reinterpret_cast<OpusDecoderHandle*>(decoderHandle);
    int64_t requiredSamples = static_cast<int64_t>(maxFrameSamplesPerChannel) * h->channels;
    if (requiredSamples > static_cast<int64_t>(env->GetArrayLength(outPcm))) return -1;

    jshort* outPtr = env->GetShortArrayElements(outPcm, nullptr);
    if (!outPtr) return -1;

    int decoded = -1;
    if (!packet || packetLen <= 0) {
        // Packet-loss concealment (PLC): NULL data pointer with len=0.
        decoded = opus_decode(
            h->dec,
            nullptr,
            0,
            reinterpret_cast<opus_int16*>(outPtr),
            maxFrameSamplesPerChannel,
            0);
    } else {
        jsize pktArrLen = env->GetArrayLength(packet);
        if (packetLen <= pktArrLen) {
            jbyte* pktPtr = env->GetByteArrayElements(packet, nullptr);
            if (pktPtr) {
                decoded = opus_decode(
                    h->dec,
                    reinterpret_cast<const unsigned char*>(pktPtr),
                    packetLen,
                    reinterpret_cast<opus_int16*>(outPtr),
                    maxFrameSamplesPerChannel,
                    decodeFec ? 1 : 0);
                env->ReleaseByteArrayElements(packet, pktPtr, JNI_ABORT);
            }
        }
    }

    env->ReleaseShortArrayElements(outPcm, outPtr, decoded >= 0 ? 0 : JNI_ABORT);
    return decoded;
}

extern "C" JNIEXPORT void JNICALL
Java_dev_coval_core_media_CovalRtcNative_nativeOpusDestroyDecoder(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong decoderHandle) {
    if (decoderHandle != 0) {
        auto* h = reinterpret_cast<OpusDecoderHandle*>(decoderHandle);
        if (h->dec) opus_decoder_destroy(h->dec);
        delete h;
    }
}

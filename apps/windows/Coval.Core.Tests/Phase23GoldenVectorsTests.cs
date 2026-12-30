using System.Security.Cryptography;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Media;
using Coval.Core.Protocol;
using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase23GoldenVectorsTests
{
    private static string FindGoldenVectorsPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string candidate = Path.Combine(dir.FullName, "spec", "test-vectors", "golden-vectors.json");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate spec/test-vectors/golden-vectors.json.");
    }

    [Fact]
    public void CvdtWireVectorsMatchExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindGoldenVectorsPath()));
        JsonElement cvdt = doc.RootElement.GetProperty("cvdtWire");

        byte[] fpA = Convert.FromHexString(cvdt.GetProperty("fpAHex").GetString()!);
        byte[] fpB = Convert.FromHexString(cvdt.GetProperty("fpBHex").GetString()!);
        string salt = cvdt.GetProperty("sessionSalt").GetString()!;

        CvdtSessionCredentials creds = CvdtProtocol.DeriveSessionCredentials(fpA, fpB, salt);
        CvdtSessionCredentials reversed = CvdtProtocol.DeriveSessionCredentials(fpB, fpA, salt);
        Assert.Equal(cvdt.GetProperty("expectedSessionId16Hex").GetString(), Convert.ToHexStringLower(creds.SessionId16));
        Assert.Equal(cvdt.GetProperty("expectedPoolToken32Hex").GetString(), Convert.ToHexStringLower(creds.PoolToken32));
        Assert.Equal(creds.SessionId16, reversed.SessionId16);
        Assert.Equal(creds.PoolToken32, reversed.PoolToken32);

        byte[] handshake = CvdtProtocol.BuildHandshake(creds);
        Assert.True(CvdtProtocol.IsCvdtMagic(handshake));
        Assert.Equal(cvdt.GetProperty("expectedHandshakeHex").GetString(), Convert.ToHexStringLower(handshake));

        JsonElement rr = cvdt.GetProperty("readReq");
        byte[] readBytes = CvdtProtocol.BuildReadReq(
            rr.GetProperty("streamId").GetUInt32(),
            rr.GetProperty("priority").GetUInt16(),
            rr.GetProperty("offset").GetInt64(),
            rr.GetProperty("length").GetInt32(),
            rr.GetProperty("posixPath").GetString()!);
        Assert.Equal(rr.GetProperty("expectedHex").GetString(), Convert.ToHexStringLower(readBytes));

        JsonElement cr = cvdt.GetProperty("cancelReq");
        byte[] cancelBytes = CvdtProtocol.BuildCancelReq(cr.GetProperty("streamId").GetUInt32());
        Assert.Equal(cr.GetProperty("expectedHex").GetString(), Convert.ToHexStringLower(cancelBytes));

        JsonElement wr = cvdt.GetProperty("writeReq");
        byte[] writeBytes = CvdtProtocol.BuildWriteReq(
            wr.GetProperty("streamId").GetUInt32(),
            (CvdtWriteFlags)wr.GetProperty("flags").GetUInt16(),
            wr.GetProperty("offset").GetInt64(),
            wr.GetProperty("posixPath").GetString()!,
            Convert.FromHexString(wr.GetProperty("dataHex").GetString()!));
        Assert.Equal(wr.GetProperty("expectedHex").GetString(), Convert.ToHexStringLower(writeBytes));

        JsonElement tr = cvdt.GetProperty("truncateReq");
        byte[] truncBytes = CvdtProtocol.BuildTruncateReq(
            tr.GetProperty("streamId").GetUInt32(),
            tr.GetProperty("newSize").GetInt64(),
            tr.GetProperty("posixPath").GetString()!);
        Assert.Equal(tr.GetProperty("expectedHex").GetString(), Convert.ToHexStringLower(truncBytes));

        JsonElement fc = cvdt.GetProperty("flushCloseReq");
        byte[] flushBytes = CvdtProtocol.BuildFlushCloseReq(
            fc.GetProperty("streamId").GetUInt32(),
            fc.GetProperty("posixPath").GetString()!);
        Assert.Equal(fc.GetProperty("expectedHex").GetString(), Convert.ToHexStringLower(flushBytes));
    }

    [Fact]
    public async Task CvmdWireVectorsRoundTripExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindGoldenVectorsPath()));
        JsonElement cvmd = doc.RootElement.GetProperty("cvmdWire");
        Assert.Equal(cvmd.GetProperty("magicHex").GetString(), Convert.ToHexStringLower(CvmdStreamProtocol.MagicBytes));
        Assert.True(CvmdStreamProtocol.IsCvmdMagic(CvmdStreamProtocol.MagicBytes));

        JsonElement vf = cvmd.GetProperty("videoFrame");
        byte flags = vf.GetProperty("flags").GetByte();
        int width = vf.GetProperty("width").GetInt32();
        int height = vf.GetProperty("height").GetInt32();
        long ts = vf.GetProperty("captureMonoUs").GetInt64();
        byte[] payload = Convert.FromHexString(vf.GetProperty("payloadHex").GetString()!);

        using var ms = new MemoryStream();
        await CvmdStreamProtocol.WriteFrameAsync(ms, new CvmdVideoFrame(flags, width, height, ts, payload), CancellationToken.None);
        byte[] written = ms.ToArray();
        Assert.Equal(vf.GetProperty("expectedHeaderHex").GetString(), Convert.ToHexStringLower(written.AsSpan(0, CvmdStreamProtocol.FrameHeaderBytes)));
        Assert.Equal(vf.GetProperty("expectedFrameHex").GetString(), Convert.ToHexStringLower(written));

        ms.Position = 0;
        CvmdVideoFrame? parsed = await CvmdStreamProtocol.ReadFrameAsync(ms, CancellationToken.None);
        Assert.NotNull(parsed);
        Assert.Equal(flags, parsed.Value.Flags);
        Assert.Equal(width, parsed.Value.Width);
        Assert.Equal(height, parsed.Value.Height);
        Assert.Equal(ts, parsed.Value.CaptureMonoUs);
        Assert.Equal(payload, parsed.Value.Payload);
    }

    [Fact]
    public void EdgeCryptoVectorsMatchExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindGoldenVectorsPath()));
        JsonElement edge = doc.RootElement.GetProperty("edgeCrypto");

        byte[] pairKey = Convert.FromHexString(edge.GetProperty("pairKeyHex").GetString()!);
        long unixSec = edge.GetProperty("unixTimeSeconds").GetInt64();
        long bucket = EdgeSignalBoxClient.ComputeTimeBucket(unixSec);
        Assert.Equal(edge.GetProperty("expectedTimeBucket").GetInt64(), bucket);

        string rvId = DoorbellCrypto.DeriveRendezvousId(pairKey, bucket);
        Assert.Equal(edge.GetProperty("expectedRendezvousId").GetString(), rvId);
        Assert.Equal(rvId, EdgeSignalBoxClient.DeriveRendezvousIdForTime(pairKey, unixSec));

        string proof = EdgeDoorbellClient.ComputeCallerProofHex(
            edge.GetProperty("callerAuthPubHashHex").GetString()!,
            edge.GetProperty("targetDeviceIdHex").GetString()!,
            edge.GetProperty("timestampMs").GetInt64(),
            edge.GetProperty("nonceHex").GetString()!);
        Assert.Equal(edge.GetProperty("expectedCallerProofHex").GetString(), proof);

        JsonElement sb = edge.GetProperty("signalBox");
        string role = sb.GetProperty("role").GetString()!;
        string expectedPlain = sb.GetProperty("plaintextJson").GetString()!;
        string expectedBlob = sb.GetProperty("expectedBlobB64").GetString()!;
        string decrypted = EdgeSignalBoxClient.DecryptSignalBlobB64(pairKey, expectedBlob, rvId, role);
        Assert.Equal(expectedPlain, decrypted);

        // Negative AAD and tampered ciphertext assertions
        Assert.ThrowsAny<CryptographicException>(() =>
            EdgeSignalBoxClient.DecryptSignalBlobB64(pairKey, expectedBlob, rvId, "answer"));
        byte[] tampered = Convert.FromBase64String(expectedBlob);
        tampered[^1] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() =>
            EdgeSignalBoxClient.DecryptSignalBlobB64(pairKey, Convert.ToBase64String(tampered), rvId, role));

        string freshBlob = EdgeSignalBoxClient.EncryptSignalBlobB64(pairKey, expectedPlain, rvId, role);
        Assert.Equal(expectedPlain, EdgeSignalBoxClient.DecryptSignalBlobB64(pairKey, freshBlob, rvId, role));
    }

    [Fact]
    public void Phase2AndPhase3ControlPayloadsDeserializeZeroReflection()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindGoldenVectorsPath()));
        JsonElement p = doc.RootElement.GetProperty("phase23ControlPayloads");

        var clip = JsonSerializer.Deserialize(p.GetProperty("clipboardPush").GetRawText(), Phase2JsonContext.Default.ClipboardPushPayload);
        Assert.NotNull(clip);
        Assert.Equal("hello coval", clip.Text);
        Assert.Equal(ClipboardGuard.ComputeSha256Hex(clip.Text), clip.Sha256);
        Assert.Equal(7, clip.ClipSeq);

        var ack = JsonSerializer.Deserialize(p.GetProperty("clipboardAck").GetRawText(), Phase3JsonContext.Default.ClipboardAckPayload);
        Assert.NotNull(ack);
        Assert.True(ack.Applied);

        var notif = JsonSerializer.Deserialize(p.GetProperty("notificationEvent").GetRawText(), Phase2JsonContext.Default.NotificationEventPayload);
        Assert.NotNull(notif);
        Assert.True(notif.CanReply);

        var notifAct = JsonSerializer.Deserialize(p.GetProperty("notificationAction").GetRawText(), Phase2JsonContext.Default.NotificationActionPayload);
        Assert.NotNull(notifAct);
        Assert.Equal("On my way", notifAct.ReplyText);

        var listReq = JsonSerializer.Deserialize(p.GetProperty("vfsListRequest").GetRawText(), Phase2JsonContext.Default.VfsListRequestPayload);
        Assert.NotNull(listReq);
        Assert.Equal("/DCIM", listReq.Path);

        var statRes = JsonSerializer.Deserialize(p.GetProperty("vfsStatResult").GetRawText(), Phase2JsonContext.Default.VfsStatResultPayload);
        Assert.NotNull(statRes);
        Assert.Equal(1048576, statRes.SizeBytes);

        var rtc = JsonSerializer.Deserialize(p.GetProperty("rtcSignal").GetRawText(), Phase3JsonContext.Default.RtcSignalPayload);
        Assert.NotNull(rtc);
        Assert.Equal("vcam_start", rtc.Kind);
        Assert.True(rtc.UseFront);

        var input = JsonSerializer.Deserialize(p.GetProperty("inputEvent").GetRawText(), Phase3JsonContext.Default.InputEventPayload);
        Assert.NotNull(input);
        Assert.Equal(99, input.Seq);

        var commit = JsonSerializer.Deserialize(p.GetProperty("imeCommit").GetRawText(), Phase3JsonContext.Default.ImeCommitPayload);
        Assert.NotNull(commit);
        Assert.Equal("你好Coval", commit.Text);

        var key = JsonSerializer.Deserialize(p.GetProperty("imeKey").GetRawText(), Phase3JsonContext.Default.ImeKeyPayload);
        Assert.NotNull(key);
        Assert.Equal("enter", key.Key);
        Assert.Contains("ctrl", key.Mods!);

        var action = JsonSerializer.Deserialize(p.GetProperty("imeAction").GetRawText(), Phase3JsonContext.Default.ImeActionPayload);
        Assert.NotNull(action);
        Assert.Equal(7, action.WaitClipSeq);

        var state = JsonSerializer.Deserialize(p.GetProperty("imeState").GetRawText(), Phase3JsonContext.Default.ImeStatePayload);
        Assert.NotNull(state);
        Assert.True(state.Focused);
        Assert.True(state.HideSoftInput);
    }
}

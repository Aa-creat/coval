using System.Text.Json;
using Coval.Core.Protocol;
using Coval.Core.Session;
using Coval.Core.Vfs;
using Coval.Transport.WebRtc;
using Xunit;

namespace Coval.Core.Tests;

public sealed class GoldenVectorsContractTests
{
    private static string FindGoldenVectorsPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string candidate = Path.Combine(dir.FullName, "spec", "test-vectors", "golden-vectors.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate spec/test-vectors/golden-vectors.json.");
    }

    [Fact]
    public void AllGoldenTestVectorsMatchExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindGoldenVectorsPath()));
        JsonElement root = doc.RootElement;
        Assert.Equal(5, root.GetProperty("version").GetInt32());

        // 1. Commit-then-Reveal SAS
        JsonElement sas = root.GetProperty("sasCommitReveal");
        byte[] fpInit = Convert.FromHexString(sas.GetProperty("fpInitiatorHex").GetString()!);
        byte[] fpResp = Convert.FromHexString(sas.GetProperty("fpResponderHex").GetString()!);
        byte[] nInit = Convert.FromHexString(sas.GetProperty("nonceInitiatorHex").GetString()!);
        byte[] nResp = Convert.FromHexString(sas.GetProperty("nonceResponderHex").GetString()!);

        byte[] commit = SasAndQrCrypto.ComputeSasCommit(fpInit, fpResp, nInit);
        Assert.Equal(sas.GetProperty("expectedCommitHex").GetString(), Convert.ToHexStringLower(commit));
        Assert.True(SasAndQrCrypto.VerifySasCommit(commit, fpInit, fpResp, nInit));
        Assert.Equal(sas.GetProperty("expectedSasCode").GetString(), SasAndQrCrypto.DeriveSixDigitSas(fpInit, fpResp, nInit, nResp));

        // 2. QR Directional HMAC
        JsonElement qr = root.GetProperty("qrDirectionalHmac");
        byte[] kQr = Convert.FromHexString(qr.GetProperty("kQrHex").GetString()!);
        byte[] fpScanner = Convert.FromHexString(qr.GetProperty("fpScannerHex").GetString()!);
        byte[] fpHost = Convert.FromHexString(qr.GetProperty("fpHostHex").GetString()!);
        byte[] sessionNonce = Convert.FromHexString(qr.GetProperty("sessionNonceHex").GetString()!);

        string scannerTag = Convert.ToHexStringLower(SasAndQrCrypto.ComputeQrScannerHmac(kQr, fpScanner, fpHost, sessionNonce));
        string hostTag = Convert.ToHexStringLower(SasAndQrCrypto.ComputeQrHostHmac(kQr, fpScanner, fpHost, sessionNonce));
        Assert.Equal(qr.GetProperty("expectedScannerTagHex").GetString(), scannerTag);
        Assert.Equal(qr.GetProperty("expectedHostTagHex").GetString(), hostTag);
        Assert.NotEqual(scannerTag, hostTag);

        // 2b. Gboard Bridge 4-digit SAS
        JsonElement gb = root.GetProperty("gboardBridgeSas");
        string actualGbSas = SasAndQrCrypto.ComputeGboardBridgeSas4Digits(
            Convert.FromHexString(gb.GetProperty("clientNonceHex").GetString()!),
            Convert.FromHexString(gb.GetProperty("hostNonceHex").GetString()!),
            gb.GetProperty("covalCertSha256").GetString()!);
        Assert.Equal(gb.GetProperty("expectedSas4Digits").GetString(), actualGbSas);

        // 3. Single SyncRoot FileIdentity
        JsonElement fi = root.GetProperty("fileIdentity");
        string devId = fi.GetProperty("deviceId").GetString()!;
        string posixPath = fi.GetProperty("posixPath").GetString()!;
        byte[] blob = FileIdentityCodec.Encode(devId, posixPath);
        Assert.Equal(fi.GetProperty("expectedBlobHex").GetString(), Convert.ToHexStringLower(blob));

        CloudFileIdentity decoded = FileIdentityCodec.Decode(blob);
        Assert.Equal(devId, decoded.DeviceId);
        Assert.Equal(posixPath, decoded.PosixPath);
        Assert.Equal(
            fi.GetProperty("expectedSanitizedDisplayName").GetString(),
            FileIdentityCodec.SanitizeNtfsDisplayName(fi.GetProperty("rawSegment").GetString()!));

        // 4. Binary Framing (DataChunkHeader & MediaFragmentHeader)
        JsonElement dc = root.GetProperty("binaryFraming").GetProperty("dataChunkHeader");
        var chunkHdr = new DataChunkHeader(
            dc.GetProperty("streamId").GetUInt32(),
            dc.GetProperty("offset").GetUInt64(),
            dc.GetProperty("priority").GetUInt16(),
            dc.GetProperty("flags").GetUInt16(),
            dc.GetProperty("payloadLen").GetUInt32());
        Span<byte> chunkBuf = stackalloc byte[DataChunkHeader.SizeBytes];
        chunkHdr.WriteTo(chunkBuf);
        Assert.Equal(dc.GetProperty("expectedHeaderHex").GetString(), Convert.ToHexStringLower(chunkBuf));
        Assert.Equal(chunkHdr, DataChunkHeader.ReadFrom(chunkBuf));

        JsonElement mf = root.GetProperty("binaryFraming").GetProperty("mediaFragmentHeader");
        var mediaHdr = new MediaFragmentHeader(
            mf.GetProperty("streamEpoch").GetByte(),
            mf.GetProperty("frameId").GetUInt32(),
            mf.GetProperty("fragIdx").GetUInt16(),
            mf.GetProperty("fragTotal").GetUInt16(),
            mf.GetProperty("flags").GetByte(),
            mf.GetProperty("captureMonoUs").GetInt64());
        Span<byte> mediaBuf = stackalloc byte[MediaFragmentHeader.SizeBytes];
        mediaHdr.WriteTo(mediaBuf);
        Assert.Equal(mf.GetProperty("expectedHeaderHex").GetString(), Convert.ToHexStringLower(mediaBuf));
        Assert.Equal(mediaHdr, MediaFragmentHeader.ReadFrom(mediaBuf));

        // 5. Orthogonal Session Arbitration
        foreach (JsonElement item in root.GetProperty("sessionArbitration").EnumerateArray())
        {
            JsonElement ex = item.GetProperty("existing");
            JsonElement inc = item.GetProperty("incoming");
            var existing = new ConnectionDescriptor(
                ex.GetProperty("dialerId").GetString()!,
                ex.GetProperty("listenerId").GetString()!,
                ex.GetProperty("remoteBootId").GetString()!,
                ex.GetProperty("connSeq").GetUInt64());
            var incoming = new ConnectionDescriptor(
                inc.GetProperty("dialerId").GetString()!,
                inc.GetProperty("listenerId").GetString()!,
                inc.GetProperty("remoteBootId").GetString()!,
                inc.GetProperty("connSeq").GetUInt64());

            ArbitrationDecision actual = SessionArbitrator.Arbitrate(existing, incoming);
            string expectedStr = item.GetProperty("expectedDecision").GetString()!;
            ArbitrationDecision expected = expectedStr switch
            {
                "REPLACE_EXISTING" => ArbitrationDecision.ReplaceExisting,
                "REJECT_INCOMING" => ArbitrationDecision.RejectIncoming,
                "KEEP_INCOMING_CLOSE_EXISTING_DUPLICATE" => ArbitrationDecision.KeepIncomingCloseExistingDuplicate,
                "KEEP_EXISTING_CLOSE_INCOMING_DUPLICATE" => ArbitrationDecision.KeepExistingCloseIncomingDuplicate,
                _ => throw new InvalidOperationException($"Unknown decision {expectedStr}")
            };
            Assert.Equal(expected, actual);
        }
    }

    [Fact]
    public void ImeAndClipboardAckPayloadsRoundTripZeroReflection()
    {
        var commit = new ImeCommitPayload("s1", 42, "你好世界");
        string commitJson = JsonSerializer.Serialize(commit, Phase3JsonContext.Default.ImeCommitPayload);
        Assert.Equal(commit, JsonSerializer.Deserialize(commitJson, Phase3JsonContext.Default.ImeCommitPayload));

        var key = new ImeKeyPayload("s1", 43, "enter", ["shift"]);
        string keyJson = JsonSerializer.Serialize(key, Phase3JsonContext.Default.ImeKeyPayload);
        ImeKeyPayload? keyBack = JsonSerializer.Deserialize(keyJson, Phase3JsonContext.Default.ImeKeyPayload);
        Assert.Equal("enter", keyBack?.Key);
        Assert.Equal(["shift"], keyBack?.Mods);

        var action = new ImeActionPayload("s1", 44, "paste", 18);
        string actionJson = JsonSerializer.Serialize(action, Phase3JsonContext.Default.ImeActionPayload);
        Assert.Equal(action, JsonSerializer.Deserialize(actionJson, Phase3JsonContext.Default.ImeActionPayload));

        var state = new ImeStatePayload(true, false, true, true, 1, 6);
        string stateJson = JsonSerializer.Serialize(state, Phase3JsonContext.Default.ImeStatePayload);
        Assert.Equal(state, JsonSerializer.Deserialize(stateJson, Phase3JsonContext.Default.ImeStatePayload));

        var reset = new ImeResetPayload("s1", "focus_lost");
        string resetJson = JsonSerializer.Serialize(reset, Phase3JsonContext.Default.ImeResetPayload);
        Assert.Equal(reset, JsonSerializer.Deserialize(resetJson, Phase3JsonContext.Default.ImeResetPayload));

        var ack = new ClipboardAckPayload("win-01", 18, true);
        string ackJson = JsonSerializer.Serialize(ack, Phase3JsonContext.Default.ClipboardAckPayload);
        Assert.Equal(ack, JsonSerializer.Deserialize(ackJson, Phase3JsonContext.Default.ClipboardAckPayload));
    }

    [Fact]
    public void WanBulkLowWatermarkAndSctpSettingsMatchV5Spec()
    {
        Assert.False(SessionArbitrator.ShouldYieldWanBulkData(isMediaActive: false, currentBufferedAmount: 131_072, srttMs: 80, minRttMs: 20));
        Assert.True(SessionArbitrator.ShouldYieldWanBulkData(isMediaActive: true, currentBufferedAmount: 40_000, srttMs: 25, minRttMs: 20));
        Assert.True(SessionArbitrator.ShouldYieldWanBulkData(isMediaActive: true, currentBufferedAmount: 16_000, srttMs: 50, minRttMs: 20));
        Assert.False(SessionArbitrator.ShouldYieldWanBulkData(isMediaActive: true, currentBufferedAmount: 16_000, srttMs: 35, minRttMs: 20));

        RtcSctpSettings sctp = RtcNative.CreateLowLatencyProfile();
        Assert.Equal(3, sctp.CongestionControlModule);
        Assert.Equal(80, sctp.InitialRetransmitTimeoutMs);
        Assert.Equal(40, sctp.MinRetransmitTimeoutMs);
        Assert.Equal(1000, sctp.MaxRetransmitTimeoutMs);
        Assert.Equal(5, sctp.DelayedSackTimeMs);
    }
}

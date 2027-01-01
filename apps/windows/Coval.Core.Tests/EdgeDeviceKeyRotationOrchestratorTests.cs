using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Coval.Platform.Windows;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeDeviceKeyRotationOrchestratorTests
{
    private static readonly string TestBaseUrl = Uri.UriSchemeHttps + Uri.SchemeDelimiter + "edge.coval.test";

    [Fact]
    public async Task RotateEs256_Success_Stages_SignsDualProof_SubmitsOuterOldPop_AndCommitsLocally()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] oldSpki = oldKey.ExportSubjectPublicKeyInfo();
        string oldDeviceId = IdentityKeyAlgorithms.ComputeDeviceId(oldSpki);
        string? capturedOuterDeviceId = null;
        EdgeRotateDeviceRequest? capturedBody = null;

        var handler = new DelegateHandler(async (req, ct) =>
        {
            Assert.Equal(HttpMethod.Post, req.Method);
            Assert.Equal("/v1/devices/rotate", req.RequestUri!.AbsolutePath);
            capturedOuterDeviceId = req.Headers.GetValues("X-Coval-Device-Id").Single();
            string bodyText = await req.Content!.ReadAsStringAsync(ct);
            capturedBody = JsonSerializer.Deserialize<EdgeRotateDeviceRequest>(bodyText);
            Assert.NotNull(capturedBody);
            Assert.True(EdgeDeviceRotationCodec.VerifyDualProof(capturedBody!, oldSpki, IdentityKeyAlgorithms.WireEs256));

            string respJson = JsonSerializer.Serialize(new
            {
                ok = true,
                oldDeviceId = capturedBody!.OldDeviceId,
                newDeviceId = capturedBody.NewDeviceId,
                alg = capturedBody.NewAlg,
                rotatedAtMs = 1_770_000_000_000L,
            });
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(respJson, Encoding.UTF8, "application/json"),
            };
        });

        using var http = new HttpClient(handler);
        using var client = new EdgeAccountDirectoryClient(http, ownsHttp: false);
        var orchestrator = new EdgeDeviceKeyRotationOrchestrator(client, () => 1_770_000_000_000L);

        int commitCount = 0;
        int rollbackCount = 0;
        EdgeRotateDeviceOutcome outcome = await orchestrator.RotateEs256Async(
            baseUrl: TestBaseUrl,
            oldKey: oldKey,
            stageNewKey: () => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            commitStagedKey: () => commitCount++,
            rollbackStagedKey: () => rollbackCount++,
            label: "WIN-DEV",
            reason: "user_requested_rotation");

        Assert.True(outcome.Ok);
        Assert.Equal(200, outcome.StatusCode);
        Assert.Equal(oldDeviceId, capturedOuterDeviceId);
        Assert.Equal(oldDeviceId, outcome.OldDeviceId);
        Assert.Equal(capturedBody!.NewDeviceId, outcome.NewDeviceId);
        Assert.Equal(1, commitCount);
        Assert.Equal(0, rollbackCount);
    }

    [Fact]
    public async Task RotateEs256_RemoteFailure_RollsBackCandidateKey_AndDoesNotCommit()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var handler = new DelegateHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden)
        {
            Content = new StringContent("{\"ok\":false,\"error\":\"device_revoked\"}", Encoding.UTF8, "application/json"),
        }));

        using var http = new HttpClient(handler);
        using var client = new EdgeAccountDirectoryClient(http, ownsHttp: false);
        var orchestrator = new EdgeDeviceKeyRotationOrchestrator(client, () => 1_770_000_000_000L);

        int commitCount = 0;
        int rollbackCount = 0;
        EdgeRotateDeviceOutcome outcome = await orchestrator.RotateEs256Async(
            baseUrl: TestBaseUrl,
            oldKey: oldKey,
            stageNewKey: () => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            commitStagedKey: () => commitCount++,
            rollbackStagedKey: () => rollbackCount++);

        Assert.False(outcome.Ok);
        Assert.Equal(403, outcome.StatusCode);
        Assert.Equal("device_revoked", outcome.Error);
        Assert.Equal(0, commitCount);
        Assert.Equal(1, rollbackCount);
    }

    [Fact]
    public async Task RotateEs256_NetworkException_RollsBackCandidateKey_AndRethrows()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var handler = new DelegateHandler((_, _) => throw new HttpRequestException("simulated network failure"));

        using var http = new HttpClient(handler);
        using var client = new EdgeAccountDirectoryClient(http, ownsHttp: false);
        var orchestrator = new EdgeDeviceKeyRotationOrchestrator(client, () => 1_770_000_000_000L);

        int commitCount = 0;
        int rollbackCount = 0;
        await Assert.ThrowsAsync<HttpRequestException>(() => orchestrator.RotateEs256Async(
            baseUrl: TestBaseUrl,
            oldKey: oldKey,
            stageNewKey: () => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            commitStagedKey: () => commitCount++,
            rollbackStagedKey: () => rollbackCount++));

        Assert.Equal(0, commitCount);
        Assert.Equal(1, rollbackCount);
    }

    [Fact]
    public async Task RotateEs256_CommitFailure_DoesNotRollbackRemoteAcceptedKey()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var handler = new DelegateHandler(async (req, ct) =>
        {
            string bodyText = await req.Content!.ReadAsStringAsync(ct);
            EdgeRotateDeviceRequest body = JsonSerializer.Deserialize<EdgeRotateDeviceRequest>(bodyText)!;
            string respJson = JsonSerializer.Serialize(new { ok = true, oldDeviceId = body.OldDeviceId, newDeviceId = body.NewDeviceId, alg = body.NewAlg });
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(respJson, Encoding.UTF8, "application/json"),
            };
        });

        using var http = new HttpClient(handler);
        using var client = new EdgeAccountDirectoryClient(http, ownsHttp: false);
        var orchestrator = new EdgeDeviceKeyRotationOrchestrator(client, () => 1_770_000_000_000L);

        int rollbackCount = 0;
        await Assert.ThrowsAsync<IOException>(() => orchestrator.RotateEs256Async(
            baseUrl: TestBaseUrl,
            oldKey: oldKey,
            stageNewKey: () => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            commitStagedKey: () => throw new IOException("disk full"),
            rollbackStagedKey: () => rollbackCount++));

        Assert.Equal(0, rollbackCount);
    }

    [Fact]
    public async Task RotateEs256_ConcurrentCall_Returns409RotationInProgress()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var handler = new DelegateHandler(async (req, ct) =>
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(ct);
            string bodyText = await req.Content!.ReadAsStringAsync(ct);
            EdgeRotateDeviceRequest body = JsonSerializer.Deserialize<EdgeRotateDeviceRequest>(bodyText)!;
            string respJson = JsonSerializer.Serialize(new { ok = true, oldDeviceId = body.OldDeviceId, newDeviceId = body.NewDeviceId, alg = body.NewAlg });
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(respJson, Encoding.UTF8, "application/json"),
            };
        });

        using var http = new HttpClient(handler);
        using var client = new EdgeAccountDirectoryClient(http, ownsHttp: false);
        var orchestrator = new EdgeDeviceKeyRotationOrchestrator(client, () => 1_770_000_000_000L);

        Task<EdgeRotateDeviceOutcome> first = orchestrator.RotateEs256Async(
            TestBaseUrl, oldKey, () => ECDsa.Create(ECCurve.NamedCurves.nistP256), () => { }, () => { });
        await entered.Task;

        EdgeRotateDeviceOutcome second = await orchestrator.RotateEs256Async(
            TestBaseUrl, oldKey, () => ECDsa.Create(ECCurve.NamedCurves.nistP256), () => { }, () => { });
        Assert.False(second.Ok);
        Assert.Equal(409, second.StatusCode);
        Assert.Equal("rotation_in_progress", second.Error);

        release.TrySetResult();
        EdgeRotateDeviceOutcome firstResult = await first;
        Assert.True(firstResult.Ok);
    }

    [Fact]
    public void WindowsCngIdentityStore_TwoPhaseStageRollbackAndCommit_WorksAtomically()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"coval-cng-rot-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            using DeviceIdentity initial = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(
                dir, "rot-host", "Coval-TestRot");
            string oldKeyName = File.ReadAllText(Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName), Encoding.UTF8).Trim();

            using WindowsCngIdentityStore.StagedCngIdentity rolledBack = WindowsCngIdentityStore.StageCandidateCngIdentity(
                dir, "rot-host", "Coval-TestRot");
            Assert.NotEqual(initial.DeviceId, rolledBack.Identity.DeviceId);
            Assert.NotEqual(oldKeyName, rolledBack.KeyName);
            Assert.Equal(oldKeyName, File.ReadAllText(Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName), Encoding.UTF8).Trim());

            WindowsCngIdentityStore.RollbackStagedCngIdentity(rolledBack);
            Assert.False(CngKey.Exists(rolledBack.KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider));
            using (DeviceIdentity stillInitial = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(dir, "rot-host", "Coval-TestRot"))
            {
                Assert.Equal(initial.DeviceId, stillInitial.DeviceId);
            }

            using WindowsCngIdentityStore.StagedCngIdentity candidate = WindowsCngIdentityStore.StageCandidateCngIdentity(
                dir, "rot-host", "Coval-TestRot");
            using DeviceIdentity committed = WindowsCngIdentityStore.CommitStagedCngIdentity(dir, candidate);
            Assert.Equal(candidate.Identity.DeviceId, committed.DeviceId);
            Assert.NotEqual(initial.DeviceId, committed.DeviceId);
            Assert.False(CngKey.Exists(oldKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider));
            Assert.True(CngKey.Exists(candidate.KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider));

            using DeviceIdentity reloaded = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(dir, "rot-host", "Coval-TestRot");
            Assert.Equal(committed.DeviceId, reloaded.DeviceId);
            using ECDsa? priv = reloaded.Certificate.GetECDsaPrivateKey();
            Assert.NotNull(priv);
            Assert.ThrowsAny<CryptographicException>(() => priv.ExportPkcs8PrivateKey());
        }
        finally
        {
            try
            {
                string meta = Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName);
                if (File.Exists(meta))
                    WindowsCngIdentityStore.DeleteCngKeyIfExists(File.ReadAllText(meta, Encoding.UTF8).Trim());
            }
            catch { }
            try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void WindowsCngIdentityStore_CommitFailure_RestoresPreviousCertificateAndMetadata()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"coval-cng-rollback-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            using DeviceIdentity initial = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(
                dir, "rollback-host", "Coval-TestRollback");
            string cerPath = Path.Combine(dir, WindowsCngIdentityStore.PublicCertFileName);
            string metaPath = Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName);
            byte[] initialCer = File.ReadAllBytes(cerPath);
            string initialKeyName = File.ReadAllText(metaPath, Encoding.UTF8).Trim();

            using WindowsCngIdentityStore.StagedCngIdentity staged = WindowsCngIdentityStore.StageCandidateCngIdentity(
                dir, "rollback-host", "Coval-TestRollback");
            // Simulate missing candidate CNG container during commit so LoadFromCngContainer throws after cerPath write.
            WindowsCngIdentityStore.DeleteCngKeyIfExists(staged.KeyName);

            Assert.Throws<InvalidOperationException>(() => WindowsCngIdentityStore.CommitStagedCngIdentity(dir, staged));

            Assert.Equal(initialCer, File.ReadAllBytes(cerPath));
            Assert.Equal(initialKeyName, File.ReadAllText(metaPath, Encoding.UTF8).Trim());
            using DeviceIdentity reloaded = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(
                dir, "rollback-host", "Coval-TestRollback");
            Assert.Equal(initial.DeviceId, reloaded.DeviceId);
        }
        finally
        {
            try
            {
                string meta = Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName);
                if (File.Exists(meta))
                    WindowsCngIdentityStore.DeleteCngKeyIfExists(File.ReadAllText(meta, Encoding.UTF8).Trim());
            }
            catch { }
            try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }
}

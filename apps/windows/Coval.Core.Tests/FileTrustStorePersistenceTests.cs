using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class FileTrustStorePersistenceTests : IDisposable
{
    private readonly string _tempDir;
    private static readonly string PeerA = new('a', 64);
    private static readonly string PeerB = new('b', 64);
    private static readonly string SecretA = new('1', 64);
    private static readonly string SecretB = new('2', 64);

    public FileTrustStorePersistenceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"coval-trust-persist-{Guid.NewGuid():N}");
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void SaveAndLoadInto_RoundTripsTrustedAndRevoked_AndLeavesNoTempFiles()
    {
        var persistence = new FileTrustStorePersistence(_tempDir);
        var source = new TrustStore();
        source.Trust(PeerA, "Pixel 9", 100L, SecretA);
        source.Revoke(PeerB);

        persistence.SaveTrusted(TrustStoreCodec.SerializeTrusted(source.ListTrusted()));
        persistence.SaveRevoked(TrustStoreCodec.SerializeRevoked(source.ListRevoked()));

        string[] leftoverTmp = Directory.GetFiles(_tempDir, "*.tmp");
        Assert.Empty(leftoverTmp);

        var restored = new TrustStore();
        persistence.LoadInto(restored, loadedAtMonoMs: 500L);

        Assert.True(restored.IsTrusted(PeerA));
        Assert.True(restored.TryGetPairSecret(PeerA, out byte[] secretBytes));
        Assert.Equal(SecretA, Convert.ToHexStringLower(secretBytes));
        Assert.False(restored.IsTrusted(PeerB));
        Assert.True(restored.IsRevoked(PeerB));
    }

    [Fact]
    public void SaveTrusted_WritesUtf8WithoutBom()
    {
        var persistence = new FileTrustStorePersistence(_tempDir);
        persistence.SaveTrusted($"{PeerA}|Pixel 9|{SecretA}");

        byte[] rawBytes = File.ReadAllBytes(persistence.TrustedFilePath);
        Assert.True(rawBytes.Length >= 3);
        Assert.False(rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF);
    }

    [Fact]
    public void LoadInto_WhenPeerPresentInBothFiles_RemainsRevokedFailClosed()
    {
        var persistence = new FileTrustStorePersistence(_tempDir);
        persistence.SaveTrusted($"{PeerA}|Phone|{SecretA}\n{PeerB}|Tablet|{SecretB}");
        persistence.SaveRevoked(PeerB);

        var restored = new TrustStore();
        persistence.LoadInto(restored, loadedAtMonoMs: 700L);

        Assert.True(restored.IsTrusted(PeerA));
        Assert.False(restored.IsTrusted(PeerB));
        Assert.True(restored.IsRevoked(PeerB));
    }

    [Fact]
    public void LoadInto_WhenDirectoryOrFilesMissing_LeavesStoreEmptyWithoutThrowing()
    {
        var persistence = new FileTrustStorePersistence(_tempDir);
        Assert.Equal(string.Empty, persistence.ReadTrustedRaw());
        Assert.Equal(string.Empty, persistence.ReadRevokedRaw());

        var store = new TrustStore();
        persistence.LoadInto(store, loadedAtMonoMs: 1L);
        Assert.Empty(store.ListTrusted());
        Assert.Empty(store.ListRevoked());
    }

    [Fact]
    public void SaveTrusted_OverwritesExistingContentAtomically()
    {
        var persistence = new FileTrustStorePersistence(_tempDir);
        persistence.SaveTrusted($"{PeerA}|First|{SecretA}");
        persistence.SaveTrusted($"{PeerB}|Second|{SecretB}");

        var store = new TrustStore();
        persistence.LoadInto(store, loadedAtMonoMs: 999L);

        Assert.False(store.IsTrusted(PeerA));
        Assert.True(store.IsTrusted(PeerB));
    }

    [Fact]
    public void Constructor_RejectsInvalidPathsReservedWindowsNamesAndDuplicateFileNames()
    {
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence("   "));
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence(_tempDir, "../evil.txt", "revoked.txt"));
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence(_tempDir, "same.txt", "SAME.TXT"));
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence(_tempDir, "C:evil.txt", "revoked.txt"));
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence(_tempDir, "a.txt:stream", "revoked.txt"));
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence(_tempDir, "NUL.txt", "revoked.txt"));
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence(_tempDir, "COM1", "revoked.txt"));
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence(_tempDir, ".", "revoked.txt"));
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence(_tempDir, "..", "revoked.txt"));
        Assert.Throws<ArgumentException>(() => new FileTrustStorePersistence(_tempDir, "same.txt", "same.txt."));

        var doubleDotValid = new FileTrustStorePersistence(_tempDir, "a..b.txt", "revoked.txt");
        Assert.Equal(Path.Combine(Path.GetFullPath(_tempDir), "a..b.txt"), doubleDotValid.TrustedFilePath);
    }
}

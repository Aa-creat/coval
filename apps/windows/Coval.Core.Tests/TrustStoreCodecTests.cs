using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class TrustStoreCodecTests
{
    private const string ValidId1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string ValidId2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    private const string ValidSecret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    [Fact]
    public void SerializeAndDeserializeTrusted_RoundTripsDeterministicallyAndSanitizesControlChars()
    {
        var peers = new[]
        {
            new TrustedPeerRecord(ValidId2, "Bob\tTablet\u001b\u007f", 100L, null),
            new TrustedPeerRecord(ValidId1, "Alice|Phone\r\n\u0000Hack", 100L, ValidSecret),
            new TrustedPeerRecord("INVALID_UPPER_OR_SHORT", "Ignored", 100L, null),
        };

        string serialized = TrustStoreCodec.SerializeTrusted(peers);
        IReadOnlyList<TrustedPeerRecord> parsed = TrustStoreCodec.DeserializeTrusted(serialized, 200L);

        Assert.Equal(2, parsed.Count);
        Assert.Equal(ValidId1, parsed[0].DeviceId);
        Assert.Equal("Alice Phone   Hack", parsed[0].DisplayName);
        Assert.Equal(ValidSecret, parsed[0].PairSecretHex);
        Assert.Equal(ValidId2, parsed[1].DeviceId);
        Assert.Equal("Bob Tablet", parsed[1].DisplayName);
        Assert.Null(parsed[1].PairSecretHex);
    }

    [Fact]
    public void SanitizeDisplayName_FallsBackWhenOnlyControlCharsOrDelimiters()
    {
        Assert.Equal("Unknown Device", TrustStoreCodec.SanitizeDisplayName("\u0000\t\r\n|\u001b\u007f"));
    }

    [Fact]
    public void DeserializeTrusted_DropsNonHexAndUppercaseIdsOrSecrets()
    {
        string raw = string.Join('\n',
            $"{ValidId1.ToUpperInvariant()}|UpperId|{ValidSecret}",
            $"{ValidId1}|BadSecret|{ValidSecret.ToUpperInvariant()}",
            "not-a-valid-line");

        IReadOnlyList<TrustedPeerRecord> parsed = TrustStoreCodec.DeserializeTrusted(raw, 50L);
        Assert.Single(parsed);
        Assert.Equal(ValidId1, parsed[0].DeviceId);
        Assert.Null(parsed[0].PairSecretHex);
    }

    [Fact]
    public void SerializeAndDeserializeRevoked_FiltersDeduplicatesAndSortsDeterministically()
    {
        string serialized = TrustStoreCodec.SerializeRevoked(
            [ValidId2, ValidId1, ValidId2.ToUpperInvariant(), "short", ValidId2, ValidId1]);
        Assert.Equal($"{ValidId1}\n{ValidId2}", serialized);

        IReadOnlyList<string> parsed = TrustStoreCodec.DeserializeRevoked(serialized + "\n" + ValidId1.ToUpperInvariant());
        Assert.Equal(2, parsed.Count);
        Assert.Equal(ValidId1, parsed[0]);
        Assert.Equal(ValidId2, parsed[1]);
    }
}

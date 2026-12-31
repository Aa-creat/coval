using System.Buffers;
using System.Text;
using System.Text.Json;

namespace Coval.Core.Security;

public sealed record CryptoCapabilities(
    int ProtocolVersion,
    IReadOnlyList<string> IdentityAlgs,
    IReadOnlyList<string> KemSuites)
{
    public static CryptoCapabilities LegacyDefault { get; } = new(
        CryptoCapabilitiesCodec.CurrentProtocolVersion,
        new[] { CryptoCapabilitiesCodec.IdentityEs256 },
        new[] { CryptoCapabilitiesCodec.KemX25519, CryptoCapabilitiesCodec.KemP256 });

    public static CryptoCapabilities HybridPqcDefault { get; } = new(
        CryptoCapabilitiesCodec.CurrentProtocolVersion,
        new[] { CryptoCapabilitiesCodec.IdentityMlDsa65, CryptoCapabilitiesCodec.IdentityEs256 },
        new[]
        {
            CryptoCapabilitiesCodec.KemX25519MlKem768,
            CryptoCapabilitiesCodec.KemX25519,
            CryptoCapabilitiesCodec.KemP256,
        });
}

public sealed record NegotiatedCryptoSuite(
    int ProtocolVersion,
    string IdentityAlg,
    string KemSuite,
    bool IsHybridPqc);

public static class CryptoCapabilitiesCodec
{
    public const int CurrentProtocolVersion = 1;
    public const int MaxPayloadBytes = 4096;
    public const int MaxAlgorithmsPerList = 16;
    public const int MaxAlgorithmNameLength = 48;

    public const string IdentityMlDsa87 = "ML-DSA-87";
    public const string IdentityMlDsa65 = "ML-DSA-65";
    public const string IdentityEs256 = "ES256";

    public const string KemX25519MlKem768 = "X25519MLKEM768";
    public const string KemP256MlKem768 = "P256MLKEM768";
    public const string KemX25519 = "X25519";
    public const string KemP256 = "P256";

    private static readonly string[] IdentityPreferenceOrder =
    {
        IdentityMlDsa87,
        IdentityMlDsa65,
        IdentityEs256,
    };

    private static readonly string[] KemPreferenceOrder =
    {
        KemX25519MlKem768,
        KemP256MlKem768,
        KemX25519,
        KemP256,
    };

    private static readonly HashSet<string> SupportedIdentityAlgs = new(IdentityPreferenceOrder, StringComparer.Ordinal);
    private static readonly HashSet<string> SupportedKemSuites = new(KemPreferenceOrder, StringComparer.Ordinal);

    public static string Serialize(CryptoCapabilities capabilities)
    {
        ArgumentNullException.ThrowIfNull(capabilities);
        if (capabilities.ProtocolVersion < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(capabilities), "ProtocolVersion must be >= 1.");
        }

        var idAlgs = ValidateOutgoingList(capabilities.IdentityAlgs, SupportedIdentityAlgs, nameof(capabilities.IdentityAlgs));
        var kemSuites = ValidateOutgoingList(capabilities.KemSuites, SupportedKemSuites, nameof(capabilities.KemSuites));

        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("protocolVersion", capabilities.ProtocolVersion);
            writer.WriteStartArray("identityAlgs");
            foreach (var alg in idAlgs) writer.WriteStringValue(alg);
            writer.WriteEndArray();
            writer.WriteStartArray("kemSuites");
            foreach (var kem in kemSuites) writer.WriteStringValue(kem);
            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        if (buffer.WrittenCount > MaxPayloadBytes)
        {
            throw new InvalidOperationException($"Serialized capabilities exceed {MaxPayloadBytes} bytes.");
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    public static bool TryParse(string json, out CryptoCapabilities? capabilities, out string? error)
    {
        capabilities = null;
        if (string.IsNullOrWhiteSpace(json))
        {
            error = "empty_payload";
            return false;
        }

        var bytes = Encoding.UTF8.GetBytes(json);
        return TryParse(bytes, out capabilities, out error);
    }

    public static bool TryParse(ReadOnlySpan<byte> utf8Json, out CryptoCapabilities? capabilities, out string? error)
    {
        capabilities = null;
        error = null;

        if (utf8Json.IsEmpty)
        {
            error = "empty_payload";
            return false;
        }

        if (utf8Json.Length > MaxPayloadBytes)
        {
            error = "payload_too_large";
            return false;
        }

        JsonDocument? doc = null;
        try
        {
            var reader = new Utf8JsonReader(utf8Json, new JsonReaderOptions { MaxDepth = 8 });
            doc = JsonDocument.ParseValue(ref reader);
            if (reader.Read())
            {
                error = "invalid_json";
                return false;
            }

            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "root_not_object";
                return false;
            }

            var protocolVersion = CurrentProtocolVersion;
            if (root.TryGetProperty("protocolVersion", out var versionProp))
            {
                if (versionProp.ValueKind != JsonValueKind.Number ||
                    !versionProp.TryGetInt32(out protocolVersion) ||
                    protocolVersion < 1)
                {
                    error = "invalid_protocol_version";
                    return false;
                }
            }

            IReadOnlyList<string> identityAlgs;
            if (root.TryGetProperty("identityAlgs", out var idProp))
            {
                if (!TryParseAlgorithmArray(idProp, SupportedIdentityAlgs, "no_supported_identity_alg", out identityAlgs, out error))
                {
                    return false;
                }
            }
            else
            {
                identityAlgs = CryptoCapabilities.LegacyDefault.IdentityAlgs;
            }

            IReadOnlyList<string> kemSuites;
            if (root.TryGetProperty("kemSuites", out var kemProp))
            {
                if (!TryParseAlgorithmArray(kemProp, SupportedKemSuites, "no_supported_kem_suite", out kemSuites, out error))
                {
                    return false;
                }
            }
            else
            {
                kemSuites = CryptoCapabilities.LegacyDefault.KemSuites;
            }

            capabilities = new CryptoCapabilities(protocolVersion, identityAlgs, kemSuites);
            return true;
        }
        catch (JsonException)
        {
            error = "invalid_json";
            return false;
        }
        finally
        {
            doc?.Dispose();
        }
    }

    public static bool TryNegotiate(
        CryptoCapabilities local,
        CryptoCapabilities remote,
        out NegotiatedCryptoSuite? suite,
        out string? error)
    {
        ArgumentNullException.ThrowIfNull(local);
        ArgumentNullException.ThrowIfNull(remote);

        suite = null;
        error = null;

        if (local.ProtocolVersion < 1 || remote.ProtocolVersion < 1)
        {
            error = "invalid_protocol_version";
            return false;
        }

        var localIds = new HashSet<string>(local.IdentityAlgs, StringComparer.Ordinal);
        var remoteIds = new HashSet<string>(remote.IdentityAlgs, StringComparer.Ordinal);
        var chosenId = IdentityPreferenceOrder.FirstOrDefault(alg => localIds.Contains(alg) && remoteIds.Contains(alg));
        if (chosenId is null)
        {
            error = "no_common_identity_alg";
            return false;
        }

        var localKems = new HashSet<string>(local.KemSuites, StringComparer.Ordinal);
        var remoteKems = new HashSet<string>(remote.KemSuites, StringComparer.Ordinal);
        var chosenKem = KemPreferenceOrder.FirstOrDefault(kem => localKems.Contains(kem) && remoteKems.Contains(kem));
        if (chosenKem is null)
        {
            error = "no_common_kem_suite";
            return false;
        }

        var isHybridPqc = chosenKem is KemX25519MlKem768 or KemP256MlKem768 ||
                          chosenId is IdentityMlDsa65 or IdentityMlDsa87;

        suite = new NegotiatedCryptoSuite(
            Math.Min(local.ProtocolVersion, remote.ProtocolVersion),
            chosenId,
            chosenKem,
            isHybridPqc);
        return true;
    }

    private static List<string> ValidateOutgoingList(
        IReadOnlyList<string> items,
        HashSet<string> allowed,
        string paramName)
    {
        ArgumentNullException.ThrowIfNull(items, paramName);
        if (items.Count == 0 || items.Count > MaxAlgorithmsPerList)
        {
            throw new ArgumentException($"{paramName} must contain between 1 and {MaxAlgorithmsPerList} entries.", paramName);
        }

        var deduped = new List<string>(items.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in items)
        {
            if (string.IsNullOrEmpty(item) || !allowed.Contains(item))
            {
                throw new ArgumentException($"Unsupported algorithm '{item}' in {paramName}.", paramName);
            }
            if (seen.Add(item))
            {
                deduped.Add(item);
            }
        }

        return deduped;
    }

    private static bool TryParseAlgorithmArray(
        JsonElement element,
        HashSet<string> supported,
        string emptySupportedError,
        out IReadOnlyList<string> result,
        out string? error)
    {
        result = Array.Empty<string>();
        error = null;

        if (element.ValueKind != JsonValueKind.Array)
        {
            error = "algorithm_list_not_array";
            return false;
        }

        var count = element.GetArrayLength();
        if (count == 0 || count > MaxAlgorithmsPerList)
        {
            error = "algorithm_list_out_of_bounds";
            return false;
        }

        var filtered = new List<string>(count);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                error = "algorithm_entry_not_string";
                return false;
            }

            var token = item.GetString() ?? string.Empty;
            if (token.Length == 0 || token.Length > MaxAlgorithmNameLength || ContainsControlChar(token))
            {
                error = "algorithm_entry_invalid";
                return false;
            }

            if (supported.Contains(token) && seen.Add(token))
            {
                filtered.Add(token);
            }
        }

        if (filtered.Count == 0)
        {
            error = emptySupportedError;
            return false;
        }

        result = filtered;
        return true;
    }

    private static bool ContainsControlChar(string value)
    {
        foreach (var c in value)
        {
            if (char.IsControl(c)) return true;
        }
        return false;
    }
}

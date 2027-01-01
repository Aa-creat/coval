using System.Globalization;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Coval.Core.Doorbell;

/// <summary>
/// Ephemeral WebSocket push subscriber for Cloudflare SignalBoxDO
/// (<c>GET /v1/signal/{rendezvousId}?role=offer|answer</c> with <c>Upgrade: websocket</c>, #126).
/// AOT/PublishTrimmed-safe: uses <see cref="SignalBoxJsonContext"/> and <see cref="ClientWebSocket"/>.
/// </summary>
public static class EdgeSignalBoxWebSocketSubscriber
{
    public const int MaxSignalFrameBytes = EdgeSignalBoxClient.MaxSignalBlobBytes + 2048;

    public static Uri BuildSignalWebSocketUri(Uri baseUri, string rendezvousId, string role)
    {
        ArgumentNullException.ThrowIfNull(baseUri);
        if (!string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Edge endpoint must use HTTPS.", nameof(baseUri));
        }

        string normalizedId = EdgeSignalBoxClient.ValidateRendezvousId(rendezvousId);
        if (role != "offer" && role != "answer")
        {
            throw new ArgumentException("Role must be 'offer' or 'answer'.", nameof(role));
        }

        Uri baseWithSlash = baseUri.AbsoluteUri.EndsWith('/')
            ? baseUri
            : new Uri(baseUri.AbsoluteUri + "/");
        Uri httpsTarget = new(baseWithSlash, $"v1/signal/{normalizedId}?role={role}");
        var builder = new UriBuilder(httpsTarget) { Scheme = "wss" };
        if (httpsTarget.IsDefaultPort)
        {
            builder.Port = -1;
        }
        return builder.Uri;
    }

    public static IReadOnlyDictionary<string, string> BuildAuthHeaders(
        Uri wsUri,
        string? bearerToken,
        Func<string, string, byte[], EdgeDeviceRequestHeaders>? popSigner)
    {
        ArgumentNullException.ThrowIfNull(wsUri);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (popSigner is not null)
        {
            EdgeDeviceRequestHeaders pop = popSigner("GET", wsUri.AbsolutePath, []);
            headers[EdgeDeviceRequestHeaders.HeaderDeviceId] = pop.DeviceId;
            headers[EdgeDeviceRequestHeaders.HeaderKeyAlg] = pop.Alg;
            headers[EdgeDeviceRequestHeaders.HeaderTimestamp] =
                pop.TimestampMs.ToString(CultureInfo.InvariantCulture);
            headers[EdgeDeviceRequestHeaders.HeaderNonce] = pop.NonceHex;
            headers[EdgeDeviceRequestHeaders.HeaderSignature] = pop.SignatureB64Url;
            return headers;
        }

        if (!string.IsNullOrWhiteSpace(bearerToken))
        {
            headers["Authorization"] = $"Bearer {bearerToken.Trim()}";
        }
        return headers;
    }

    public static async Task<string?> ReadSingleTextMessageAsync(
        WebSocket socket,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(socket);
        byte[] buffer = new byte[4096];
        using var ms = new MemoryStream();

        while (true)
        {
            ValueWebSocketReceiveResult result = await socket
                .ReceiveAsync(buffer.AsMemory(), cancellationToken)
                .ConfigureAwait(false);

            if (result.MessageType == WebSocketMessageType.Close)
            {
                return null;
            }
            if (result.MessageType != WebSocketMessageType.Text)
            {
                return null;
            }

            if (ms.Length + result.Count > MaxSignalFrameBytes)
            {
                return null;
            }
            if (result.Count > 0)
            {
                ms.Write(buffer, 0, result.Count);
            }

            if (result.EndOfMessage)
            {
                return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
            }
        }
    }

    public static string? TryParseAndDecryptSignalFrame(
        string? frameJson,
        ReadOnlySpan<byte> pairKey32,
        string rendezvousId,
        string expectedRole)
    {
        if (string.IsNullOrWhiteSpace(frameJson))
        {
            return null;
        }

        SignalBoxGetResponse? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize(frameJson, SignalBoxJsonContext.Default.SignalBoxGetResponse);
        }
        catch (JsonException)
        {
            return null;
        }

        if (parsed is null || string.IsNullOrWhiteSpace(parsed.Blob))
        {
            return null;
        }

        if (!string.IsNullOrEmpty(parsed.Role) &&
            !string.Equals(parsed.Role, expectedRole, StringComparison.Ordinal))
        {
            return null;
        }

        return EdgeSignalBoxClient.DecryptSignalBlobB64(pairKey32, parsed.Blob, rendezvousId, expectedRole);
    }

    public static async Task<string?> SubscribeSignalAsync(
        Uri baseUri,
        string rendezvousId,
        string role,
        ReadOnlyMemory<byte> pairKey32,
        string? bearerToken = null,
        Func<string, string, byte[], EdgeDeviceRequestHeaders>? popSigner = null,
        X509Certificate2? clientCert = null,
        Func<Uri, IReadOnlyDictionary<string, string>, CancellationToken, Task<string?>>? rawReceiver = null,
        CancellationToken cancellationToken = default)
    {
        string normalizedId = EdgeSignalBoxClient.ValidateRendezvousId(rendezvousId);
        Uri wsUri = BuildSignalWebSocketUri(baseUri, normalizedId, role);
        IReadOnlyDictionary<string, string> headers = BuildAuthHeaders(wsUri, bearerToken, popSigner);

        string? rawFrame = rawReceiver is not null
            ? await rawReceiver(wsUri, headers, cancellationToken).ConfigureAwait(false)
            : await ReceiveOverClientWebSocketAsync(wsUri, headers, clientCert, cancellationToken).ConfigureAwait(false);

        return TryParseAndDecryptSignalFrame(rawFrame, pairKey32.Span, normalizedId, role);
    }

    private static async Task<string?> ReceiveOverClientWebSocketAsync(
        Uri wsUri,
        IReadOnlyDictionary<string, string> headers,
        X509Certificate2? clientCert,
        CancellationToken cancellationToken)
    {
        using var ws = new ClientWebSocket();
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
        foreach (KeyValuePair<string, string> kv in headers)
        {
            ws.Options.SetRequestHeader(kv.Key, kv.Value);
        }
        if (clientCert is not null)
        {
            ws.Options.ClientCertificates.Add(clientCert);
        }

        await ws.ConnectAsync(wsUri, cancellationToken).ConfigureAwait(false);
        string? text = await ReadSingleTextMessageAsync(ws, cancellationToken).ConfigureAwait(false);
        if (ws.State is WebSocketState.Open or WebSocketState.CloseReceived)
        {
            try
            {
                using var closeCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "done", closeCts.Token).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort close handshake.
            }
        }
        return text;
    }
}

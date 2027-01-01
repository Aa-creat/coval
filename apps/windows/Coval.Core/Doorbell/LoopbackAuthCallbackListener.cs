using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Coval.Core.Doorbell;

/// <summary>
/// Ephemeral unprivileged <see cref="TcpListener"/> bound strictly to <c>127.0.0.1:0</c> that
/// receives a single Cloudflare Access browser redirect (<c>/cb?code=...&amp;state=...</c>),
/// validates it via <see cref="EdgeAccessAuthSession"/>, and returns a static HTML completion page.
/// Requires zero administrator privileges or URLACL reservations on Windows (#116).
/// </summary>
public sealed class LoopbackAuthCallbackListener : IDisposable
{
    private const int MaxRequestHeadBytes = 8192;
    private const int PerConnectionReadTimeoutMs = 5_000;
    private const int PerConnectionWriteTimeoutMs = 5_000;
    private const int MaxConcurrentConnections = 8;
    private const string SuccessHtml =
        "<!doctype html><meta charset=\"utf-8\"><title>Coval</title>" +
        "<body style=\"font-family:system-ui,sans-serif;padding:2rem\">" +
        "<h2>登录授权已完成</h2><p>可以关闭此标签页并返回 Coval。</p></body>";
    private const string ErrorHtml =
        "<!doctype html><meta charset=\"utf-8\"><title>Coval</title>" +
        "<body style=\"font-family:system-ui,sans-serif;padding:2rem\">" +
        "<h2>登录授权未完成</h2><p>回调参数无效或已过期，请返回 Coval 重试。</p></body>";

    private readonly TcpListener _listener;
    private bool _disposed;

    public int Port { get; }
    public string RedirectUri { get; }

    public LoopbackAuthCallbackListener()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start(backlog: 8);
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        RedirectUri = EdgeAccessAuthFlow.BuildWindowsLoopbackRedirectUri(Port);
    }

    public async Task<EdgeAccessCallbackResult> WaitForCallbackAsync(
        EdgeAccessAuthSession session,
        Func<long>? monoClockMs = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        Func<long> clock = monoClockMs ?? (() => Environment.TickCount64);

        using var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var concurrency = new SemaphoreSlim(MaxConcurrentConnections, MaxConcurrentConnections);
        var completion = new TaskCompletionSource<EdgeAccessCallbackResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        int callbackClaimed = 0;
        var activeTasks = new List<Task>();

        try
        {
            while (!acceptCts.IsCancellationRequested)
            {
                await concurrency.WaitAsync(acceptCts.Token).ConfigureAwait(false);
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(acceptCts.Token).ConfigureAwait(false);
                }
                catch
                {
                    concurrency.Release();
                    throw;
                }

                activeTasks.RemoveAll(static t => t.IsCompleted);
                activeTasks.Add(HandleClientAsync(
                    client,
                    session,
                    clock,
                    ct,
                    acceptCts,
                    completion,
                    concurrency,
                    () => Interlocked.CompareExchange(ref callbackClaimed, 1, 0) == 0));
            }
        }
        catch (OperationCanceledException) when (completion.Task.IsCompleted)
        {
        }
        catch (SocketException) when (completion.Task.IsCompleted)
        {
        }
        catch (ObjectDisposedException) when (completion.Task.IsCompleted)
        {
        }
        finally
        {
            try { acceptCts.Cancel(); } catch { }
            if (activeTasks.Count > 0)
            {
                try { await Task.WhenAll(activeTasks).ConfigureAwait(false); } catch { }
            }
        }

        if (completion.Task.IsCompletedSuccessfully)
            return await completion.Task.ConfigureAwait(false);

        ct.ThrowIfCancellationRequested();
        return new EdgeAccessCallbackResult(EdgeAccessCallbackStatus.Expired);
    }

    private async Task HandleClientAsync(
        TcpClient client,
        EdgeAccessAuthSession session,
        Func<long> clock,
        CancellationToken outerCt,
        CancellationTokenSource acceptCts,
        TaskCompletionSource<EdgeAccessCallbackResult> completion,
        SemaphoreSlim concurrency,
        Func<bool> tryClaimCallback)
    {
        try
        {
            using (client)
            {
                client.NoDelay = true;
                using NetworkStream stream = client.GetStream();

                string? requestTarget = await TryReadGetRequestTargetAsync(stream, acceptCts.Token)
                    .ConfigureAwait(false);
                if (requestTarget is null)
                {
                    await WriteHttpResponseAsync(stream, 400, "Bad Request", ErrorHtml, acceptCts.Token)
                        .ConfigureAwait(false);
                    return;
                }

                // Ignore unrelated browser probes (e.g., /favicon.ico) without consuming the session.
                int qIdx = requestTarget.IndexOf('?');
                string pathOnly = qIdx < 0 ? requestTarget : requestTarget[..qIdx];
                if (!string.Equals(pathOnly, "/cb", StringComparison.Ordinal))
                {
                    await WriteHttpResponseAsync(stream, 404, "Not Found", "Not Found", acceptCts.Token)
                        .ConfigureAwait(false);
                    return;
                }

                if (!tryClaimCallback())
                {
                    await WriteHttpResponseAsync(stream, 400, "Bad Request", ErrorHtml, outerCt)
                        .ConfigureAwait(false);
                    return;
                }

                string callbackUri = $"{Uri.UriSchemeHttp}{Uri.SchemeDelimiter}127.0.0.1:{Port}{requestTarget}";
                EdgeAccessCallbackResult result = session.ValidateAndConsumeCallback(callbackUri, clock());
                if (result.IsSuccess)
                {
                    await WriteHttpResponseAsync(stream, 200, "OK", SuccessHtml, outerCt).ConfigureAwait(false);
                }
                else
                {
                    await WriteHttpResponseAsync(stream, 400, "Bad Request", ErrorHtml, outerCt).ConfigureAwait(false);
                }

                completion.TrySetResult(result);
                try { acceptCts.Cancel(); } catch { }
            }
        }
        catch
        {
        }
        finally
        {
            concurrency.Release();
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _listener.Stop(); } catch { }
    }

    private static async Task<string?> TryReadGetRequestTargetAsync(NetworkStream stream, CancellationToken outerCt)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
        timeoutCts.CancelAfter(PerConnectionReadTimeoutMs);

        byte[] buffer = new byte[MaxRequestHeadBytes];
        int filled = 0;
        int lineEnd = -1;
        try
        {
            while (filled < buffer.Length)
            {
                int n = await stream
                    .ReadAsync(buffer.AsMemory(filled, buffer.Length - filled), timeoutCts.Token)
                    .ConfigureAwait(false);
                if (n <= 0) break;
                filled += n;
                lineEnd = FindHeaderEnd(buffer, filled);
                if (lineEnd >= 0) break;
            }
        }
        catch (OperationCanceledException) when (!outerCt.IsCancellationRequested)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }

        if (filled == 0 || lineEnd < 0) return null;
        int firstCrLf = FindFirstCrLf(buffer, filled);
        if (firstCrLf <= 0) return null;

        string requestLine = Encoding.ASCII.GetString(buffer, 0, firstCrLf);
        string[] parts = requestLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || !string.Equals(parts[0], "GET", StringComparison.Ordinal))
            return null;
        string target = parts[1];
        return target.StartsWith('/') ? target : null;
    }

    private static int FindFirstCrLf(byte[] buf, int len)
    {
        for (int i = 0; i + 1 < len; i++)
        {
            if (buf[i] == (byte)'\r' && buf[i + 1] == (byte)'\n') return i;
        }
        return -1;
    }

    private static int FindHeaderEnd(byte[] buf, int len)
    {
        for (int i = 0; i + 3 < len; i++)
        {
            if (buf[i] == (byte)'\r' && buf[i + 1] == (byte)'\n' &&
                buf[i + 2] == (byte)'\r' && buf[i + 3] == (byte)'\n')
                return i;
        }
        return -1;
    }

    private static async Task WriteHttpResponseAsync(
        NetworkStream stream,
        int statusCode,
        string reasonPhrase,
        string htmlBody,
        CancellationToken ct)
    {
        using var writeTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        writeTimeoutCts.CancelAfter(PerConnectionWriteTimeoutMs);

        byte[] bodyBytes = Encoding.UTF8.GetBytes(htmlBody);
        string head =
            $"HTTP/1.1 {statusCode} {reasonPhrase}\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n" +
            $"Content-Length: {bodyBytes.Length}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Content-Security-Policy: default-src 'none'\r\n" +
            "Connection: close\r\n\r\n";
        byte[] headBytes = Encoding.ASCII.GetBytes(head);
        try
        {
            await stream.WriteAsync(headBytes, writeTimeoutCts.Token).ConfigureAwait(false);
            await stream.WriteAsync(bodyBytes, writeTimeoutCts.Token).ConfigureAwait(false);
            await stream.FlushAsync(writeTimeoutCts.Token).ConfigureAwait(false);
        }
        catch { }
    }
}

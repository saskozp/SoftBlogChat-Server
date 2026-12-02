using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SoftBlogChat.Core;

namespace SoftBlogChat.Relay;

public sealed class RelayConfiguration
{
    public int Port { get; set; } = 45873;
    public int MaxClients { get; set; } = 128;
    public string PasswordSalt { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public int PasswordIterations { get; set; } = 600000;
    public string CertificateFile { get; set; } = "";
    public List<string> BannedIps { get; set; } = [];
    public static RelayConfiguration Create(string password, int port = 45873)
    {
        if (password.Length is < 12 or > 128) throw new ArgumentException("Пароль должен содержать от 12 до 128 символов.");
        var salt = RandomNumberGenerator.GetBytes(32);
        return new() { Port = port, PasswordSalt = Convert.ToBase64String(salt), PasswordHash = Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32)) };
    }
    public void Validate()
    {
        if (Port is < 1 or > 65535 || MaxClients is < 2 or > 256 || PasswordIterations is < 600000 or > 1000000 || Convert.FromBase64String(PasswordSalt).Length != 32 || Convert.FromBase64String(PasswordHash).Length != 32)
            throw new InvalidDataException("Некорректная конфигурация сервера.");
        if (CertificateFile == null || (CertificateFile.Length > 0 && (CertificateFile.Length != 43 || !CertificateFile.StartsWith("server-", StringComparison.Ordinal) || !CertificateFile.EndsWith(".pfx", StringComparison.Ordinal) || !Guid.TryParseExact(CertificateFile.AsSpan(7, 32), "N", out _))))
            throw new InvalidDataException("Некорректное имя файла сертификата.");
        if (BannedIps == null || BannedIps.Count > 4096 || BannedIps.Any(ip => !IPAddress.TryParse(ip, out _)))
            throw new InvalidDataException("Некорректный список заблокированных IP-адресов.");
    }
    public bool Verify(string password) => password.Length is >= 12 and <= 128 && CryptographicOperations.FixedTimeEquals(
        Rfc2898DeriveBytes.Pbkdf2(password, Convert.FromBase64String(PasswordSalt), PasswordIterations, HashAlgorithmName.SHA256, 32), Convert.FromBase64String(PasswordHash));
}

// Only the discovery registry and pending pairing tickets live here. Tunnel bytes are opaque inner TLS records.
public sealed class RelayServer : IAsyncDisposable
{
    private sealed class Session(string id, Envelope profile)
    {
        public string Id { get; } = id;
        public string Token { get; } = RelayPacket.NewSecret();
        public Envelope Profile { get; set; } = profile;
        public Queue<RelayInvite> Invitations { get; } = new();
    }
    private sealed class Pairing(string from, string to)
    {
        public string From { get; } = from;
        public string To { get; } = to;
        public TaskCompletionSource<TlsChannel> Joined { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Done { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
    private readonly RelayConfiguration config;
    private readonly X509Certificate2 certificate;
    private readonly CancellationTokenSource stop = new();
    private readonly object gate = new();
    private readonly Dictionary<string, Session> sessions = [];
    private readonly Dictionary<string, Pairing> tickets = [];
    private readonly ConcurrentDictionary<long, Task> handlers = new();
    private readonly SemaphoreSlim capacity = new(512);
    private readonly SemaphoreSlim passwordWork = new(2);
    private readonly Dictionary<string, (DateTimeOffset Start, int Count)> attempts = [];
    private long nextHandler;
    private TcpListener? listener;
    private Task? acceptLoop;
    private readonly HashSet<string> bannedIps;
    public int OnlineCount { get { lock (gate) return sessions.Count; } }
    public int Port { get; private set; }
    public event Action<string>? Diagnostic;

    public RelayServer(RelayConfiguration config, X509Certificate2 certificate)
    {
        config.Validate(); this.config = config; this.certificate = certificate;
        bannedIps = config.BannedIps.Select(RelayAdministration.NormalizeIp).ToHashSet(StringComparer.Ordinal);
    }
    public void Start(IPAddress? bind = null)
    {
        if (OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Сервер запускается на Linux. Клиент Windows подключается к нему по TLS.");
        listener = new TcpListener(bind ?? IPAddress.Any, config.Port); listener.Start(128);
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        acceptLoop = AcceptAsync();
    }
    private async Task AcceptAsync()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var tcp = await listener!.AcceptTcpClientAsync(stop.Token);
                if (bannedIps.Contains(RelayAdministration.NormalizeIp(((IPEndPoint)tcp.Client.RemoteEndPoint!).Address.ToString()))) { tcp.Dispose(); continue; }
                if (!capacity.Wait(0)) { tcp.Dispose(); continue; }
                long id = Interlocked.Increment(ref nextHandler);
                var task = ServeAsync(tcp);
                handlers[id] = task;
                _ = task.ContinueWith(t => { handlers.TryRemove(id, out _); _ = t.Exception; }, TaskScheduler.Default);
            }
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException) { }
    }
    private Session RequireSession(string id, string token)
    {
        lock (gate)
        {
            if (!sessions.TryGetValue(id, out var session) || !RelayPacket.SameSecret(session.Token, token)) throw new InvalidDataException("Сессия истекла. Подключитесь повторно.");
            return session;
        }
    }
    private static void Validate(RelayPacket p)
    {
        if (p.Version != 1 || p.Kind is not { Length: >= 1 and <= 20 } || p.Token is not { Length: <= 64 } || p.Ticket is not { Length: <= 64 } || p.PeerId is not { Length: <= 64 } || p.Password is not { Length: <= 128 })
            throw new InvalidDataException("Некорректный запрос.");
    }
    private bool AllowPasswordAttempt(string ip)
    {
        lock (gate)
        {
            var now = DateTimeOffset.UtcNow;
            foreach (var old in attempts.Where(x => now - x.Value.Start > TimeSpan.FromMinutes(1)).Select(x => x.Key).ToList()) attempts.Remove(old);
            if (!attempts.TryGetValue(ip, out var value))
            {
                if (attempts.Count >= 1024) return false;
                value = (now, 0);
            }
            return value.Count < 8;
        }
    }
    private void FailedPassword(string ip)
    {
        lock (gate)
        {
            attempts.TryGetValue(ip, out var value);
            attempts[ip] = (value.Count == 0 ? DateTimeOffset.UtcNow : value.Start, value.Count + 1);
        }
    }
    private async Task ServeAsync(TcpClient tcp)
    {
        using (tcp)
        {
            TlsChannel? channel = null;
            try
            {
                using var header = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                header.CancelAfter(TimeSpan.FromSeconds(10));
                channel = await TlsChannel.OpenAsync(tcp, certificate, true, RelayPacket.ValidIdentity, header.Token);
                using (channel)
                {
                    var request = await Wire.ReadAsync<RelayPacket>(channel.Stream, header.Token);
                    Validate(request);
                    if (request.Kind == "login")
                    {
                        if (!RelayPacket.ValidProfile(request.Profile) || request.Profile!.Avatar.Length != 0) throw new InvalidDataException("Некорректный профиль.");
                        string ip = ((IPEndPoint)tcp.Client.RemoteEndPoint!).Address.ToString();
                        if (!AllowPasswordAttempt(ip) || !await passwordWork.WaitAsync(0, header.Token))
                        { await Wire.WriteAsync(channel.Stream, new RelayPacket { Kind = "error", Error = "Слишком много попыток. Повторите позже." }, header.Token); return; }
                        bool valid;
                        try { valid = config.Verify(request.Password); } finally { passwordWork.Release(); }
                        request.Password = "";
                        if (!valid) { FailedPassword(ip); await Wire.WriteAsync(channel.Stream, new RelayPacket { Kind = "error", Error = "Неверный пароль сервера." }, header.Token); return; }
                        await ControlAsync(channel, request.Profile, header.Token);
                    }
                    else if (request.Kind == "connect") await ConnectAsync(channel, request, header.Token);
                    else if (request.Kind == "join") await JoinAsync(channel, request, header.Token);
                    else throw new InvalidDataException("Неизвестный запрос.");
                }
            }
            catch (Exception ex) when (ex is IOException or SocketException or System.Security.Authentication.AuthenticationException or OperationCanceledException or System.Text.Json.JsonException or InvalidDataException)
            {
                // Never print requests, credentials, names, tickets or tunnel contents.
                Diagnostic?.Invoke("connection ended: " + ex.GetType().Name);
            }
            finally { channel?.Dispose(); capacity.Release(); }
        }
    }
    private async Task ControlAsync(TlsChannel channel, Envelope profile, CancellationToken loginToken)
    {
        Session? session = null;
        string error = "";
        lock (gate)
        {
            if (sessions.ContainsKey(channel.PeerId)) error = "Этот профиль уже подключён. Не копируйте папку data на другое устройство.";
            else if (sessions.Count >= config.MaxClients) error = "Сервер заполнен.";
            else { session = new(channel.PeerId, profile); sessions.Add(session.Id, session); }
        }
        if (session == null) { await Wire.WriteAsync(channel.Stream, new RelayPacket { Kind = "error", Error = error }, loginToken); return; }
        try
        {
            await Wire.WriteAsync(channel.Stream, new RelayPacket { Kind = "welcome", Token = session.Token }, loginToken);
            while (!stop.IsCancellationRequested)
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(stop.Token); idle.CancelAfter(TimeSpan.FromSeconds(20));
                var p = await Wire.ReadAsync<RelayPacket>(channel.Stream, idle.Token); Validate(p);
                if (p.Kind != "poll" || !RelayPacket.ValidProfile(p.Profile) || p.Profile!.Avatar.Length != 0) throw new InvalidDataException("Некорректный запрос списка.");
                RelayPacket answer = new() { Kind = "peers" };
                lock (gate)
                {
                    session.Profile = p.Profile;
                    answer.Peers = sessions.Values.Where(x => x.Id != session.Id).Select(x => new RelayPeer(x.Id, x.Profile.Name, x.Profile.Port)).ToList();
                    while (session.Invitations.TryDequeue(out var invitation)) if (tickets.ContainsKey(invitation.Ticket)) answer.Invitations.Add(invitation);
                }
                await Wire.WriteAsync(channel.Stream, answer, idle.Token);
            }
        }
        finally
        {
            lock (gate)
            {
                sessions.Remove(session.Id);
                foreach (var pair in tickets.Where(x => x.Value.From == session.Id || x.Value.To == session.Id).ToList()) { tickets.Remove(pair.Key); pair.Value.Joined.TrySetCanceled(); }
            }
        }
    }
    private async Task ConnectAsync(TlsChannel source, RelayPacket request, CancellationToken headerToken)
    {
        RequireSession(source.PeerId, request.Token);
        if (!RelayPacket.ValidIdentity(request.PeerId) || request.PeerId == source.PeerId) throw new InvalidDataException("Некорректный получатель.");
        string ticket = RelayPacket.NewSecret(); Pairing pair = new(source.PeerId, request.PeerId);
        lock (gate)
        {
            if (!sessions.TryGetValue(request.PeerId, out var recipient) || recipient.Invitations.Count >= 8 || tickets.Count >= config.MaxClients * 4)
                throw new InvalidDataException("Получатель недоступен или занят.");
            tickets.Add(ticket, pair); recipient.Invitations.Enqueue(new(ticket, source.PeerId));
        }
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token); timeout.CancelAfter(TimeSpan.FromSeconds(35));
            var target = await pair.Joined.Task.WaitAsync(timeout.Token);
            await Wire.WriteAsync(source.Stream, new RelayPacket { Kind = "ready" }, timeout.Token);
            await Wire.WriteAsync(target.Stream, new RelayPacket { Kind = "ready" }, timeout.Token);
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop.Token); lifetime.CancelAfter(TimeSpan.FromMinutes(12));
            var toTarget = source.Stream.CopyToAsync(target.Stream, 65536, lifetime.Token);
            var toSource = target.Stream.CopyToAsync(source.Stream, 65536, lifetime.Token);
            await Task.WhenAny(toTarget, toSource);
            lifetime.Cancel(); source.Client.Dispose(); target.Client.Dispose();
            try { await Task.WhenAll(toTarget, toSource); } catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException) { }
        }
        finally { lock (gate) tickets.Remove(ticket); pair.Done.TrySetResult(); }
    }
    private async Task JoinAsync(TlsChannel target, RelayPacket request, CancellationToken headerToken)
    {
        RequireSession(target.PeerId, request.Token);
        Pairing pair;
        lock (gate)
        {
            if (!tickets.TryGetValue(request.Ticket, out pair!) || pair.To != target.PeerId || pair.Joined.Task.IsCompleted) throw new InvalidDataException("Приглашение истекло.");
            if (!pair.Joined.TrySetResult(target)) throw new InvalidDataException("Приглашение использовано.");
        }
        await pair.Done.Task.WaitAsync(TimeSpan.FromMinutes(13), stop.Token);
    }
    public async ValueTask DisposeAsync()
    {
        stop.Cancel(); listener?.Stop();
        try { await Task.WhenAll(handlers.Values.Append(acceptLoop ?? Task.CompletedTask)).WaitAsync(TimeSpan.FromSeconds(10)); }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or IOException) { }
    }
}

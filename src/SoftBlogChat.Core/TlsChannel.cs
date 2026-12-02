using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SoftBlogChat.Core;

internal sealed class TlsChannel(TcpClient client, Stream stream, string peerId, bool viaRelay = false, IDisposable? extra = null) : IDisposable
{
    public TcpClient Client { get; } = client;
    public Stream Stream { get; } = stream;
    public string PeerId { get; } = peerId;
    public bool ViaRelay { get; } = viaRelay;
    private int disposed;
    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        try { Stream.Dispose(); } catch (IOException) { }
        try { extra?.Dispose(); } catch (IOException) { }
        Client.Dispose();
    }

    public static async Task<TlsChannel> ConnectAsync(string host, int port, X509Certificate2 identity, string expected, CancellationToken token)
    {
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(host, port, token);
            return await OpenAsync(client, identity, false, id => string.Equals(id, expected, StringComparison.Ordinal), token);
        }
        catch { client.Dispose(); throw; }
    }

    public static async Task<TlsChannel> OpenAsync(TcpClient client, X509Certificate2 identity, bool server, Func<string, bool> accept, CancellationToken token)
        => await OpenAsync(client, client.GetStream(), identity, server, accept, token);

    public static async Task<TlsChannel> OpenAsync(TcpClient client, Stream transport, X509Certificate2 identity, bool server, Func<string, bool> accept, CancellationToken token, bool viaRelay = false, IDisposable? extra = null)
    {
        var ssl = new SslStream(transport, false, (_, cert, _, _) => cert != null && accept(RelaySerialization.Fingerprint(cert)));
        try
        {
            if (server)
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = identity, ClientCertificateRequired = true, EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13, CertificateRevocationCheckMode = X509RevocationMode.NoCheck }, token);
            else
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "SoftBlogChat", ClientCertificates = new X509CertificateCollection { identity }, LocalCertificateSelectionCallback = (_, _, _, _, _) => identity, EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13, CertificateRevocationCheckMode = X509RevocationMode.NoCheck }, token);
            if (ssl.RemoteCertificate == null) throw new AuthenticationException("Отсутствует сертификат устройства.");
            return new(client, ssl, RelaySerialization.Fingerprint(ssl.RemoteCertificate), viaRelay, extra);
        }
        catch { ssl.Dispose(); throw; }
    }
}

public static class CertificateFiles
{
    public static X509Certificate2 LoadOrCreate(string directory)
    {
        Directory.CreateDirectory(directory);
        string cert = Path.Combine(directory, "server.crt"), key = Path.Combine(directory, "server.key");
        if (!File.Exists(cert) && !File.Exists(key))
        {
            using var rsa = RSA.Create(3072);
            var request = new CertificateRequest("CN=SoftBlogChat Relay", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
            File.WriteAllBytes(cert, created.RawData); File.WriteAllBytes(key, rsa.ExportPkcs8PrivateKey());
        }
        if (!File.Exists(cert) || !File.Exists(key)) throw new InvalidDataException("Отсутствует один из файлов сертификата сервера. Восстановите пару server.crt/server.key.");
        using var pub = X509CertificateLoader.LoadCertificateFromFile(cert);
        using var privateKey = RSA.Create(); privateKey.ImportPkcs8PrivateKey(File.ReadAllBytes(key), out _);
        var loaded = pub.CopyWithPrivateKey(privateKey);
        if (loaded.NotAfter.ToUniversalTime() < DateTime.UtcNow) { loaded.Dispose(); throw new InvalidDataException("Срок действия сертификата сервера истёк."); }
        return loaded;
    }
}

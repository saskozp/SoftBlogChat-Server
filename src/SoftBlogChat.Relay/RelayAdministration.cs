using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SoftBlogChat.Core;

namespace SoftBlogChat.Relay;

// Invoked locally by the root-only administrative script. No wire protocol operation reaches this class.
public static class RelayAdministration
{
    public static RelayConfiguration LoadConfiguration(string directory)
    {
        var configuration = JsonSerializer.Deserialize<RelayConfiguration>(File.ReadAllText(Path.Combine(directory, "config.json")), RelaySerialization.Json)
            ?? throw new InvalidDataException("Нет конфигурации сервера.");
        configuration.Validate(); return configuration;
    }

    public static X509Certificate2 LoadCertificate(string directory, RelayConfiguration configuration)
    {
        X509Certificate2 certificate;
        if (configuration.CertificateFile.Length > 0)
            certificate = X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(directory, configuration.CertificateFile), null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
        else
        {
            if (!File.Exists(Path.Combine(directory, "server.crt")) || !File.Exists(Path.Combine(directory, "server.key")))
                throw new InvalidDataException("Восстановите сертификат server.crt и ключ server.key из резервной копии.");
            certificate = CertificateFiles.LoadOrCreate(directory);
        }
        if (!certificate.HasPrivateKey || certificate.NotAfter.ToUniversalTime() < DateTime.UtcNow)
        { certificate.Dispose(); throw new InvalidDataException("Нет закрытого ключа сертификата или истёк срок его действия."); }
        return certificate;
    }

    public static void SetPassword(string directory, string password)
    {
        var configuration = LoadConfiguration(directory);
        var verifier = RelayConfiguration.Create(password, configuration.Port);
        configuration.PasswordSalt = verifier.PasswordSalt; configuration.PasswordHash = verifier.PasswordHash; configuration.PasswordIterations = verifier.PasswordIterations;
        SaveConfiguration(directory, configuration);
    }

    public static string RenewCertificate(string directory)
    {
        var configuration = LoadConfiguration(directory);
        using var rsa = RSA.Create(3072);
        var request = new CertificateRequest("CN=SoftBlogChat Relay", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        string filename = "server-" + Guid.NewGuid().ToString("N") + ".pfx";
        byte[] privateData = certificate.Export(X509ContentType.Pkcs12);
        try { WritePrivateFile(Path.Combine(directory, filename), privateData); }
        finally { CryptographicOperations.ZeroMemory(privateData); }
        configuration.CertificateFile = filename;
        using var verified = LoadCertificate(directory, configuration);
        // The immutable file contains the whole pair; atomic config replacement commits the new identity.
        SaveConfiguration(directory, configuration);
        return RelaySerialization.Fingerprint(verified);
    }

    public static string NormalizeIp(string value)
    {
        if (!IPAddress.TryParse(value, out var address)) throw new ArgumentException("Укажите IPv4 или IPv6, без порта и без маски подсети.");
        return (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
    }

    public static void SetIpBan(string directory, string address, bool banned)
    {
        string normalized = NormalizeIp(address);
        var configuration = LoadConfiguration(directory);
        var bans = configuration.BannedIps.Select(NormalizeIp).ToHashSet(StringComparer.Ordinal);
        if (banned) bans.Add(normalized); else bans.Remove(normalized);
        configuration.BannedIps = bans.Order(StringComparer.Ordinal).ToList();
        SaveConfiguration(directory, configuration);
    }

    private static void SaveConfiguration(string directory, RelayConfiguration configuration)
    {
        configuration.Validate();
        string path = Path.Combine(directory, "config.json"), temporary = Path.Combine(directory, ".config-" + Guid.NewGuid().ToString("N"));
        WritePrivateFile(temporary, JsonSerializer.SerializeToUtf8Bytes(configuration, new JsonSerializerOptions { WriteIndented = true }));
        try
        {
            // Contains only verifiers and certificate filenames, never a plaintext chat password.
            string backup = Path.Combine(directory, "config.json.previous");
            string backupTemporary = temporary + ".previous";
            WritePrivateFile(backupTemporary, File.ReadAllBytes(path));
            File.Move(backupTemporary, backup, true);
            File.Move(temporary, path, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private static void WritePrivateFile(string path, byte[] bytes)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var stream = new FileStream(path, options); stream.Write(bytes); stream.Flush(true);
    }
}

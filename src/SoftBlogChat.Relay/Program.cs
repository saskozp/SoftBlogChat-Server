using System.Text.Json;
using SoftBlogChat.Core;
using SoftBlogChat.Relay;

string directory = Path.GetFullPath(Argument("--data") ?? "/var/lib/softblogchat-relay");
string? Argument(string name) { int i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
try
{
    string configPath = Path.Combine(directory, "config.json");
    if (args.Contains("--init"))
    {
        if (File.Exists(configPath)) throw new InvalidOperationException("Конфигурация уже существует. Она не будет перезаписана.");
        string passwordFile = Argument("--password-file") ?? throw new ArgumentException("Укажите --password-file с паролем сервера.");
        var config = RelayConfiguration.Create(File.ReadAllText(passwordFile).TrimEnd('\r', '\n'), int.Parse(Argument("--port") ?? "45873"));
        config.Validate();
        Directory.CreateDirectory(directory);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        using var created = CertificateFiles.LoadOrCreate(directory);
        File.WriteAllText(configPath, JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true }));
        if (!OperatingSystem.IsWindows()) foreach (var file in Directory.EnumerateFiles(directory)) File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Console.WriteLine("SHA256: " + RelaySerialization.Fingerprint(created));
        return;
    }
    if (Argument("--admin") is string operation)
    {
        switch (operation)
        {
            case "password":
                string file = Argument("--password-file") ?? throw new ArgumentException("Укажите --password-file.");
                RelayAdministration.SetPassword(directory, File.ReadAllText(file).TrimEnd('\r', '\n'));
                Console.WriteLine("Пароль чата изменён. Укажите новый пароль на всех клиентах."); break;
            case "renew-certificate": Console.WriteLine("SHA256: " + RelayAdministration.RenewCertificate(directory)); break;
            case "ban-ip": case "unban-ip":
                string ip = Argument("--ip") ?? throw new ArgumentException("Укажите --ip.");
                RelayAdministration.SetIpBan(directory, ip, operation == "ban-ip");
                Console.WriteLine((operation == "ban-ip" ? "Заблокирован: " : "Разблокирован: ") + RelayAdministration.NormalizeIp(ip)); break;
            case "bans":
                var bans = RelayAdministration.LoadConfiguration(directory).BannedIps;
                if (bans.Count == 0) Console.WriteLine("Нет заблокированных IP-адресов.");
                else foreach (string banned in bans) Console.WriteLine(banned);
                break;
            default: throw new ArgumentException("Неизвестная команда управления.");
        }
        return;
    }
    var configuration = RelayAdministration.LoadConfiguration(directory);
    if (args.Contains("--show-port")) { Console.WriteLine(configuration.Port); return; }
    using var certificate = RelayAdministration.LoadCertificate(directory, configuration);
    if (args.Contains("--fingerprint")) { Console.WriteLine(RelaySerialization.Fingerprint(certificate)); return; }
    await using var server = new RelayServer(configuration, certificate);
    server.Start();
    Console.WriteLine($"SoftBlogChat relay listening on TCP {server.Port}; SHA256: {RelaySerialization.Fingerprint(certificate)}");
    using var shutdown = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; shutdown.Cancel(); };
    using var term = OperatingSystem.IsLinux() ? System.Runtime.InteropServices.PosixSignalRegistration.Create(System.Runtime.InteropServices.PosixSignal.SIGTERM, ctx => { ctx.Cancel = true; shutdown.Cancel(); }) : null;
    try { await Task.Delay(Timeout.Infinite, shutdown.Token); } catch (OperationCanceledException) { }
}
catch (Exception ex) { Console.Error.WriteLine(ex.Message); Environment.ExitCode = 1; }

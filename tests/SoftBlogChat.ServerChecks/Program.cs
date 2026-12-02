using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SoftBlogChat.Core;
using SoftBlogChat.Relay;

if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("Run these checks on Linux.");
int checks = 0;
void Check(bool condition, string description)
{
    if (!condition) throw new Exception("FAIL: " + description);
    Console.WriteLine("PASS: " + description); checks++;
}
string root = Path.Combine(Path.GetTempPath(), "SoftBlogChat-server-checks-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
var certificates = new List<X509Certificate2>();
var channels = new List<TlsChannel>();
RelayServer? server = null;
using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(90));
CancellationToken token = limit.Token;
string password = RelayPacket.NewSecret(), nextPassword = RelayPacket.NewSecret();
var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
int port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop();
string state = Path.Combine(root, "state"); Directory.CreateDirectory(state);
var configuration = RelayConfiguration.Create(password, port);
File.WriteAllText(Path.Combine(state, "config.json"), JsonSerializer.Serialize(configuration));
X509Certificate2 Identity(string name)
{
    var cert = CertificateFiles.LoadOrCreate(Path.Combine(root, name)); certificates.Add(cert); return cert;
}
async Task Restart()
{
    if (server != null) await server.DisposeAsync();
    var config = RelayAdministration.LoadConfiguration(state);
    var cert = RelayAdministration.LoadCertificate(state, config); certificates.Add(cert);
    server = new RelayServer(config, cert); server.Start(IPAddress.Loopback);
}
async Task<TlsChannel> Open(X509Certificate2 identity, string pin)
{
    var channel = await TlsChannel.ConnectAsync("127.0.0.1", port, identity, pin, token);
    channels.Add(channel); return channel;
}
async Task<RelayPacket> Request(TlsChannel channel, RelayPacket packet)
{
    await Wire.WriteAsync(channel.Stream, packet, token);
    return await Wire.ReadAsync<RelayPacket>(channel.Stream, token);
}
Envelope Profile(string name) => new() { Name = name, Port = 45872 };
async Task<bool> Refused(X509Certificate2 identity, string pin, RelayPacket packet)
{
    try { using var channel = await Open(identity, pin); return (await Request(channel, packet)).Kind == "error"; }
    catch (Exception ex) when (ex is IOException or AuthenticationException) { return true; }
}
try
{
    using var legacy = CertificateFiles.LoadOrCreate(state);
    string originalPin = RelaySerialization.Fingerprint(legacy);
    Check(configuration.Verify(password) && !configuration.Verify(nextPassword), "PBKDF2 verifies only the configured password");
    string before = File.ReadAllText(Path.Combine(state, "config.json")); bool rejected = false;
    try { RelayAdministration.SetPassword(state, "short"); } catch (ArgumentException) { rejected = true; }
    Check(rejected && before == File.ReadAllText(Path.Combine(state, "config.json")), "invalid password cannot modify configuration");
    RelayAdministration.SetPassword(state, nextPassword);
    var changed = RelayAdministration.LoadConfiguration(state);
    Check(changed.Verify(nextPassword) && !changed.Verify(password) && changed.PasswordSalt != configuration.PasswordSalt, "password rotation replaces password and salt");
    Check(!File.ReadAllText(Path.Combine(state, "config.json")).Contains(nextPassword), "configuration contains no plaintext password");
    using (var cert = RelayAdministration.LoadCertificate(state, changed)) Check(RelaySerialization.Fingerprint(cert) == originalPin, "password rotation preserves certificate");
    rejected = false; before = File.ReadAllText(Path.Combine(state, "config.json"));
    try { RelayAdministration.SetIpBan(state, "example.invalid", true); } catch (ArgumentException) { rejected = true; }
    Check(rejected && before == File.ReadAllText(Path.Combine(state, "config.json")), "invalid IP cannot modify configuration");
    RelayAdministration.SetIpBan(state, "2001:0db8:0:0::1", true);
    RelayAdministration.SetIpBan(state, "2001:db8::1", true);
    Check(RelayAdministration.LoadConfiguration(state).BannedIps.SequenceEqual(new[] { "2001:db8::1" }), "IP bans normalize and deduplicate addresses");
    string pin = RelayAdministration.RenewCertificate(state);
    Check(pin != originalPin && RelayAdministration.LoadConfiguration(state).Verify(nextPassword), "certificate rotation changes pin and preserves password");
    var rotated = RelayAdministration.LoadConfiguration(state);
    var ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    Check(File.GetUnixFileMode(Path.Combine(state, rotated.CertificateFile)) == ownerOnly && File.GetUnixFileMode(Path.Combine(state, "config.json")) == ownerOnly && File.GetUnixFileMode(Path.Combine(state, "config.json.previous")) == ownerOnly, "private certificate, configuration and rollback copy have mode 600");
    await Restart();
    var alice = Identity("alice"); var bob = Identity("bob"); var stranger = Identity("stranger");
    Check(await Refused(alice, originalPin, new() { Kind = "login", Password = nextPassword, Profile = Profile("A") }), "TLS rejects obsolete server pin");
    Check(await Refused(alice, pin, new() { Kind = "login", Password = password, Profile = Profile("A") }), "login rejects obsolete password");
    Check(await Refused(alice, pin, new() { Kind = "login", Password = nextPassword, Profile = new() { Name = "A", Port = 45872, Avatar = "private-avatar" } }), "relay does not accept avatar contents in discovery profile");
    var a = await Open(alice, pin);
    var aw = await Request(a, new() { Kind = "login", Password = nextPassword, Profile = Profile("Alice") });
    var b = await Open(bob, pin);
    var bw = await Request(b, new() { Kind = "login", Password = nextPassword, Profile = Profile("Bob") });
    Check(aw.Kind == "welcome" && bw.Kind == "welcome" && aw.Token.Length == 64 && aw.Token != bw.Token, "mutual TLS login creates distinct authenticated sessions");
    Check(await Refused(alice, pin, new() { Kind = "login", Password = nextPassword, Profile = Profile("Duplicate") }), "duplicate device certificate cannot register twice");
    var peers = await Request(a, new() { Kind = "poll", Profile = Profile("Alice") });
    string bobId = RelaySerialization.Fingerprint(bob), aliceId = RelaySerialization.Fingerprint(alice);
    Check(peers.Kind == "peers" && peers.Peers.Single().Id == bobId && peers.Peers.Single().Name == "Bob", "discovery returns authenticated peer identity and profile");
    Check(await Refused(stranger, pin, new() { Kind = "connect", Token = aw.Token, PeerId = bobId }), "session token is bound to the TLS client certificate");
    Check(await Refused(alice, pin, new() { Kind = "connect", Token = aw.Token, PeerId = aliceId }), "relay refuses a tunnel to the same device");
    var outgoing = await Open(alice, pin);
    await Wire.WriteAsync(outgoing.Stream, new RelayPacket { Kind = "connect", Token = aw.Token, PeerId = bobId }, token);
    RelayPacket invitation;
    do { await Task.Delay(30, token); invitation = await Request(b, new() { Kind = "poll", Profile = Profile("Bob") }); } while (invitation.Invitations.Count == 0);
    Check(invitation.Invitations.Single().PeerId == aliceId, "tunnel invitation names the authenticated initiating device");
    var incoming = await Open(bob, pin);
    await Wire.WriteAsync(incoming.Stream, new RelayPacket { Kind = "join", Token = bw.Token, Ticket = invitation.Invitations.Single().Ticket }, token);
    Check((await Wire.ReadAsync<RelayPacket>(outgoing.Stream, token)).Kind == "ready" && (await Wire.ReadAsync<RelayPacket>(incoming.Stream, token)).Kind == "ready", "paired tunnel confirms readiness at both ends");
    byte[] payload = System.Security.Cryptography.RandomNumberGenerator.GetBytes(90000), received = new byte[90000];
    var transfer = outgoing.Stream.WriteAsync(payload, token).AsTask();
    await incoming.Stream.ReadExactlyAsync(received, token); await transfer;
    Check(payload.SequenceEqual(received), "tunnel forwards opaque bytes without content transformation");
    await incoming.Stream.WriteAsync(new byte[] { 1, 2, 3, 4 }, token);
    byte[] reverse = new byte[4]; await outgoing.Stream.ReadExactlyAsync(reverse, token);
    Check(reverse.SequenceEqual(new byte[] { 1, 2, 3, 4 }), "tunnel forwards bytes in the reverse direction");
    Check(await Refused(bob, pin, new() { Kind = "join", Token = bw.Token, Ticket = invitation.Invitations.Single().Ticket }), "pairing ticket cannot be reused");
    before = File.ReadAllText(Path.Combine(state, "config.json"));
    try { await Request(a, new() { Kind = "password", Password = password }); } catch (IOException) { }
    Check(before == File.ReadAllText(Path.Combine(state, "config.json")), "chat connection cannot invoke local administration");
    outgoing.Dispose(); incoming.Dispose(); a.Dispose(); b.Dispose();
    RelayAdministration.SetIpBan(state, "127.0.0.1", true); await Restart();
    Check(await Refused(alice, pin, new() { Kind = "login", Password = nextPassword, Profile = Profile("A") }), "stored IP ban blocks a real TCP/TLS login");
    RelayAdministration.SetIpBan(state, "127.0.0.1", false); await Restart();
    using var restored = await Open(alice, pin);
    Check((await Request(restored, new() { Kind = "login", Password = nextPassword, Profile = Profile("A") })).Kind == "welcome", "unban restores access after restart");
    Check(RelayAdministration.LoadConfiguration(state).BannedIps.Contains("2001:db8::1"), "unrelated ban survives certificate and restart operations");
    using var invalidFrame = new MemoryStream(); byte[] prefix = new byte[4]; BinaryPrimitives.WriteInt32BigEndian(prefix, Wire.MaxFrame + 1); invalidFrame.Write(prefix); invalidFrame.Position = 0;
    rejected = false; try { await Wire.ReadAsync<RelayPacket>(invalidFrame, token); } catch (InvalidDataException) { rejected = true; }
    Check(rejected, "framing rejects oversized input before payload allocation");
    Console.WriteLine($"ALL SERVER CHECKS PASSED: {checks}");
}
finally
{
    foreach (var channel in channels) channel.Dispose();
    if (server != null) await server.DisposeAsync();
    foreach (var certificate in certificates) certificate.Dispose();
    if (Path.GetFullPath(root).StartsWith(Path.GetFullPath(Path.GetTempPath()), StringComparison.Ordinal) && Path.GetFileName(root).StartsWith("SoftBlogChat-server-checks-", StringComparison.Ordinal)) Directory.Delete(root, true);
}

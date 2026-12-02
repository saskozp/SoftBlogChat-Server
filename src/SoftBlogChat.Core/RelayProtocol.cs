using System.Security.Cryptography;

namespace SoftBlogChat.Core;

public sealed class RelayPacket
{
    public int Version { get; set; } = 1;
    public string Kind { get; set; } = "";
    public string Password { get; set; } = "";
    public string Token { get; set; } = "";
    public string PeerId { get; set; } = "";
    public string Ticket { get; set; } = "";
    public string Error { get; set; } = "";
    public Envelope? Profile { get; set; }
    public List<RelayPeer> Peers { get; set; } = [];
    public List<RelayInvite> Invitations { get; set; } = [];
    public static bool ValidIdentity(string? id) => id != null && id.Length == 64 && id.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    public static bool ValidProfile(Envelope? p) => p != null && p.Name is { Length: >= 1 and <= 60 } && p.Avatar is { Length: <= 180000 } && p.Port is >= 1 and <= 65535;
    public static string NewSecret() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
    public static bool SameSecret(string a, string b) => a.Length == b.Length && CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(a), System.Text.Encoding.UTF8.GetBytes(b));
}

public sealed record RelayPeer(string Id, string Name, int Port);
public sealed record RelayInvite(string Ticket, string PeerId);

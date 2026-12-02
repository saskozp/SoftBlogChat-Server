namespace SoftBlogChat.Core;

public sealed class Room
{
    public int Revision { get; set; }
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public string OwnerId { get; set; } = "";
    public List<string> Members { get; set; } = [];
}

public sealed class Envelope
{
    public DateTimeOffset? EditedAt { get; set; }
    public string TargetId { get; set; } = "";
    public int MessageRevision { get; set; }
    public bool DeleteMessage { get; set; }
    public DateTimeOffset OriginalTime { get; set; }
    public List<string> Features { get; set; } = [];
    public int RoomRevision { get; set; }
    public int FileProtocol { get; set; }
    public int Version { get; set; } = 1;
    public string Kind { get; set; } = "hello";
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public string Avatar { get; set; } = "";
    public int Port { get; set; }
    public string Text { get; set; } = "";
    public string RoomId { get; set; } = "";
    public Room? Room { get; set; }
    public DateTimeOffset Time { get; set; } = DateTimeOffset.UtcNow;
    public string FileName { get; set; } = "";
    public long FileSize { get; set; }
    public string FileHash { get; set; } = "";
}

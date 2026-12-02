using System.Buffers.Binary;
using System.Text.Json;

namespace SoftBlogChat.Core;

public static class Wire
{
    public const int MaxFrame = 512 * 1024;
    public static async Task WriteAsync<T>(Stream stream, T value, CancellationToken token)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, RelaySerialization.Json);
        if (bytes.Length > MaxFrame) throw new InvalidDataException("Слишком большой пакет.");
        byte[] prefix = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(prefix, bytes.Length);
        await stream.WriteAsync(prefix, token);
        await stream.WriteAsync(bytes, token);
        await stream.FlushAsync(token);
    }

    public static async Task<T> ReadAsync<T>(Stream stream, CancellationToken token)
    {
        byte[] prefix = new byte[4];
        await stream.ReadExactlyAsync(prefix, token);
        int size = BinaryPrimitives.ReadInt32BigEndian(prefix);
        if (size is < 2 or > MaxFrame) throw new InvalidDataException("Некорректная длина пакета.");
        byte[] bytes = new byte[size];
        await stream.ReadExactlyAsync(bytes, token);
        return JsonSerializer.Deserialize<T>(bytes, RelaySerialization.Json) ?? throw new InvalidDataException("Пустой пакет.");
    }

    public static async Task CopyExactlyAsync(Stream source, Stream target, long length, CancellationToken token, Action<long>? progress = null)
    {
        byte[] buffer = new byte[65536];
        long copied = 0;
        while (length > 0)
        {
            int count = await source.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, length)), token);
            if (count == 0) throw new EndOfStreamException("Передача прервана.");
            await target.WriteAsync(buffer.AsMemory(0, count), token);
            length -= count;
            copied += count; progress?.Invoke(copied);
        }
    }
}

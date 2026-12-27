using System.Formats.Cbor;

namespace ZeroProofly.Interop;

/// <summary>Writes answers that our own library would not.</summary>
internal static class Cbor
{
    public static readonly byte[] True = Write(w => w.WriteBoolean(true));
    public static readonly byte[] Null = Write(w => w.WriteNull());

    public static byte[] Int(int value) => Write(w => w.WriteInt32(value));
    public static byte[] Text(string value) => Write(w => w.WriteTextString(value));
    public static byte[] Bytes(byte[] value) => Write(w => w.WriteByteString(value));
    public static byte[] Date(string text) => Write(w => { w.WriteTag(CborTag.DateTimeString); w.WriteTextString(text); });
    public static byte[] Embedded(byte[] content) => Write(w => { w.WriteTag(CborTag.EncodedCborDataItem); w.WriteByteString(content); });

    public static byte[] List(params byte[][] items) => Write(w =>
    {
        w.WriteStartArray(items.Length);
        foreach (var item in items) w.WriteEncodedValue(item);
        w.WriteEndArray();
    });

    public static byte[] Map(params (byte[] Key, byte[] Value)[] fields) => Write(w =>
    {
        w.WriteStartMap(fields.Length);
        foreach (var (key, value) in fields)
        {
            w.WriteEncodedValue(key);
            w.WriteEncodedValue(value);
        }
        w.WriteEndMap();
    });

    private static byte[] Write(Action<CborWriter> write)
    {
        var writer = new CborWriter();
        write(writer);
        return writer.Encode();
    }
}

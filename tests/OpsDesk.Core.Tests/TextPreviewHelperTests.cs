using System.IO.Compression;
using System.Text;
using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class TextPreviewHelperTests
{
    [Fact]
    public void Decode_handles_tfstate_json_and_TryFormatJson_indents_minified_payload()
    {
        const string compact = "{\"version\":4,\"terraform_version\":\"1.9.0\",\"resources\":[{\"type\":\"null_resource\"}]}";
        FileTextPreviewResult res = TextPreviewHelper.Decode(Encoding.UTF8.GetBytes(compact), compact.Length, 262144, "terraform.tfstate");

        Assert.False(res.IsBinary);
        Assert.False(res.IsEmpty);
        Assert.False(res.IsTruncated);
        Assert.True(res.IsJsonLike);
        Assert.Equal("UTF-8", res.EncodingName);
        Assert.Equal(1, res.LineCount);

        Assert.True(TextPreviewHelper.TryFormatJson(res.Text, out string pretty));
        Assert.Contains("\n  \"version\": 4", pretty);
    }

    [Fact]
    public void Decode_handles_empty_zero_byte_file()
    {
        FileTextPreviewResult res = TextPreviewHelper.Decode([], 0, 262144, "empty.txt");
        Assert.True(res.IsEmpty);
        Assert.False(res.IsBinary);
        Assert.Equal("Empty", res.EncodingName);
        Assert.Equal(0, res.LineCount);
    }

    [Fact]
    public void Decode_handles_utf8_bom_utf16_le_and_utf16_be_without_false_binary()
    {
        byte[] utf8Bom = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("hello\r\nworld")];
        FileTextPreviewResult r8 = TextPreviewHelper.Decode(utf8Bom, utf8Bom.Length, 4096, "a.txt");
        Assert.Equal("UTF-8 (BOM)", r8.EncodingName);
        Assert.False(r8.IsBinary);
        Assert.Equal("hello\nworld", r8.Text);
        Assert.Equal(2, r8.LineCount);

        byte[] utf16Le = [0xFF, 0xFE, .. Encoding.Unicode.GetBytes("line1\nline2")];
        FileTextPreviewResult rLe = TextPreviewHelper.Decode(utf16Le, utf16Le.Length, 4096, "u16le.txt");
        Assert.Equal("UTF-16 LE", rLe.EncodingName);
        Assert.False(rLe.IsBinary);
        Assert.Equal("line1\nline2", rLe.Text);

        byte[] utf16Be = [0xFE, 0xFF, .. Encoding.BigEndianUnicode.GetBytes("hi")];
        FileTextPreviewResult rBe = TextPreviewHelper.Decode(utf16Be, utf16Be.Length, 4096, "u16be.txt");
        Assert.Equal("UTF-16 BE", rBe.EncodingName);
        Assert.False(rBe.IsBinary);
        Assert.Equal("hi", rBe.Text);
    }

    [Fact]
    public void Decode_detects_binary_files()
    {
        byte[] bin = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
        FileTextPreviewResult res = TextPreviewHelper.Decode(bin, bin.Length, 4096, "image.png");
        Assert.True(res.IsBinary);
        Assert.Equal("Binary", res.EncodingName);
    }

    [Fact]
    public void Decode_decompresses_gzip_content_encoding()
    {
        const string json = "{\"ok\":true,\"items\":[1,2,3]}";
        using MemoryStream gzStream = new();
        using (GZipStream gz = new(gzStream, CompressionLevel.Fastest, leaveOpen: true))
        {
            byte[] src = Encoding.UTF8.GetBytes(json);
            gz.Write(src, 0, src.Length);
        }

        byte[] compressed = gzStream.ToArray();
        FileTextPreviewResult res = TextPreviewHelper.Decode(compressed, compressed.Length, 65536, "state.tfstate", "gzip");
        Assert.False(res.IsBinary);
        Assert.True(res.IsJsonLike);
        Assert.Equal("gzip · UTF-8", res.EncodingName);
        Assert.Equal(json, res.Text);
    }

    [Fact]
    public void Decode_trims_partial_utf8_sequence_at_truncation_boundary()
    {
        byte[] twoEmojis = Encoding.UTF8.GetBytes("A😀B"); // 1 + 4 + 1 = 6 bytes
        FileTextPreviewResult res = TextPreviewHelper.Decode(twoEmojis, 100, maxBytes: 3, fileName: "log.txt");
        Assert.True(res.IsTruncated);
        Assert.Equal("A", res.Text);
        Assert.DoesNotContain('\uFFFD', res.Text);
    }

    [Fact]
    public void SplitForVirtualDisplay_splits_long_lines_preserving_line_numbers_and_content()
    {
        string longLine = new('a', 4500);
        string text = $"first\n{longLine}\nlast";
        IReadOnlyList<PreviewDisplayLine> lines = TextPreviewHelper.SplitForVirtualDisplay(text, maxSegmentChars: 2000);

        Assert.Equal(5, lines.Count);
        Assert.Equal(new PreviewDisplayLine(1, "first", false), lines[0]);
        Assert.Equal(2, lines[1].LineNumber);
        Assert.False(lines[1].IsContinuation);
        Assert.Equal("2", lines[1].LineLabel);
        Assert.Equal(2000, lines[1].Text.Length);
        Assert.True(lines[2].IsContinuation);
        Assert.Equal("↳", lines[2].LineLabel);
        Assert.Equal(500, lines[3].Text.Length);
        Assert.Equal(new PreviewDisplayLine(3, "last", false), lines[4]);
    }

    [Fact]
    public void ParseTotalLengthFromContentRange_parses_standard_and_rejects_invalid()
    {
        Assert.Equal(1048576L, TextPreviewHelper.ParseTotalLengthFromContentRange("bytes 0-262143/1048576"));
        Assert.Equal(-1L, TextPreviewHelper.ParseTotalLengthFromContentRange("bytes 0-10/*"));
        Assert.Equal(-1L, TextPreviewHelper.ParseTotalLengthFromContentRange(null));
    }
}

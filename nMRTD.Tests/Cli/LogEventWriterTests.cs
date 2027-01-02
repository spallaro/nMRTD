using nMRTD.Cli;
using nMRTD.Logging;

namespace nMRTD.Tests.Cli;

/// <summary>The lines of the trace of <c>--verbose</c>.</summary>
public class LogEventWriterTests
{
    private static string Write(LogLevel level, string category, string message, Exception? exception = null)
    {
        var output = new StringWriter();
        new LogEventWriter(output).Write(new LogEvent(DateTimeOffset.Now, level, category, message, exception));
        return output.ToString();
    }

    [Fact]
    public void Command() => Assert.EndsWith("  -> 00A4" + Environment.NewLine, Write(LogLevel.Debug, "APDU", "--> 00A4"));

    [Theory]
    [InlineData("9000", "  (OK)")]
    [InlineData("6A82", "  (File not found)")]
    [InlineData("6110", "  (More data available)")]
    [InlineData("63C0", "  (Verification failed)")]
    [InlineData("6581", "  (Error)")]
    [InlineData("zzzz", "")]
    [InlineData("9", "")]
    public void ResponseHasTheMeaningOfTheStatusWord(string sw, string meaning) =>
        Assert.EndsWith($"  <- data SW={sw}{meaning}{Environment.NewLine}", Write(LogLevel.Debug, "APDU", $"<-- data SW={sw}"));

    [Theory]
    [InlineData(LogLevel.Warning, "[PACE] WARN: text")]
    [InlineData(LogLevel.Information, "[PACE] text")]
    [InlineData(LogLevel.Debug, "[PACE] text")]
    public void Message(LogLevel level, string expected) => Assert.EndsWith(expected + Environment.NewLine, Write(level, "PACE", "text"));

    [Fact]
    public void ErrorHasItsCauses()
    {
        string text = Write(LogLevel.Error, "PACE", "failed", new IOException("outer", new InvalidOperationException("inner")));

        Assert.Contains("[PACE] ERROR: failed", text);
        Assert.Contains("-> IOException: outer", text);
        Assert.Contains("caused by InvalidOperationException: inner", text);
    }
}

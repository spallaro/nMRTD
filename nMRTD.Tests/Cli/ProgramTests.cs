using System.Reflection;
using nMRTD.Cli;

namespace nMRTD.Tests.Cli;

/// <summary>The start of the tool, up to the search of the reader: the exit code of each early end.</summary>
public sealed class ProgramTests : IDisposable
{
    private const string NoSuchReader = "No such reader";

    private readonly string _folder = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName())).FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private static int Run(params string[] args) => (int)typeof(CliOptions).Assembly.EntryPoint!.Invoke(null, BindingFlags.DoNotWrapExceptions, null, [args], null)!;

    [Fact]
    public void HelpSucceeds() => Assert.Equal(ExitCodes.Success, Run("--help"));

    [Fact]
    public void InvalidArguments() => Assert.Equal(ExitCodes.InvalidArguments, Run("--unknown"));

    [Fact]
    public void MissingAccessKey() => Assert.Equal(ExitCodes.MissingAccessKey, Run());

    /// <summary>With or without a reader, or a PC/SC service.</summary>
    [Fact]
    public void ListOfTheReaders() => Assert.Contains(Run("--list-readers"), new[] { ExitCodes.Success, ExitCodes.ReaderNotFound });

    [Fact]
    public void MissingCscaPath() =>
        Assert.Equal(ExitCodes.CscaNotLoaded, Run("--can", "123456", "--csca", Path.Combine(_folder, "missing"), "--verbose"));

    [Fact]
    public void CscaFolderWithoutCertificates()
    {
        File.WriteAllText(Path.Combine(_folder, "broken.cer"), "not a certificate");

        Assert.Equal(ExitCodes.CscaNotLoaded, Run("--can", "123456", "--csca", _folder, "--output-json"));
    }

    [Fact]
    public void ReaderThatIsNotThereWithoutWaiting() =>
        Assert.Equal(ExitCodes.ReaderNotFound, Run("--can", "123456", "--no-wait", "--reader", NoSuchReader));
}

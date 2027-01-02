using nMRTD.Cli;
using nMRTD.Logging;
using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;
using PCSC;

namespace nMRTD.Tests.Cli;

/// <summary>The run of the tool (<see cref="DocumentRun"/>) with a scripted PC/SC reader and a simulated chip: the messages
/// of the wait and the exit code of what stops the reading.</summary>
public class DocumentRunTests
{
    private const SCRState Present = SCRState.Present | SCRState.Changed;

    private static readonly string[] Mrz = ["--doc", SimulatedDocument.DocumentNumber, "--dob", SimulatedDocument.DateOfBirth,
        "--doe", SimulatedDocument.DateOfExpiry];

    private readonly StringWriter _log = new();
    private readonly StringWriter _messages = new();
    private readonly List<LogEvent> _trace = [];
    private int _detected;

    [Fact]
    public void DocumentIsReadWithExclusiveAccess()
    {
        FakePcsc pcsc = WithDocument();

        ReadReport report = Run(pcsc, [.. Mrz, "--verbose"]);

        Assert.Equal(ExitCodes.Success, report.ExitCode());
        Assert.Equal("R1", report.Environment.Reader);
        Assert.Equal([("R1", SCardShareMode.Exclusive)], pcsc.Connections);
        Assert.Equal(1, _detected);
        Assert.Contains("Connected to the document on R1.", _log.ToString());
        Assert.NotEmpty(_trace);
        Assert.Empty(_messages.ToString());
    }

    [Fact]
    public void SharedAccess()
    {
        FakePcsc pcsc = WithDocument();

        Assert.Equal(ExitCodes.Success, Run(pcsc, [.. Mrz, "--shared", "--verbose"]).ExitCode());

        Assert.Equal([("R1", SCardShareMode.Shared)], pcsc.Connections);
        Assert.Contains("on R1 (shared).", _log.ToString());
    }

    [Fact]
    public void ProgressOfALongFileIsWrittenAtEachQuarter()
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.ApplicationFiles[PassportService.EF_DG11] = [0x6B, 0x82, 0x20, 0x00, .. new byte[0x2000]];

        Run(WithDocument(), [.. Mrz, "--verbose"], chip);

        Assert.Equal(4, _log.ToString().Split("  File 010B: ").Length - 1);
        Assert.Contains("  File 010B: 8196 of 8196 bytes.", _log.ToString());
    }

    [Theory]
    [InlineData(null, "Waiting for a PC/SC reader to be connected")]
    [InlineData("R1", "Waiting for the reader \"R1\" to be connected")]
    public void EachWaitHasItsMessage(string? reader, string noReader)
    {
        var pcsc = new FakePcsc
        {
            Readers = call => call == 0 ? [] : ["R1"],
            StatusChange = (call, states) => Set(states, call switch
            {
                0 => SCRState.Empty,
                1 => Present | SCRState.Mute,
                _ => Present,
            }),
            ConnectError = (call, _) => call == 0 ? SCardError.SharingViolation : null,
        };

        Assert.Equal(ExitCodes.Success, Run(pcsc, reader == null ? Mrz : [.. Mrz, "--reader", reader]).ExitCode());

        string[] lines = _messages.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Collection(lines,
            line => Assert.StartsWith(noReader, line),
            line => Assert.StartsWith("Place the document on the reader", line),
            line => Assert.StartsWith("The document does not answer", line),
            line => Assert.StartsWith("Another program is using the document", line));
    }

    [Fact]
    public void StoppedWait()
    {
        using var cancellation = new CancellationTokenSource();
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1"],
            StatusChange = (_, states) =>
            {
                cancellation.Cancel();
                return Set(states, SCRState.Empty);
            },
        };

        ReadReport report = Run(pcsc, Mrz, cancellationToken: cancellation.Token);

        Assert.Equal(ExitCodes.WaitCancelled, report.ExitCode());
        Assert.Equal(0, _detected);
    }

    [Fact]
    public void NoReaderWithoutWaiting()
    {
        Assert.Equal(ExitCodes.ReaderNotFound, Run(new FakePcsc(), [.. Mrz, "--no-wait"]).ExitCode());
        Assert.Empty(_messages.ToString());
    }

    [Fact]
    public void NoDocumentWithoutWaiting()
    {
        var pcsc = new FakePcsc { Readers = _ => ["R1"], StatusChange = (_, states) => Set(states, SCRState.Empty) };

        ReadReport report = Run(pcsc, [.. Mrz, "--no-wait"]);

        Assert.Equal(ExitCodes.CardNotConnected, report.ExitCode());
        Assert.StartsWith("The card could not be connected", report.Error);
        Assert.Empty(_messages.ToString());
    }

    [Fact]
    public void WrongAccessKeyKeepsItsExitCode() =>
        Assert.Equal(ExitCodes.BacFailed, Run(WithDocument(), ["--doc", "WRONG", "--dob", "740812", "--doe", "120415"]).ExitCode());

    /// <summary>What <see cref="DocumentReader"/> does not expect, while the document is being read.</summary>
    [Fact]
    public void UnexpectedErrorDuringTheReading()
    {
        ReadReport report = Run(WithDocument(), Mrz, wrapChip: chip => new BrokenCardService(chip));

        Assert.Equal(ExitCodes.UnexpectedError, report.ExitCode());
        Assert.Equal("Unexpected error: InvalidOperationException: broken", report.Error);
    }

    private ReadReport Run(FakePcsc pcsc, string[] args, SimulatedChip? chip = null,
        Func<CardService, CardService>? wrapChip = null, CancellationToken cancellationToken = default)
    {
        (CliOptions? options, CliOptions.Problem? problem) = CliOptions.Parse(args);
        Assert.Null(problem);
        chip ??= new SimulatedDocument().Build();
        var run = new DocumentRun(options!, options!.Reader, null, options.Verbose ? _log : TextWriter.Null, _messages)
        {
            CreateReader = readerOptions =>
            {
                readerOptions.PollInterval = readerOptions.AccessRetryInterval = TimeSpan.FromMilliseconds(5);
                Func<CardService, CardService> wrapper = readerOptions.CardServiceWrapper!;
                readerOptions.CardServiceWrapper = connection =>
                {
                    var onReader = new ChipOnReader(connection, chip);
                    return wrapper(wrapChip?.Invoke(onReader) ?? onReader);
                };
                return new PcscDocumentReader(readerOptions, pcsc);
            },
            Trace = options.Verbose ? _trace.Add : null,
            DocumentDetected = () => _detected++,
        };
        return run.Run(cancellationToken);
    }

    private static FakePcsc WithDocument() => new()
    {
        Readers = _ => ["R1"],
        StatusChange = (_, states) => Set(states, Present),
    };

    private static SCardError Set(SCardReaderState[] states, SCRState eventState)
    {
        foreach (SCardReaderState state in states.Where(s => s.ReaderName == "R1"))
        {
            state.EventState = eventState;
        }
        return SCardError.Success;
    }

    /// <summary>Fails when the ATR is read, at the start of the reading.</summary>
    private sealed class BrokenCardService(CardService chip) : CardService
    {
        public override bool IsOpen => chip.IsOpen;
        public override void Open() => chip.Open();
        public override void Close() => chip.Close();
        public override byte[] GetAtr() => throw new InvalidOperationException("broken");
        public override bool IsConnectionLost(Exception exception) => false;
        public override ResponseApdu Transmit(CommandApdu commandApdu) => chip.Transmit(commandApdu);
    }
}

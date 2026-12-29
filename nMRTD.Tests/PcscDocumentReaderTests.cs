using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;
using PCSC;

namespace nMRTD.Tests;

/// <summary><see cref="PcscDocumentReader"/> with a scripted PC/SC context and a simulated chip.</summary>
public class PcscDocumentReaderTests
{
    private const SCRState Present = SCRState.Present | SCRState.Changed;

    private readonly List<DocumentReaderStatus> _statuses = [];
    private readonly List<DocumentReadProgress> _progress = [];

    private IEnumerable<DocumentReaderState> States => _statuses.Select(s => s.State);

    [Fact]
    public void DocumentAlreadyThere_ReadExclusivelyAndReleased()
    {
        FakePcsc pcsc = WithDocument();
        PcscDocumentReader reader = Create(pcsc);

        Assert.Equal(42, reader.Read(session =>
        {
            Assert.Equal("R1", session.ReaderName);
            Assert.True(session.Service.IsOpen);
            Assert.Equal(1, pcsc.OpenConnections);
            return 42;
        }));

        Assert.Equal([DocumentReaderState.DocumentDetected, DocumentReaderState.Completed], States);
        Assert.All(_statuses, status => Assert.Equal("R1", status.ReaderName));
        Assert.Equal([("R1", SCardShareMode.Exclusive)], pcsc.Connections);
        Assert.Equal(0, pcsc.OpenConnections);
        Assert.Equal("R1", reader.ReaderName);
    }

    [Fact]
    public void SharedAccess_WhenAskedFor()
    {
        FakePcsc pcsc = WithDocument();

        Create(pcsc, new() { ExclusiveAccess = false }).Read(_ => { });

        Assert.Equal([("R1", SCardShareMode.Shared)], pcsc.Connections);
    }

    [Fact]
    public void UsedByAnotherProgram_TriesAgainUntilItIsFree()
    {
        FakePcsc pcsc = WithDocument((call, _) => call < 5 ? SCardError.SharingViolation : null);

        Create(pcsc).Read(_ => { });

        Assert.Equal([DocumentReaderState.InUse, DocumentReaderState.DocumentDetected, DocumentReaderState.Completed], States);
        Assert.Equal(6, pcsc.Connections.Count);
        Assert.Equal(pcsc.EstablishCalls, pcsc.DisposeCalls);
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(60, 2)]
    public void UsedByAnotherProgram_TimeLimit(int milliseconds, int atLeast)
    {
        FakePcsc pcsc = WithDocument((_, _) => SCardError.SharingViolation);
        PcscDocumentReader reader = Create(pcsc, new() { AccessTimeout = TimeSpan.FromMilliseconds(milliseconds) });

        var e = Assert.Throws<TimeoutException>(() => reader.Read(NotReached));

        Assert.IsType<CardServiceException>(e.InnerException);
        Assert.True(pcsc.Connections.Count >= atLeast);
        Assert.Equal([DocumentReaderState.InUse, DocumentReaderState.Failed], States);
        Assert.Same(e, _statuses[^1].Error);
        Assert.False(_statuses[^1].IsConnectionLost);
        Assert.Null(reader.ReaderName);
    }

    /// <summary>Not waiting for a document does not mean giving up on one that is there.</summary>
    [Fact]
    public void UsedByAnotherProgram_TriesAgainAlsoWithoutWaitingForADocument()
    {
        FakePcsc pcsc = WithDocument((call, _) => call < 2 ? SCardError.SharingViolation : null);

        Create(pcsc, new() { WaitForDocument = false }).Read(_ => { });

        Assert.Equal(3, pcsc.Connections.Count);
    }

    [Fact]
    public void NoReaderThenNoDocumentThenDocument_ReportsEachState()
    {
        var pcsc = new FakePcsc
        {
            Readers = call => call == 0 ? [] : ["R1"],
            StatusChange = (call, states) => Set(states, "R1", call switch
            {
                0 => SCRState.Empty,
                1 => Present | SCRState.Mute,
                _ => Present,
            }),
        };

        Create(pcsc).Read(_ => { });

        Assert.Equal(
            [DocumentReaderState.NoReader, DocumentReaderState.WaitingForDocument, DocumentReaderState.NotResponding,
                DocumentReaderState.DocumentDetected, DocumentReaderState.Completed],
            States);
    }

    /// <summary>The document can go between the wait and the connection.</summary>
    [Theory]
    [InlineData(SCardError.NoSmartcard, DocumentReaderState.WaitingForDocument)]
    [InlineData(SCardError.RemovedCard, DocumentReaderState.WaitingForDocument)]
    [InlineData(SCardError.UnresponsiveCard, DocumentReaderState.NotResponding)]
    [InlineData(SCardError.CommunicationDataLost, DocumentReaderState.NotResponding)]
    [InlineData(SCardError.ReaderUnavailable, DocumentReaderState.NoReader)]
    public void ConnectionFailsBecauseOfTheDocument_WaitsAgain(SCardError error, DocumentReaderState expected)
    {
        FakePcsc pcsc = WithDocument((call, _) => call == 0 ? error : null);

        Create(pcsc).Read(_ => { });

        Assert.Equal([expected, DocumentReaderState.DocumentDetected, DocumentReaderState.Completed], States);
    }

    [Fact]
    public void ConnectionFailsForAnotherReason_Throws()
    {
        FakePcsc pcsc = WithDocument((_, _) => SCardError.InternalError);

        Assert.Throws<CardServiceException>(() => Create(pcsc).Read(NotReached));

        Assert.Single(pcsc.Connections);
        Assert.Equal([DocumentReaderState.Failed], States);
        Assert.Equal(pcsc.EstablishCalls, pcsc.DisposeCalls);
    }

    [Fact]
    public void SeveralDocuments_TakesTheOneThatIsFree()
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1", "R2"],
            StatusChange = (_, states) =>
            {
                Set(states, "R1", Present | SCRState.Exclusive);
                return Set(states, "R2", Present);
            },
            ConnectError = (_, name) => name == "R1" ? SCardError.SharingViolation : null,
        };
        PcscDocumentReader reader = Create(pcsc);

        reader.Read(_ => { });

        Assert.Equal("R2", reader.ReaderName);
        Assert.Equal([DocumentReaderState.DocumentDetected, DocumentReaderState.Completed], States);
    }

    [Fact]
    public void SeveralDocuments_OneInUseCountsMoreThanOneThatDoesNotAnswer()
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1", "R2"],
            StatusChange = (_, states) =>
            {
                Set(states, "R1", Present);
                return Set(states, "R2", Present);
            },
            ConnectError = (call, name) => call > 1 ? null : name == "R1" ? SCardError.SharingViolation : SCardError.UnresponsiveCard,
        };

        Create(pcsc).Read(_ => { });

        Assert.Equal([DocumentReaderState.InUse, DocumentReaderState.DocumentDetected, DocumentReaderState.Completed], States);
    }

    [Fact]
    public void TheOptionsChooseTheReader()
    {
        FakePcsc pcsc = new()
        {
            Readers = _ => ["Other", "Wanted 1", "Wanted 2"],
            StatusChange = (_, states) => Set(states, "Wanted 2", Present),
        };

        Create(pcsc, new() { ReaderFilter = name => name.StartsWith("Wanted", StringComparison.Ordinal) }).Read(_ => { });
        Assert.Equal(["Wanted 1", "Wanted 2"], pcsc.LastReaderNames);

        Create(pcsc, new() { ReaderName = "Wanted 2" }).Read(_ => { });
        Assert.Equal(["Wanted 2"], pcsc.LastReaderNames);
    }

    [Theory]
    [InlineData(null, "no PC/SC reader")]
    [InlineData(SCRState.Empty, "no document")]
    [InlineData(Present | SCRState.Mute, "does not answer")]
    public void WithoutWaiting_FailsAtOnce(SCRState? state, string message)
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => state is null ? [] : ["R1"],
            StatusChange = (_, states) => Set(states, "R1", state!.Value),
        };

        var e = Assert.Throws<CardServiceException>(() => Create(pcsc, new() { WaitForDocument = false }).Read(NotReached));

        Assert.Contains(message, e.Message);
        Assert.Equal(DocumentReaderState.Failed, _statuses[^1].State);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void NoDocument_TimeLimit(bool hasReader)
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => hasReader ? ["R1"] : [],
            StatusChange = (call, states) => call % 2 == 0 ? Set(states, "R1", SCRState.Empty) : SCardError.Timeout,
        };

        Assert.Throws<TimeoutException>(() =>
            Create(pcsc, new() { DocumentTimeout = TimeSpan.FromMilliseconds(30) }).Read(NotReached));
    }

    [Fact]
    public void Cancelled_WhileAnotherProgramUsesTheDocument()
    {
        using var cancellation = new CancellationTokenSource();
        FakePcsc pcsc = WithDocument((call, _) =>
        {
            if (call == 3)
            {
                cancellation.Cancel();
            }
            return SCardError.SharingViolation;
        });

        Assert.ThrowsAny<OperationCanceledException>(() => Create(pcsc).Read(NotReached, cancellation.Token));

        Assert.IsAssignableFrom<OperationCanceledException>(_statuses[^1].Error);
        Assert.Equal(pcsc.EstablishCalls, pcsc.DisposeCalls);
    }

    [Fact]
    public void ReadFiles_ReportsTheProgressOfAllAndLeavesOutTheMissingOnes()
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        FakePcsc pcsc = WithDocument();

        IReadOnlyDictionary<short, byte[]> files = Create(pcsc, On(chip)).Read(session =>
        {
            Authenticate(session);
            return session.ReadFiles(PassportService.EF_DG1, PassportService.EF_DG9, PassportService.EF_DG2, PassportService.EF_DG1);
        });

        Assert.Equal([PassportService.EF_DG1, PassportService.EF_DG2], files.Keys);
        Assert.All(files, file => Assert.Equal(chip.ApplicationFiles[file.Key], file.Value));
        Assert.Equal(
            [DocumentReaderState.DocumentDetected, DocumentReaderState.Reading, DocumentReaderState.Completed], States);

        long total = files.Values.Sum(content => (long)content.Length);
        Assert.All(_progress, p => Assert.Equal((2, total), (p.FileCount, p.TotalBytes)));
        Assert.Equal(_progress.OrderBy(p => p.CurrentBytes), _progress);
        DocumentReadProgress last = _progress[^1];
        int lastLength = files[PassportService.EF_DG2].Length;
        Assert.Equal(new DocumentReadProgress(PassportService.EF_DG2, 2, 2, lastLength, lastLength, total, total), last);
        Assert.Contains(_progress, p => p.Fid == PassportService.EF_DG1 && p.FileNumber == 1 && p.FileBytes == p.FileLength);
    }

    /// <summary>Asking the lengths first must not cost more commands than reading one file after the other.</summary>
    [Fact]
    public void ReadFiles_SendsNoMoreReadCommandsThanOneFileAtATime()
    {
        int Count(Action<PcscDocumentSession> read)
        {
            SimulatedChip chip = new SimulatedDocument().Build();
            Create(WithDocument(), On(chip)).Read(session =>
            {
                Authenticate(session);
                read(session);
            });
            return chip.Reads.Count;
        }

        int together = Count(session => session.ReadFiles(PassportService.EF_DG1, PassportService.EF_DG2));
        int separately = Count(session =>
        {
            session.ReadFile(PassportService.EF_DG1);
            session.ReadFile(PassportService.EF_DG2);
        });

        Assert.Equal(separately, together);
    }

    [Fact]
    public void ReadFile_MissingFile_ThrowsWithTheStatusWord()
    {
        SimulatedChip chip = new SimulatedDocument().Build();

        var e = Assert.Throws<CardServiceException>(() => Create(WithDocument(), On(chip)).Read(session =>
        {
            Authenticate(session);
            return session.ReadFile(PassportService.EF_DG9);
        }));

        Assert.Equal(0x6A82, e.Sw & 0xFFFF);
    }

    [Fact]
    public void ReadFiles_StatusWordNotInTheOptions_Throws()
    {
        PcscDocumentReaderOptions options = On(new SimulatedDocument().Build());
        options.AbsentFileStatusWords = [];

        Assert.Throws<CardServiceException>(() => Create(WithDocument(), options).Read(session =>
        {
            Authenticate(session);
            return session.ReadFiles(PassportService.EF_DG9);
        }));
    }

    [Fact]
    public void Cancelled_BetweenTwoBlocks()
    {
        using var cancellation = new CancellationTokenSource();
        FakePcsc pcsc = WithDocument();
        PcscDocumentReader reader = Create(pcsc, On(new SimulatedDocument().Build()));
        reader.Progress += _ => cancellation.Cancel();

        Assert.ThrowsAny<OperationCanceledException>(() => reader.Read(session =>
        {
            Authenticate(session);
            return session.ReadFiles(PassportService.EF_DG1, PassportService.EF_DG2);
        }, cancellation.Token));

        Assert.Single(_progress);
        Assert.Equal(0, pcsc.OpenConnections);
    }

    [Fact]
    public void ConnectionLostWhileReading_ReportedAfterTheRelease()
    {
        FakePcsc pcsc = WithDocument();
        PcscDocumentReader reader = Create(pcsc);
        int openAtTheEnd = -1;
        reader.StateChanged += status =>
        {
            if (status.State == DocumentReaderState.Failed)
            {
                openAtTheEnd = pcsc.OpenConnections;
            }
        };

        var error = new CardServiceException("gone", new PCSC.Exceptions.PCSCException(SCardError.RemovedCard));
        Assert.Same(error, Assert.Throws<CardServiceException>(() => reader.Read((Action<PcscDocumentSession>)(_ => throw error))));

        Assert.Equal(new DocumentReaderStatus(DocumentReaderState.Failed, "R1", error, IsConnectionLost: true), _statuses[^1]);
        Assert.Equal(0, openAtTheEnd);
    }

    [Fact]
    public void HandlerThatThrows_ReleasesTheDocument()
    {
        FakePcsc pcsc = WithDocument();
        PcscDocumentReader reader = Create(pcsc);
        reader.StateChanged += status =>
        {
            if (status.State == DocumentReaderState.DocumentDetected)
            {
                throw new InvalidOperationException("handler");
            }
        };

        Assert.Throws<InvalidOperationException>(() => reader.Read(NotReached));

        Assert.Equal(0, pcsc.OpenConnections);
    }

    [Fact]
    public void OneDocumentAfterAnother_StartsTheStatesAgain()
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1"],
            StatusChange = (call, states) => Set(states, "R1", call == 1 ? SCRState.Empty | SCRState.Changed : Present),
        };
        PcscDocumentReader reader = Create(pcsc);
        reader.WaitForRemoval();
        Assert.Equal(0, pcsc.StatusChangeCalls);

        reader.Read(_ => { });
        reader.WaitForRemoval();
        Assert.Equal(2, pcsc.StatusChangeCalls);
        reader.Read(_ => { });

        Assert.Equal(
            [DocumentReaderState.DocumentDetected, DocumentReaderState.Completed, DocumentReaderState.DocumentDetected,
                DocumentReaderState.Completed],
            States);
    }

    [Fact]
    public void LaterChangesToTheOptions_HaveNoEffect()
    {
        FakePcsc pcsc = WithDocument();
        var options = new PcscDocumentReaderOptions();
        PcscDocumentReader reader = Create(pcsc, options);
        options.ExclusiveAccess = false;

        reader.Read(_ => { });

        Assert.Equal(SCardShareMode.Exclusive, Assert.Single(pcsc.Connections).Mode);
    }

    public static TheoryData<Action<PcscDocumentReaderOptions>> WrongOptions => new()
    {
        o => o.PollInterval = TimeSpan.Zero,
        o => o.AccessRetryInterval = TimeSpan.FromDays(60),
        o => o.DocumentTimeout = TimeSpan.FromSeconds(-1),
        o => o.AccessTimeout = TimeSpan.FromSeconds(-1),
        o => o.MaxBlockSize = 0,
        o => o.AbsentFileStatusWords = null!,
    };

    [Theory]
    [MemberData(nameof(WrongOptions))]
    public void WrongOptions_AreRefused(Action<PcscDocumentReaderOptions> change)
    {
        var options = new PcscDocumentReaderOptions();
        change(options);

        Assert.Throws<ArgumentException>(() => new PcscDocumentReader(options));
    }

    [Fact]
    public void DefaultOptions_AreAccepted() => Assert.Null(new PcscDocumentReader().ReaderName);

    private static void NotReached(PcscDocumentSession session) => Assert.Fail("The document was read.");

    private static void Authenticate(PcscDocumentSession session)
    {
        session.Service.SendSelectApplet(false);
        session.Service.DoBAC(SimulatedDocument.BacKey);
    }

    private PcscDocumentReader Create(FakePcsc pcsc, PcscDocumentReaderOptions? options = null)
    {
        options ??= new PcscDocumentReaderOptions();
        options.PollInterval = options.AccessRetryInterval = TimeSpan.FromMilliseconds(5);
        var reader = new PcscDocumentReader(options, pcsc);
        reader.StateChanged += _statuses.Add;
        reader.Progress += _progress.Add;
        return reader;
    }

    private static PcscDocumentReaderOptions On(SimulatedChip chip) =>
        new() { CardServiceWrapper = connection => new ChipOnReader(connection, chip) };

    private static FakePcsc WithDocument(Func<int, string, SCardError?>? connectError = null) => new()
    {
        Readers = _ => ["R1"],
        StatusChange = (_, states) => Set(states, "R1", Present),
        ConnectError = connectError ?? ((_, _) => null),
    };

    private static SCardError Set(SCardReaderState[] states, string readerName, SCRState eventState)
    {
        foreach (SCardReaderState state in states.Where(s => s.ReaderName == readerName))
        {
            state.EventState = eventState;
        }
        return SCardError.Success;
    }

    /// <summary>The connection of the scripted reader, with the answers of a simulated chip.</summary>
    private sealed class ChipOnReader(CardService connection, SimulatedChip chip) : CardService
    {
        public override bool IsOpen => connection.IsOpen;

        public override void Open()
        {
            connection.Open();
            chip.Open();
        }

        public override ResponseApdu Transmit(CommandApdu commandApdu) => chip.Transmit(commandApdu);

        public override byte[] GetAtr() => chip.GetAtr();

        public override bool IsConnectionLost(Exception exception) => connection.IsConnectionLost(exception);

        public override void Close()
        {
            chip.Close();
            connection.Close();
        }
    }
}

using nMRTD.SmartCards;
using PCSC;
using PCSC.Exceptions;

namespace nMRTD.Tests.Scuba;

/// <summary><see cref="PcscReaders"/> with a scripted PC/SC context: readers and documents that come and go.</summary>
public class PcscReadersFakeContextTest
{
    private const SCRState Present = SCRState.Present | SCRState.Changed;

    [Fact]
    public void list_returnsTheReaders() =>
        Assert.Equal(["R1", "R2"], PcscReaders.List(new FakePcsc { Readers = _ => ["R1", "R2"] }));

    [Fact]
    public void list_nullFromTheService_empty() => Assert.Empty(PcscReaders.List(new FakePcsc { Readers = _ => null }));

    [Fact]
    public void list_serviceNotRunning_empty() =>
        Assert.Empty(PcscReaders.List(new FakePcsc { EstablishError = _ => SCardError.NoService }));

    [Fact]
    public void list_otherError_throws()
    {
        var e = Assert.Throws<CardServiceException>(() => PcscReaders.List(new FakePcsc { EstablishError = _ => SCardError.InternalError }));
        Assert.IsType<PCSCException>(e.InnerException);
    }

    [Fact]
    public void waitForCard_documentAlreadyThere_returnsAtOnce()
    {
        var pcsc = new FakePcsc { Readers = _ => ["R1"], StatusChange = (_, states) => Set(states, "R1", Present) };
        var reported = new List<ReaderWaitState>();

        Assert.Equal("R1", Wait(pcsc, null, reported));
        Assert.Equal([ReaderWaitState.WaitingForCard], reported);
        Assert.Equal(1, pcsc.StatusChangeCalls);
    }

    [Fact]
    public void waitForCard_documentPlacedLater_returnsAfterTheChange()
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1"],
            StatusChange = (call, states) => call == 0 ? Set(states, "R1", SCRState.Empty) : Set(states, "R1", Present),
        };

        Assert.Equal("R1", Wait(pcsc));
        Assert.Equal(2, pcsc.StatusChangeCalls);
        Assert.Equal(SCRState.Empty, pcsc.LastCurrentStates["R1"]);
    }

    [Fact]
    public void waitForCard_timeout_listsTheReadersAgain()
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1"],
            StatusChange = (call, states) => call switch
            {
                0 => Set(states, "R1", SCRState.Empty),
                1 => SCardError.Timeout,
                _ => Set(states, "R1", Present),
            },
        };

        Assert.Equal("R1", Wait(pcsc));
        Assert.Equal(2, pcsc.ReadersCalls);
    }

    [Theory]
    [InlineData(SCRState.Mute)]
    [InlineData(SCRState.Exclusive)]
    public void waitForCard_documentNotReady_ignored(SCRState notReady)
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1"],
            StatusChange = (call, states) => Set(states, "R1", call < 2 ? Present | notReady : Present),
        };

        Assert.Equal("R1", Wait(pcsc));
        Assert.Equal(3, pcsc.StatusChangeCalls);
    }

    [Fact]
    public void waitForCard_noReaderThenReader_reportsBothStates()
    {
        var pcsc = new FakePcsc
        {
            Readers = call => call == 0 ? [] : ["R1"],
            StatusChange = (_, states) => Set(states, "R1", Present),
        };
        var reported = new List<ReaderWaitState>();

        Assert.Equal("R1", Wait(pcsc, null, reported));
        Assert.Equal([ReaderWaitState.NoReader, ReaderWaitState.WaitingForCard], reported);
    }

    [Fact]
    public void waitForCard_filter_choosesTheReader()
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => ["Other", "Wanted"],
            StatusChange = (_, states) =>
            {
                Set(states, "Other", Present);
                return Set(states, "Wanted", Present);
            },
        };

        Assert.Equal("Wanted", Wait(pcsc, name => name.StartsWith("W", StringComparison.Ordinal)));
        Assert.Equal(["Wanted"], pcsc.LastReaderNames);
    }

    [Fact]
    public void waitForCard_statusError_retries()
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1"],
            StatusChange = (call, states) => call == 0 ? SCardError.ReaderUnavailable : Set(states, "R1", Present),
        };

        Assert.Equal("R1", Wait(pcsc));
        Assert.Equal(2, pcsc.ReadersCalls);
    }

    [Fact]
    public void waitForCard_serviceStoppedWhileWaiting_retries()
    {
        // The first context lists the readers; the second, for the wait, finds the service stopped.
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1"],
            EstablishError = call => call == 1 ? SCardError.ServiceStopped : null,
            StatusChange = (_, states) => Set(states, "R1", Present),
        };

        Assert.Equal("R1", Wait(pcsc));
        Assert.Equal(4, pcsc.EstablishCalls);
    }

    [Fact]
    public void waitForCard_otherErrorWhileWaiting_throws()
    {
        var pcsc = new FakePcsc { Readers = _ => ["R1"], EstablishError = call => call == 1 ? SCardError.InternalError : null };

        Assert.Throws<CardServiceException>(() => Wait(pcsc));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void waitForCard_cancelledWhileWaiting_cancelsTheBlockingCall(bool cancelFails)
    {
        using var cancellation = new CancellationTokenSource();
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1"],
            CancelFails = cancelFails,
            StatusChange = (call, states) =>
            {
                if (call == 0)
                {
                    return Set(states, "R1", SCRState.Empty);
                }
                cancellation.Cancel();
                return SCardError.Cancelled;
            },
        };

        Assert.ThrowsAny<OperationCanceledException>(() =>
            PcscReaders.WaitForCardMatching(pcsc, null, null, cancellation.Token));
        Assert.Equal(1, pcsc.CancelCalls);
        Assert.Equal(pcsc.EstablishCalls, pcsc.DisposeCalls);
    }

    [Fact]
    public void waitForRemoval_documentRemoved_returns()
    {
        var pcsc = new FakePcsc
        {
            Readers = _ => ["R1"],
            StatusChange = (call, states) => Set(states, "R1", call == 0 ? Present : SCRState.Empty | SCRState.Changed),
        };

        PcscReaders.WaitForRemoval(pcsc, "R1", CancellationToken.None);
        Assert.Equal(2, pcsc.StatusChangeCalls);
    }

    [Fact]
    public void waitForRemoval_readerUnplugged_returns()
    {
        var pcsc = new FakePcsc
        {
            Readers = call => call == 0 ? ["R1"] : [],
            StatusChange = (call, states) => call == 0 ? Set(states, "R1", Present) : SCardError.Timeout,
        };

        PcscReaders.WaitForRemoval(pcsc, "R1", CancellationToken.None);
        Assert.Equal(2, pcsc.ReadersCalls);
    }

    private static string Wait(FakePcsc pcsc, Func<string, bool>? filter = null, List<ReaderWaitState>? reported = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        return PcscReaders.WaitForCardMatching(pcsc, filter, reported == null ? null : reported.Add, timeout.Token);
    }

    private static SCardError Set(SCardReaderState[] states, string readerName, SCRState eventState)
    {
        foreach (SCardReaderState state in states.Where(s => s.ReaderName == readerName))
        {
            state.EventState = eventState;
        }
        return SCardError.Success;
    }

    /// <summary>A PC/SC context factory whose contexts follow a script, numbering the calls from 0.</summary>
    private sealed class FakePcsc : IContextFactory
    {
        public Func<int, string[]?> Readers { get; init; } = _ => [];

        public Func<int, SCardError?> EstablishError { get; init; } = _ => null;

        public Func<int, SCardReaderState[], SCardError> StatusChange { get; init; } = (_, _) => SCardError.Timeout;

        public bool CancelFails { get; init; }

        public int EstablishCalls { get; private set; }

        public int ReadersCalls { get; private set; }

        public int StatusChangeCalls { get; private set; }

        public int CancelCalls { get; private set; }

        public int DisposeCalls { get; private set; }

        public string[] LastReaderNames { get; private set; } = [];

        public Dictionary<string, SCRState> LastCurrentStates { get; } = [];

        public ISCardContext Establish(SCardScope scope)
        {
            SCardError? error = EstablishError(EstablishCalls++);
            if (error is SCardError e)
            {
                throw new PCSCException(e, "Scripted failure");
            }
            return new Context(this);
        }

        private sealed class Context(FakePcsc pcsc) : ISCardContext
        {
            public IntPtr Handle => IntPtr.Zero;

            public int MaxAtrSize => 33;

            public IntPtr Infinite => new(-1);

            public string[] GetReaders() => pcsc.Readers(pcsc.ReadersCalls++)!;

            public SCardError GetStatusChange(IntPtr timeout, SCardReaderState[] readerStates)
            {
                pcsc.LastReaderNames = [.. readerStates.Select(s => s.ReaderName)];
                foreach (SCardReaderState state in readerStates)
                {
                    pcsc.LastCurrentStates[state.ReaderName] = state.CurrentState;
                }
                return pcsc.StatusChange(pcsc.StatusChangeCalls++, readerStates);
            }

            public SCardError Cancel()
            {
                pcsc.CancelCalls++;
                return pcsc.CancelFails ? throw new PCSCException(SCardError.InvalidHandle, "Closing") : SCardError.Success;
            }

            public void Dispose() => pcsc.DisposeCalls++;

            public void Establish(SCardScope scope) => throw new NotSupportedException();

            public void Release() => throw new NotSupportedException();

            public SCardError CheckValidity() => throw new NotSupportedException();

            public bool IsValid() => throw new NotSupportedException();

            public string[] GetReaders(string[] groups) => throw new NotSupportedException();

            public string[] GetReaderGroups() => throw new NotSupportedException();

            public ICardHandle Connect(string readerName, SCardShareMode mode, SCardProtocol preferredProtocol) => throw new NotSupportedException();

            public ICardReader ConnectReader(string readerName, SCardShareMode mode, SCardProtocol preferredProtocol) => throw new NotSupportedException();

            public SCardReaderState GetReaderStatus(string readerName) => throw new NotSupportedException();

            public SCardReaderState[] GetReaderStatus(string[] readerNames) => throw new NotSupportedException();
        }
    }
}

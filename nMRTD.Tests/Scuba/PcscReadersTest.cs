using nMRTD.SmartCards;

namespace nMRTD.Tests.Scuba;

/// <summary>
/// <see cref="PcscReaders"/> without a document: the tests use reader names that no reader has, so they behave the
/// same with or without a reader connected, and with or without the smart card service running.
/// </summary>
public class PcscReadersTest
{
    private const string MissingReader = "nMRTD test reader that is not connected";

    [Fact]
    public void list_doesNotThrowWithoutReaders() => Assert.DoesNotContain(MissingReader, PcscReaders.List());

    [Fact]
    public void waitForCard_alreadyCancelled_throws()
    {
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        Assert.ThrowsAny<OperationCanceledException>(() => PcscReaders.WaitForCard(cancellationToken: cancellation.Token));
    }

    [Fact]
    public void waitForCard_missingReader_reportsNoReaderUntilCancelled()
    {
        var states = new List<ReaderWaitState>();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(1200));

        Assert.ThrowsAny<OperationCanceledException>(() => PcscReaders.WaitForCard(MissingReader, states.Add, cancellation.Token));
        Assert.Equal([ReaderWaitState.NoReader], states);
    }

    [Fact]
    public void waitForCardMatching_filterChoosingNoReader_reportsNoReaderUntilCancelled()
    {
        var states = new List<ReaderWaitState>();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(700));

        Assert.ThrowsAny<OperationCanceledException>(() => PcscReaders.WaitForCardMatching(_ => false, states.Add, cancellation.Token));
        Assert.Equal([ReaderWaitState.NoReader], states);
    }

    [Fact]
    public void waitForRemoval_missingReader_returnsAtOnce() => PcscReaders.WaitForRemoval(MissingReader);

    [Fact]
    public void waitForRemoval_nullReader_throws() => Assert.Throws<ArgumentNullException>(() => PcscReaders.WaitForRemoval(null!));

    [Fact]
    public void pollInterval_isHalfASecond() => Assert.Equal(TimeSpan.FromMilliseconds(500), PcscReaders.PollInterval);
}

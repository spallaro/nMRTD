using nMRTD.Cli;
using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;

namespace nMRTD.Tests.Cli;

public class WaitNoticeCardServiceTests
{
    private static readonly TimeSpan Never = TimeSpan.FromHours(1);
    private static readonly CommandApdu Command = new(0x00, 0xA4, 0x02, 0x0C);

    /// <summary>Tells when a line has been written, or refuses it.</summary>
    private sealed class NoticeWriter(bool isClosed = false) : StringWriter
    {
        public ManualResetEventSlim Written { get; } = new();

        public override void WriteLine(string? value)
        {
            if (!isClosed)
            {
                base.WriteLine(value);
            }
            Written.Set();
            if (isClosed)
            {
                throw new IOException("closed");
            }
        }
    }

    /// <summary>A reader whose calls come back only after the notice.</summary>
    private sealed class SlowCardService(ManualResetEventSlim notice) : CardService
    {
        public override bool IsOpen => true;
        public override void Open() => Wait();
        public override void Close() { }
        public override byte[] GetAtr() => [0x3B, 0x80, 0x80, 0x01, 0x01];
        public override bool IsConnectionLost(Exception exception) => true;
        public override ResponseApdu Transmit(CommandApdu commandApdu)
        {
            Wait();
            return new ResponseApdu([0x90, 0x00]);
        }

        private void Wait() => Assert.True(notice.Wait(TimeSpan.FromSeconds(30)), "no notice");
    }

    [Fact]
    public void SlowAnswerGivesOneNoticeAndIsReturned()
    {
        using var output = new NoticeWriter();
        using var service = new WaitNoticeCardService(new SlowCardService(output.Written), output, TimeSpan.FromMilliseconds(20));

        Assert.Equal(0x9000, service.Transmit(Command).Sw);

        Assert.StartsWith("No answer from the card", output.ToString());
        Assert.Single(output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public void SlowOpenGivesANotice()
    {
        using var output = new NoticeWriter();
        using var service = new WaitNoticeCardService(new SlowCardService(output.Written), output, TimeSpan.FromMilliseconds(20));

        service.Open();

        Assert.StartsWith("The reader has not opened the card", output.ToString());
    }

    [Fact]
    public void NoticeThatCannotBeWrittenDoesNotStopTheReading()
    {
        using var output = new NoticeWriter(isClosed: true);
        using var service = new WaitNoticeCardService(new SlowCardService(output.Written), output, TimeSpan.FromMilliseconds(20));

        Assert.Equal(0x9000, service.Transmit(Command).Sw);
    }

    [Fact]
    public void EverythingElseGoesToTheOtherServiceWithoutANotice()
    {
        using var output = new NoticeWriter();
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.Uid = [1, 2, 3, 4];
        chip.ContactlessType = Iso14443Type.A;
        var service = new WaitNoticeCardService(chip, output, Never);
        var listener = new Listener();

        service.Open();
        Assert.Equal(chip.IsOpen, service.IsOpen);
        Assert.Equal(chip.GetAtr(), service.GetAtr());
        Assert.Equal(chip.GetHistoricalBytes(), service.GetHistoricalBytes());
        Assert.Equal(chip.Uid, service.GetUid());
        Assert.Equal(Iso14443Type.A, service.GetIso14443Type());
        Assert.False(service.IsConnectionLost(new CardServiceException("wrong MAC")));
        service.AddApduListener(listener);
        Assert.Same(listener, Assert.Single(service.ApduListeners));
        Assert.Same(listener, Assert.Single(chip.ApduListeners));
        service.RemoveApduListener(listener);
        Assert.Empty(chip.ApduListeners);
        service.Close();
        Assert.Equal(chip.IsOpen, service.IsOpen);

        Assert.Empty(output.ToString());
    }

    private sealed class Listener : IApduListener
    {
        public void ExchangedApdu(ApduEvent e) { }
    }
}

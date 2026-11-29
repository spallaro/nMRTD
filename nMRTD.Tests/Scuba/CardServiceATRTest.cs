using nMRTD.SmartCards;

namespace nMRTD.Tests.Scuba;

/// <summary>
/// Port of SCUBA's <c>net.sf.scuba.smartcards.CardServiceATRTest</c> (SCUBA 0.1.1, 201d547): the default
/// implementations of <see cref="CardService.GetHistoricalBytes"/>, <see cref="CardService.GetUid"/> and
/// <see cref="CardService.GetIso14443Type"/>, and their delegation by a card service that wraps another. In nMRTD that
/// is <see cref="PassportService"/>, as SCUBA's <c>WrappingCardService</c> is not ported.
/// </summary>
public class CardServiceATRTest
{
    [Fact]
    public void getHistoricalBytes_default_parsesTheATR() =>
        Assert.Equal(Convert.FromHexString("8073C82110"), new StubCardService(Convert.FromHexString("3B8580018073C821100E")).GetHistoricalBytes());

    /// <summary>What Android returns from getATR() for a Type A card: the historical bytes only.</summary>
    [Fact]
    public void getHistoricalBytes_default_nullIfNotAnATR()
    {
        Assert.Null(new StubCardService(Convert.FromHexString("8073C82110")).GetHistoricalBytes());
        Assert.Null(new StubCardService(null).GetHistoricalBytes());
        Assert.Null(new StubCardService([]).GetHistoricalBytes());
    }

    [Fact]
    public void getHistoricalBytes_default_passesOnCardServiceException()
    {
        var service = new StubCardService(null) { IsFailing = true };
        Assert.ThrowsAny<CardServiceException>(() => service.GetHistoricalBytes());
    }

    [Fact]
    public void getUIDAndType_default_null()
    {
        var service = new StubCardService(null);
        Assert.Null(service.GetUid());
        Assert.Null(service.GetIso14443Type());
    }

    [Fact]
    public void wrappingCardService_delegates()
    {
        var wrapped = new TypeACardService();
        var wrapper = new PassportService(wrapped, PassportService.NormalMaxTransceiveLength, PassportService.DefaultMaxBlocksize, false, true);
        Assert.Equal(Convert.FromHexString("8073C82110"), wrapper.GetHistoricalBytes());
        Assert.Equal(Convert.FromHexString("08B148D0"), wrapper.GetUid());
        Assert.Equal(Iso14443Type.A, wrapper.GetIso14443Type());
    }

    private class StubCardService(byte[]? atr) : CardService
    {
        public bool IsFailing { get; set; }

        public override void Open()
        {
        }

        public override bool IsOpen => true;

        public override ResponseApdu Transmit(CommandApdu commandApdu) => throw new CardServiceException("not used");

        public override byte[] GetAtr() => IsFailing ? throw new CardServiceException("card gone") : atr!;

        public override void Close()
        {
        }

        public override bool IsConnectionLost(Exception exception) => false;
    }

    private sealed class TypeACardService() : StubCardService(Convert.FromHexString("8073C82110"))
    {
        public override byte[] GetHistoricalBytes() => Convert.FromHexString("8073C82110");

        public override byte[] GetUid() => Convert.FromHexString("08B148D0");

        public override Iso14443Type? GetIso14443Type() => Iso14443Type.A;
    }
}

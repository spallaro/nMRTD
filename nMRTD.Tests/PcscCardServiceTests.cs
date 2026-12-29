using nMRTD.SmartCards;
using PCSC;
using PCSC.Exceptions;

namespace nMRTD.Tests;

public class PcscCardServiceTests
{
    /// <summary>When the reader gets no answer, the chip has not failed a check.</summary>
    [Theory]
    [InlineData(SCardError.CommunicationDataLost, true)]
    [InlineData(SCardError.CommunicationError, true)]
    [InlineData(SCardError.ResetCard, true)]
    [InlineData(SCardError.InvalidParameter, false)]
    public void CommunicationErrorIsALostConnection(SCardError error, bool isLost)
    {
        using var service = new PcscCardService("no reader");
        var exception = new CardServiceException("transmit failed", new PCSCException(error));

        Assert.Equal(isLost, service.IsConnectionLost(exception));
        Assert.Equal(isLost, service.IsConnectionLost(new IOException("read failed", exception)));
        Assert.False(service.IsConnectionLost(new CardServiceException("wrong MAC")));
    }
}

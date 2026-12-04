using nMRTD.Lds;
using nMRTD.SmartCards;

namespace nMRTD.Tests.Jmrtd.Lds;

/// <summary>Port of JMRTD's <c>org.jmrtd.lds.ATRInfoFileTest</c> (JMRTD 0.8.11, 7a8e5dff). The serialization test is
/// not ported: nMRTD has no Java serialization.</summary>
public class ATRInfoFileTest
{
    /// <summary>Card capabilities with extended Lc / Le (byte 3 b7), extended length information: commands 2048,
    /// responses 1000.</summary>
    private const string CardCapabilities = "4703000040";
    private const string ExtendedLengthInfo = "7F6608020208000202" + "03E8";
    private const string File = CardCapabilities + ExtendedLengthInfo;

    [Fact]
    public void parse_cardCapabilitiesAndExtendedLengthInfo()
    {
        ATRInfoFile file = Parse(File);
        Assert.True(file.GetCardCapabilities()!.IsExtendedLengthSupported());
        Assert.Equal(2048, file.GetExtendedLengthInfo()!.GetMaxCommandApduLength());
        Assert.Equal(2048, file.GetMaxCommandAPDULength());
        Assert.Equal(1000, file.GetMaxResponseAPDULength());
        Assert.Equal(Convert.FromHexString(File), file.GetEncoded());
    }

    [Fact]
    public void parse_withoutExtendedLengthInfo_minusOne()
    {
        ATRInfoFile file = Parse(CardCapabilities);
        Assert.Null(file.GetExtendedLengthInfo());
        Assert.Equal(-1, file.GetMaxCommandAPDULength());
        Assert.Equal(-1, file.GetMaxResponseAPDULength());
    }

    [Fact]
    public void parse_empty_noDataObjects()
    {
        ATRInfoFile file = Parse("");
        Assert.Null(file.GetCardCapabilities());
        Assert.Null(file.GetExtendedLengthInfo());
        Assert.Empty(file.GetEncoded());
    }

    [Fact]
    public void parse_paddingDropped()
    {
        ATRInfoFile file = Parse("0000" + CardCapabilities + "FF" + ExtendedLengthInfo + "FFFF");
        Assert.Equal(Convert.FromHexString(File), file.GetEncoded());
        Assert.Equal(Parse(File), file);
    }

    [Fact]
    public void parse_unknownDataObjectKeptInOrder()
    {
        const string withUnknown = CardCapabilities + "5F520102" + ExtendedLengthInfo;
        ATRInfoFile file = Parse(withUnknown);
        Assert.Equal(Convert.FromHexString(withUnknown), file.GetEncoded());
        Assert.Equal([0x02], file.GetATRInfo().GetDataObject(0x5F52));
        Assert.Equal(1000, file.GetMaxResponseAPDULength());
    }

    [Fact]
    public void parse_truncated_IOException() => Assert.ThrowsAny<IOException>(() => Parse("4705000040"));

    [Fact]
    public void parse_tooLong_IOException() => Assert.ThrowsAny<IOException>(() => new ATRInfoFile(new MemoryStream(new byte[32768])));

    [Fact]
    public void fromBuilder_sameAsParsed()
    {
        AtrInfo atrInfo = AtrInfo.CreateBuilder()
            .Add(nMRTD.SmartCards.CardCapabilities.Of(Convert.FromHexString("000040")))
            .Add(nMRTD.SmartCards.ExtendedLengthInfo.Of(2048, 1000))
            .Build();
        var file = new ATRInfoFile(atrInfo);
        Assert.Equal(Convert.FromHexString(File), file.GetEncoded());
        Assert.Equal(Parse(File), file);
        Assert.Equal(Parse(File).GetHashCode(), file.GetHashCode());
    }

    [Fact]
    public void equals_differentContent()
    {
        Assert.NotEqual(Parse(File), Parse(CardCapabilities));
        Assert.False(Parse(File).Equals((object?)null));
        Assert.StartsWith("ATRInfoFile [ATRInfo [", Parse(File).ToString());
    }

    [Fact]
    public void nullArguments_rejected()
    {
        Assert.ThrowsAny<ArgumentException>(() => new ATRInfoFile((AtrInfo)null!));
        Assert.ThrowsAny<ArgumentException>(() => new ATRInfoFile((Stream)null!));
    }

    private static ATRInfoFile Parse(string hex) => new(new MemoryStream(Convert.FromHexString(hex)));
}

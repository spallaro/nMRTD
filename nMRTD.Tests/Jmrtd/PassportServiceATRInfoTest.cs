using nMRTD.Lds;
using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;

namespace nMRTD.Tests.Jmrtd;

/// <summary>
/// Port of JMRTD's <c>org.jmrtd.PassportServiceATRInfoTest</c> (JMRTD 0.8.11, 7a8e5dff and 514a7df1): reading
/// EF.ATR/INFO through the root file system, until the end of the file.
/// </summary>
public class PassportServiceATRInfoTest
{
    private const string File = "4703000040" + "7F660802020800020203E8";

    private const string SelectAtrInfo = "00A4020C022F01";

    [Fact]
    public void readATRInfo_selectsAndReads()
    {
        var service = new ScriptedCardService(Ok(""), Ok(File));
        ATRInfoFile file = CreatePassportService(service).ReadATRInfo()!;

        Assert.Equal(Convert.FromHexString(File), file.GetEncoded());
        Assert.Equal(1000, file.GetMaxResponseAPDULength());
        List<CommandApdu> commands = service.GetCommands();
        Assert.Equal(2, commands.Count);
        Assert.Equal(SelectAtrInfo, Convert.ToHexString(commands[0].GetBytes()));
        Assert.Equal("00B0000000", Convert.ToHexString(commands[1].GetBytes()));
    }

    /// <summary>Discretionary data (53) of 262 bytes: 266 bytes in all, read in two blocks.</summary>
    [Fact]
    public void readATRInfo_longerThanOneBlock()
    {
        byte[] content = new byte[266];
        content[0] = 0x53;
        content[1] = 0x82;
        content[2] = 0x01;
        content[3] = 0x06;
        var service = new ScriptedCardService(Ok(""), Ok(Convert.ToHexString(content, 0, 256)), Response(Convert.ToHexString(content, 256, 10), "6282"));
        ATRInfoFile file = CreatePassportService(service).ReadATRInfo()!;

        Assert.Equal(content, file.GetEncoded());
        Assert.Equal("00B0010000", Convert.ToHexString(service.GetCommands()[2].GetBytes()));
    }

    /// <summary>Discretionary data (53) of 253 bytes: exactly 256 bytes, the next READ BINARY gets 6B00.</summary>
    [Fact]
    public void readATRInfo_endsOnBlockBoundary()
    {
        byte[] content = new byte[256];
        content[0] = 0x53;
        content[1] = 0x81;
        content[2] = 0xFD;
        var service = new ScriptedCardService(Ok(""), Ok(Convert.ToHexString(content)), Response("", "6B00"));

        Assert.Equal(content, CreatePassportService(service).ReadATRInfo()!.GetEncoded());
    }

    /// <summary>Supplement to Doc 9303, Release 14, R2-p1_v2_sIII_0039, case 1c: 6CXX on the first block of a 16 byte file.</summary>
    [Fact]
    public void readATRInfo_correctedLe()
    {
        var service = new ScriptedCardService(Ok(""), Response("", "6C10"), Ok(File));
        ATRInfoFile file = CreatePassportService(service).ReadATRInfo()!;

        Assert.Equal(Convert.FromHexString(File), file.GetEncoded());
        Assert.Equal("00B0000010", Convert.ToHexString(service.GetCommands()[2].GetBytes()));
    }

    [Theory]
    [InlineData("6A82")]
    [InlineData("6D00")]
    [InlineData("6982")]
    [InlineData("6E00")]
    public void readATRInfo_fileAbsent_null(string sw) =>
        Assert.Null(CreatePassportService(new ScriptedCardService(Response("", sw))).ReadATRInfo());

    [Fact]
    public void readATRInfo_malformed_null() =>
        Assert.Null(CreatePassportService(new ScriptedCardService(Ok(""), Ok("4705000040"))).ReadATRInfo());

    [Fact]
    public void readATRInfo_otherError_thrown() =>
        Assert.ThrowsAny<CardServiceException>(() => CreatePassportService(new ScriptedCardService(Response("", "6F00"))).ReadATRInfo());

    [Fact]
    public void readATRInfo_appletSelected_illegalState()
    {
        PassportService passportService = CreatePassportService(new ScriptedCardService(Ok("")));
        passportService.SendSelectApplet(false);

        Assert.Throws<InvalidOperationException>(() => passportService.ReadATRInfo());
    }

    [Fact]
    public void readATRInfo_cachedByRootFileSystem()
    {
        var service = new ScriptedCardService(Ok(""), Ok(File));
        PassportService passportService = CreatePassportService(service);
        passportService.ReadATRInfo();

        ATRInfoFile file = passportService.ReadATRInfo()!;

        Assert.Equal(Convert.FromHexString(File), file.GetEncoded());
        Assert.Equal(2, service.GetCommands().Count);
    }

    [Fact]
    public void readATRInfo_thenCardAccessIsSelected()
    {
        var service = new ScriptedCardService(Ok(""), Ok(File), Ok(""), Ok("3100"));
        PassportService passportService = CreatePassportService(service);
        passportService.ReadATRInfo();

        passportService.GetInputStream(PassportService.EF_CARD_ACCESS, PassportService.DefaultMaxBlocksize).Dispose();

        Assert.Equal("00A4020C02011C", Convert.ToHexString(service.GetCommands()[2].GetBytes()));
    }

    private static PassportService CreatePassportService(ScriptedCardService service) =>
        new(service, PassportService.NormalMaxTransceiveLength, PassportService.DefaultMaxBlocksize, false, true);

    private static ResponseApdu Ok(string data) => Response(data, "9000");

    private static ResponseApdu Response(string data, string sw) => new(Convert.FromHexString(data + sw));
}

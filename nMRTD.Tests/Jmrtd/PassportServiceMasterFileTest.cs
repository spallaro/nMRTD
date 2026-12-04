using nMRTD.Lds;
using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;

namespace nMRTD.Tests.Jmrtd;

/// <summary>Port of JMRTD's <c>org.jmrtd.PassportServiceMasterFileTest</c> (JMRTD 0.8.11, be9b4459).</summary>
public class PassportServiceMasterFileTest
{
    private const string SelectCardSecurity = "00A4020C02011D";

    [Fact]
    public void readMasterFileBytes_cardSecurity_selectsAndReads()
    {
        byte[] file = ReadSample();
        var service = new ScriptedCardService(ScriptFile(file));
        byte[] content = CreatePassportService(service).ReadMasterFileBytes(PassportService.EF_CARD_SECURITY)!;

        Assert.Equal(file, content);
        Assert.NotEmpty(new CardSecurityFile(new MemoryStream(content)).GetSecurityInfos());
        Assert.Equal(SelectCardSecurity, Convert.ToHexString(service.GetCommands()[0].GetBytes()));
    }

    [Fact]
    public void readMasterFileBytes_fileWithoutOuterTag_readsUntilTheEnd()
    {
        const string file = "61094F07A0000002471001" + "61094F07A0000002472001";
        var service = new ScriptedCardService(Ok(""), Ok(file));

        Assert.Equal(file, Convert.ToHexString(CreatePassportService(service).ReadMasterFileBytes(PassportService.EF_DIR)!));
    }

    [Fact]
    public void readMasterFileBytes_fileNotFound_null() =>
        Assert.Null(CreatePassportService(new ScriptedCardService(Response("", "6A82"))).ReadMasterFileBytes(PassportService.EF_CARD_SECURITY));

    [Fact]
    public void readMasterFileBytes_securityStatusNotSatisfied_null() =>
        Assert.Null(CreatePassportService(new ScriptedCardService(Response("", "6982"))).ReadMasterFileBytes(PassportService.EF_CARD_SECURITY));

    [Fact]
    public void readMasterFileBytes_otherError_thrown() =>
        Assert.ThrowsAny<CardServiceException>(() => CreatePassportService(new ScriptedCardService(Response("", "6F00"))).ReadMasterFileBytes(PassportService.EF_CARD_SECURITY));

    [Theory]
    [InlineData(PassportService.EF_CARD_ACCESS, "EF.CardAccess")]
    [InlineData(PassportService.EF_CARD_SECURITY, "EF.CardSecurity")]
    [InlineData(PassportService.EF_ATR_INFO, "EF.ATR/INFO")]
    [InlineData(PassportService.EF_DIR, "EF.DIR")]
    [InlineData((short)0x0123, "EF 0123")]
    public void readMasterFileBytes_appletSelected_illegalState(short fid, string name)
    {
        var service = new ScriptedCardService(Ok(""));
        PassportService passportService = CreatePassportService(service);
        passportService.SendSelectApplet(false);
        int commandCount = service.GetCommands().Count;

        var exception = Assert.Throws<InvalidOperationException>(() => passportService.ReadMasterFileBytes(fid));
        Assert.StartsWith(name + " ", exception.Message);
        Assert.Equal(commandCount, service.GetCommands().Count);
    }

    private static byte[] ReadSample()
    {
        using Stream inputStream = Fixtures.GetInputStream("/efcardsecurity/efcardsecurity.dump");
        using var outputStream = new MemoryStream();
        inputStream.CopyTo(outputStream);
        return outputStream.ToArray();
    }

    /// <summary>SELECT, a read ahead of 8 bytes, then blocks of the default block size.</summary>
    private static ResponseApdu[] ScriptFile(byte[] file)
    {
        var responses = new List<ResponseApdu> { Ok(""), Ok(Convert.ToHexString(file, 0, 8)) };
        for (int offset = 8; offset < file.Length; offset += PassportService.DefaultMaxBlocksize)
        {
            int end = Math.Min(file.Length, offset + PassportService.DefaultMaxBlocksize);
            responses.Add(Ok(Convert.ToHexString(file, offset, end - offset)));
        }
        return [.. responses];
    }

    private static PassportService CreatePassportService(ScriptedCardService service) =>
        new(service, PassportService.NormalMaxTransceiveLength, PassportService.DefaultMaxBlocksize, false, true);

    private static ResponseApdu Ok(string data) => Response(data, "9000");

    private static ResponseApdu Response(string data, string sw) => new(Convert.FromHexString(data + sw));
}

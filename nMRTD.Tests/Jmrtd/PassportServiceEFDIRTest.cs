using nMRTD.Lds;
using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;

namespace nMRTD.Tests.Jmrtd;

/// <summary>Port of JMRTD's <c>org.jmrtd.PassportServiceEFDIRTest</c> (JMRTD 0.8.11, 4255efdd).</summary>
public class PassportServiceEFDIRTest
{
    /// <summary>Two application templates: with an outer tag, the file would end after the first one.</summary>
    private const string File = "61094F07A0000002471001" + "61094F07A0000002472001";

    private const string SelectDir = "00A4020C022F00";

    [Fact]
    public void readEFDIR_selectsAndReadsUntilTheEnd()
    {
        var service = new ScriptedCardService(Ok(""), Ok(File));
        EFDIRFile file = CreatePassportService(service).ReadEFDIR()!;

        Assert.Equal(Convert.FromHexString(File), file.GetEncoded());
        Assert.Equal(2, file.GetApplicationIdentifiers().Count);
        Assert.Equal(EFDIRFile.TRAVEL_RECORDS_AID, file.GetApplicationIdentifiers()[1]);
        List<CommandApdu> commands = service.GetCommands();
        Assert.Equal(2, commands.Count);
        Assert.Equal(SelectDir, Convert.ToHexString(commands[0].GetBytes()));
        Assert.Equal("00B0000000", Convert.ToHexString(commands[1].GetBytes()));
    }

    [Fact]
    public void getInputStream_returnsTheWholeFile()
    {
        var service = new ScriptedCardService(Ok(""), Ok(File));
        using CardFileInputStream inputStream = CreatePassportService(service).GetInputStream(PassportService.EF_DIR, PassportService.DefaultMaxBlocksize);

        Assert.Equal(Convert.FromHexString(File).Length, inputStream.Length);
    }

    [Fact]
    public void readEFDIR_fileNotFound_null() =>
        Assert.Null(CreatePassportService(new ScriptedCardService(Response("", "6A82"))).ReadEFDIR());

    [Fact]
    public void readEFDIR_malformed_null() =>
        Assert.Null(CreatePassportService(new ScriptedCardService(Ok(""), Ok("61094F07A000000247"))).ReadEFDIR());

    [Fact]
    public void readEFDIR_otherError_thrown() =>
        Assert.ThrowsAny<CardServiceException>(() => CreatePassportService(new ScriptedCardService(Response("", "6F00"))).ReadEFDIR());

    [Fact]
    public void readEFDIR_appletSelected_illegalState()
    {
        PassportService passportService = CreatePassportService(new ScriptedCardService(Ok("")));
        passportService.SendSelectApplet(false);

        Assert.Throws<InvalidOperationException>(() => passportService.ReadEFDIR());
    }

    private static PassportService CreatePassportService(ScriptedCardService service) =>
        new(service, PassportService.NormalMaxTransceiveLength, PassportService.DefaultMaxBlocksize, false, true);

    private static ResponseApdu Ok(string data) => Response(data, "9000");

    private static ResponseApdu Response(string data, string sw) => new(Convert.FromHexString(data + sw));
}

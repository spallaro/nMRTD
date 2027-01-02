using nMRTD.Lds;
using nMRTD.SmartCards;

namespace nMRTD.Tests.Jmrtd.Lds;

/// <summary>Port of JMRTD's <c>org.jmrtd.lds.EFDIRFileTest</c> (JMRTD 0.8.11, 4255efdd and 7717b578). The
/// serialization test is not ported: nMRTD has no Java serialization.</summary>
public class EFDIRFileTest
{
    /// <summary>Doc 9303-10 (8th ed.), 3.11.2, Table 31: the LDS1 eMRTD and Travel Records application templates.</summary>
    private const string EmrtdAndTravelRecords = "61094F07A0000002471001" + "61094F07A0000002472001";

    [Fact]
    public void parse_applicationIdentifiers()
    {
        EFDIRFile file = Parse(EmrtdAndTravelRecords);

        IReadOnlyList<byte[]> aids = file.GetApplicationIdentifiers();
        Assert.Equal(2, aids.Count);
        Assert.Equal(EFDIRFile.LDS1_EMRTD_AID, aids[0]);
        Assert.Equal(EFDIRFile.TRAVEL_RECORDS_AID, aids[1]);
        Assert.True(file.HasApplication(EFDIRFile.TRAVEL_RECORDS_AID));
        Assert.False(file.HasApplication(EFDIRFile.VISA_RECORDS_AID));
        Assert.Equal(Convert.FromHexString(EmrtdAndTravelRecords), file.GetEncoded());
    }

    [Fact]
    public void fromApplicationIdentifiers_encodesTemplates() =>
        Assert.Equal(EmrtdAndTravelRecords, Convert.ToHexString(new EFDIRFile([EFDIRFile.LDS1_EMRTD_AID, EFDIRFile.TRAVEL_RECORDS_AID]).GetEncoded()));

    /// <summary>Padding, a template with a label (50) before the AID, a template without AID, and a non-template data object.</summary>
    [Fact]
    public void parse_paddingAndOtherDataObjectsIgnored_contentKept()
    {
        const string content = "00" + "61094F07A0000002471001" + "FF" + "610E" + "5003414243" + "4F07A0000002472002" + "6103500141" + "530101" + "FFFF";
        EFDIRFile file = Parse(content);

        IReadOnlyList<byte[]> aids = file.GetApplicationIdentifiers();
        Assert.Equal(2, aids.Count);
        Assert.Equal(EFDIRFile.LDS1_EMRTD_AID, aids[0]);
        Assert.Equal(EFDIRFile.VISA_RECORDS_AID, aids[1]);
        Assert.Equal(Convert.FromHexString(content), file.GetEncoded());
    }

    /// <summary>ISO/IEC 7816-4, 12.2.1: application identifiers may also be outside a template.</summary>
    [Fact]
    public void parse_applicationIdentifierOutsideTemplate()
    {
        EFDIRFile file = Parse("61094F07A0000002471001" + "4F07A0000002472002");

        IReadOnlyList<byte[]> aids = file.GetApplicationIdentifiers();
        Assert.Equal(2, aids.Count);
        Assert.Equal(EFDIRFile.VISA_RECORDS_AID, aids[1]);
        Assert.True(file.HasApplication(EFDIRFile.VISA_RECORDS_AID));
        Assert.Single(file.GetApplicationDirectory().GetApplicationTemplates());
    }

    [Fact]
    public void getApplicationDirectory_templatesWithAllDataObjects()
    {
        EFDIRFile file = Parse("610E" + "5003414243" + "4F07A0000002472002" + "6103500141");

        IReadOnlyList<ApplicationTemplate> templates = file.GetApplicationDirectory().GetApplicationTemplates();
        Assert.Equal(2, templates.Count);
        Assert.Equal("414243", Convert.ToHexString(templates[0].GetApplicationLabel()!));
        Assert.Equal(EFDIRFile.VISA_RECORDS_AID, templates[0].GetApplicationIdentifier());
        Assert.Equal("41", Convert.ToHexString(templates[1].GetApplicationLabel()!));
    }

    [Fact]
    public void parse_nonMinimalLength() =>
        Assert.Equal(EFDIRFile.ADDITIONAL_BIOMETRICS_AID, Parse("61810A4F8107A0000002472003").GetApplicationIdentifiers()[0]);

    [Fact]
    public void parse_empty() => Assert.Empty(Parse("").GetApplicationIdentifiers());

    /// <summary>Truncated; only 00 and FF are padding, so a tag that starts at the end is malformed; a length beyond the
    /// template; a huge length.</summary>
    [Theory]
    [InlineData("61094F07A00000024710")]
    [InlineData("61094F07A0000002471001" + "1F")]
    [InlineData("61094F07A0000002471001" + "4F")]
    [InlineData("61044F07A0000002471001")]
    [InlineData("6184FFFFFFFF00")]
    public void parse_malformed_ioException(string hex) => Assert.ThrowsAny<IOException>(() => Parse(hex));

    [Fact]
    public void parse_tooLong_ioException() => Assert.ThrowsAny<IOException>(() => new EFDIRFile(new MemoryStream(new byte[32768])));

    [Fact]
    public void equals_byteForByte()
    {
        EFDIRFile file = Parse(EmrtdAndTravelRecords);

        Assert.Equal(file, new EFDIRFile([EFDIRFile.LDS1_EMRTD_AID, EFDIRFile.TRAVEL_RECORDS_AID]));
        Assert.Equal(file.GetHashCode(), Parse(EmrtdAndTravelRecords).GetHashCode());
        // Same applications, other order: a different file.
        Assert.NotEqual(file, new EFDIRFile([EFDIRFile.TRAVEL_RECORDS_AID, EFDIRFile.LDS1_EMRTD_AID]));
        // Same applications, with padding: a different file.
        Assert.NotEqual(file, Parse(EmrtdAndTravelRecords + "00"));
        Assert.False(file.Equals((object?)null));
        Assert.Equal("EFDIRFile [A0000002471001, A0000002472001]", file.ToString());
    }

    [Fact]
    public void getApplicationIdentifiers_returnsCopies()
    {
        EFDIRFile file = Parse(EmrtdAndTravelRecords);
        file.GetApplicationIdentifiers()[0][0] = 0;
        file.GetEncoded()[0] = 0;

        Assert.Equal(EFDIRFile.LDS1_EMRTD_AID, file.GetApplicationIdentifiers()[0]);
        Assert.Equal(Convert.FromHexString(EmrtdAndTravelRecords), file.GetEncoded());
    }

    [Fact]
    public void nullArguments_rejected()
    {
        Assert.ThrowsAny<ArgumentException>(() => new EFDIRFile((IEnumerable<byte[]>)null!));
        Assert.ThrowsAny<ArgumentException>(() => new EFDIRFile([null!]));
        Assert.ThrowsAny<ArgumentException>(() => new EFDIRFile((Stream)null!));
    }

    private static EFDIRFile Parse(string hex) => new(new MemoryStream(Convert.FromHexString(hex)));
}

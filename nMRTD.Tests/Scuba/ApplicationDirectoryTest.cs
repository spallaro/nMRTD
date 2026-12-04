using nMRTD.SmartCards;

namespace nMRTD.Tests.Scuba;

/// <summary>Port of SCUBA's <c>net.sf.scuba.smartcards.ApplicationDirectoryTest</c> (SCUBA 0.1.2, 4e1409c): Doc 9303
/// EF.DIR, EMV PSE records and PPSE entries.</summary>
public class ApplicationDirectoryTest
{
    private static readonly byte[] Emrtd = Convert.FromHexString("A0000002471001");
    private static readonly byte[] TravelRecords = Convert.FromHexString("A0000002472001");
    private static readonly byte[] VisaRecords = Convert.FromHexString("A0000002472002");

    /// <summary>ICAO Doc 9303 Part 10, Table 31: the LDS1 eMRTD and Travel Records application templates.</summary>
    private const string EmrtdAndTravelRecords = "61094F07A0000002471001" + "61094F07A0000002472001";

    [Fact]
    public void fromBERTLV_templates()
    {
        ApplicationDirectory directory = ApplicationDirectory.FromBerTlv(Bytes(EmrtdAndTravelRecords));

        Assert.Equal(2, directory.GetApplicationTemplates().Count);
        List<byte[]> aids = directory.GetApplicationIdentifiers();
        Assert.Equal(2, aids.Count);
        Assert.Equal(Emrtd, aids[0]);
        Assert.Equal(TravelRecords, aids[1]);
        Assert.True(directory.HasApplication(TravelRecords));
        Assert.False(directory.HasApplication(VisaRecords));
        Assert.Equal(EmrtdAndTravelRecords, Hex(directory.ToBerTlv()));
    }

    /// <summary>ISO/IEC 7816-4, 12.2.1: application templates and/or application identifiers, in any order.</summary>
    [Fact]
    public void fromBERTLV_bareApplicationIdentifiers_inOrder()
    {
        ApplicationDirectory directory = ApplicationDirectory.FromBerTlv(Bytes("4F07A0000002472002" + "61094F07A0000002471001" + "4F07A0000002472001"));

        List<byte[]> aids = directory.GetApplicationIdentifiers();
        Assert.Equal(3, aids.Count);
        Assert.Equal(VisaRecords, aids[0]);
        Assert.Equal(Emrtd, aids[1]);
        Assert.Equal(TravelRecords, aids[2]);
        Assert.Single(directory.GetApplicationTemplates());
        Assert.True(directory.HasApplication(VisaRecords));
    }

    [Fact]
    public void fromBERTLV_paddingTemplateWithoutAIDAndOtherDataObjects()
    {
        const string content = "00" + "61094F07A0000002471001" + "FF"
            + "610E" + "5003414243" + "4F07A0000002472002" + "6103500141" + "530101" + "FFFF";
        ApplicationDirectory directory = ApplicationDirectory.FromBerTlv(Bytes(content));

        Assert.Equal(3, directory.GetApplicationTemplates().Count);
        Assert.Null(directory.GetApplicationTemplates()[2].GetApplicationIdentifier());
        Assert.Equal("414243", Hex(directory.GetApplicationTemplates()[1].GetApplicationLabel()));
        List<byte[]> aids = directory.GetApplicationIdentifiers();
        Assert.Equal(2, aids.Count);
        Assert.Equal(VisaRecords, aids[1]);
        Assert.Equal("01", Hex(directory.GetDataObject(Iso7816.TagDiscretionaryData)));
        Assert.Equal([0x61, 0x53], directory.GetTags());
    }

    [Fact]
    public void fromBERTLV_nullEmptyOrPadding()
    {
        Assert.Empty(ApplicationDirectory.FromBerTlv(null).GetApplicationTemplates());
        Assert.Empty(ApplicationDirectory.FromBerTlv([]).GetApplicationIdentifiers());
        Assert.Empty(ApplicationDirectory.FromBerTlv(Bytes("00FF00")).GetTags());
    }

    /// <summary>Truncated, a tag at the end, a length beyond the template, a huge length.</summary>
    [Theory]
    [InlineData("61094F07A00000024710")]
    [InlineData("61094F07A0000002471001" + "1F")]
    [InlineData("61094F07A0000002471001" + "4F")]
    [InlineData("61044F07A0000002471001")]
    [InlineData("6184FFFFFFFF00")]
    public void fromBERTLV_malformed_ioException(string hex) =>
        Assert.ThrowsAny<IOException>(() => ApplicationDirectory.FromBerTlv(Bytes(hex)));

    [Fact]
    public void fromBERTLV_nonMinimalLength() =>
        Assert.Equal("A0000002472003", Hex(ApplicationDirectory.FromBerTlv(Bytes("61810A4F8107A0000002472003")).GetApplicationIdentifiers()[0]));

    [Fact]
    public void fromRecords_isoRecords()
    {
        ApplicationDirectory directory = ApplicationDirectory.FromRecords([Bytes("61094F07A0000002471001"), Bytes("61094F07A0000002472001FFFF")]);

        Assert.Equal(ApplicationDirectory.FromBerTlv(Bytes(EmrtdAndTravelRecords)), directory);
    }

    /// <summary>EMV 4.1 Book 1, Tables 46 to 48: records 70 with an ADF entry and a DDF entry, and a directory
    /// discretionary template.</summary>
    [Fact]
    public void fromRecords_emvPaymentSystemDirectory()
    {
        const string adfEntry = "4F07A0000000031010" + "500456495341" + "9F120456495341" + "870101";
        const string ddfEntry = "9D07A0000000041010";
        byte[] record1 = Bytes("701B" + "6119" + adfEntry);
        byte[] record2 = Bytes("7010" + "6109" + ddfEntry + "7303DF0100");
        ApplicationDirectory directory = ApplicationDirectory.FromRecords([record1, record2]);

        IReadOnlyList<ApplicationTemplate> templates = directory.GetApplicationTemplates();
        Assert.Equal(2, templates.Count);
        Assert.Equal("01", Hex(templates[0].GetDataObject(0x87)));
        Assert.Equal("A0000000041010", Hex(templates[1].GetDataObject(0x9D)));
        Assert.Single(directory.GetApplicationIdentifiers());
        Assert.Equal("DF0100", Hex(directory.GetDataObject(Iso7816.TagDiscretionaryTemplate)));
    }

    /// <summary>The value of BF0C in the FCI of the EMV PPSE: application templates with EMV data objects, such as the
    /// kernel identifier (9F2A) and the application priority indicator (87), and a data object that is not a template.</summary>
    [Fact]
    public void fromBERTLV_emvPPSEDirectoryEntries()
    {
        const string entry1 = "4F07A0000000041010" + "500A4D617374657243617264" + "870101" + "9F2A0102";
        const string entry2 = "4F07A0000000031010" + "500456495341" + "870102";
        const string bf0cValue = "611C" + entry1 + "6112" + entry2 + "9F4D020B0A";
        ApplicationDirectory directory = ApplicationDirectory.FromBerTlv(Bytes(bf0cValue));

        IReadOnlyList<ApplicationTemplate> templates = directory.GetApplicationTemplates();
        Assert.Equal(2, templates.Count);
        Assert.Equal("02", Hex(templates[0].GetDataObject(0x9F2A)));
        Assert.Equal("02", Hex(templates[1].GetDataObject(0x87)));
        Assert.Equal(2, directory.GetApplicationIdentifiers().Count);
        Assert.Equal("0B0A", Hex(directory.GetDataObject(0x9F4D)));
    }

    /// <summary>Only a record that is exactly one 70 data object is unwrapped.</summary>
    [Fact]
    public void fromRecords_template70WithOtherDataObjects_notUnwrapped()
    {
        ApplicationDirectory directory = ApplicationDirectory.FromRecords([Bytes("700B61094F07A0000002471001" + "530101")]);

        Assert.Empty(directory.GetApplicationTemplates());
        Assert.Equal([0x70, 0x53], directory.GetTags());
    }

    [Fact]
    public void fromRecords_invalid()
    {
        Assert.ThrowsAny<ArgumentException>(() => ApplicationDirectory.FromRecords(null!));
        Assert.ThrowsAny<ArgumentException>(() => ApplicationDirectory.FromRecords([null!]));
        Assert.ThrowsAny<IOException>(() => ApplicationDirectory.FromRecords([Bytes("700461044F07")]));
    }

    [Fact]
    public void builder_encodesTemplatesAndBareIdentifiers()
    {
        ApplicationDirectory directory = ApplicationDirectory.CreateBuilder()
            .AddApplication(Emrtd)
            .Add(ApplicationTemplate.CreateBuilder().Add(Iso7816.TagApplicationIdentifier, TravelRecords).Build())
            .Add(Iso7816.TagApplicationIdentifier, VisaRecords)
            .Build();

        Assert.Equal(EmrtdAndTravelRecords + "4F07A0000002472002", Hex(directory.ToBerTlv()));
        Assert.Equal(directory, ApplicationDirectory.FromBerTlv(directory.ToBerTlv()));
        Assert.Equal(3, directory.GetApplicationIdentifiers().Count);
    }

    [Fact]
    public void builder_invalid()
    {
        Assert.ThrowsAny<ArgumentException>(() => ApplicationDirectory.CreateBuilder().Add(null!));
        Assert.ThrowsAny<ArgumentException>(() => ApplicationDirectory.CreateBuilder().AddApplication(null!));
        Assert.ThrowsAny<ArgumentException>(() => ApplicationDirectory.CreateBuilder().Add(0x61, Bytes("4F07")));
        Assert.ThrowsAny<ArgumentException>(() => ApplicationDirectory.CreateBuilder().Add(0, []));
        Assert.ThrowsAny<ArgumentException>(() => ApplicationDirectory.CreateBuilder().Add(0x4F, null!));
    }

    [Fact]
    public void equals_onDataObjects()
    {
        ApplicationDirectory directory = ApplicationDirectory.FromBerTlv(Bytes(EmrtdAndTravelRecords));

        Assert.Equal(directory, ApplicationDirectory.FromBerTlv(Bytes(EmrtdAndTravelRecords + "00")));
        Assert.Equal(directory.GetHashCode(), ApplicationDirectory.FromBerTlv(Bytes(EmrtdAndTravelRecords + "00")).GetHashCode());
        Assert.NotEqual(directory, ApplicationDirectory.FromBerTlv(Bytes("61094F07A0000002472001" + "61094F07A0000002471001")));
        Assert.False(directory.Equals((object?)null));
        Assert.Equal("ApplicationDirectory [" + EmrtdAndTravelRecords + "]", directory.ToString());
    }

    [Fact]
    public void templatesAreImmutable()
    {
        ApplicationDirectory directory = ApplicationDirectory.FromBerTlv(Bytes(EmrtdAndTravelRecords));

        Assert.Throws<NotSupportedException>(() => ((IList<ApplicationTemplate>)directory.GetApplicationTemplates()).Clear());
        directory.GetApplicationIdentifiers()[0][0] = 0;
        Assert.Equal(Emrtd, directory.GetApplicationIdentifiers()[0]);
        Assert.Empty(directory.GetDataObjects(Iso7816.TagApplicationIdentifier)); // only inside the templates
    }

    private static byte[] Bytes(string hex) => Convert.FromHexString(hex);

    private static string Hex(byte[]? bytes) => bytes == null ? "null" : Convert.ToHexString(bytes);
}

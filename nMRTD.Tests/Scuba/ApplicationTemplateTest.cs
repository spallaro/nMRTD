using nMRTD.SmartCards;

namespace nMRTD.Tests.Scuba;

/// <summary>Port of SCUBA's <c>net.sf.scuba.smartcards.ApplicationTemplateTest</c> (SCUBA 0.1.2, 4e1409c).</summary>
public class ApplicationTemplateTest
{
    /// <summary>ISO/IEC 7816-4, Table 122: AID, label, file reference, command APDU, discretionary data, URL.</summary>
    private const string AllIsoValue = "4F07A0000002471001" + "5003414243" + "51023F00" + "520500A4040000" + "530101" + "5F5003782E79";

    [Fact]
    public void fromValue_typedGetters()
    {
        ApplicationTemplate template = ApplicationTemplate.FromValue(Bytes(AllIsoValue));

        Assert.Equal("A0000002471001", Hex(template.GetApplicationIdentifier()));
        Assert.Equal("414243", Hex(template.GetApplicationLabel()));
        Assert.Equal("3F00", Hex(template.GetFileReference()));
        Assert.Equal("00A4040000", Hex(template.GetCommandApdu()));
        Assert.Equal("782E79", Hex(template.GetUniformResourceLocator()));
        Assert.Equal("01", Hex(template.GetDataObject(Iso7816.TagDiscretionaryData)));
        Assert.Equal([0x4F, 0x50, 0x51, 0x52, 0x53, 0x5F50], template.GetTags());
        Assert.Equal(AllIsoValue, Hex(template.GetValue()));
    }

    [Fact]
    public void fromBERTLV_roundTrip()
    {
        const string encoded = "6122" + AllIsoValue;
        ApplicationTemplate template = ApplicationTemplate.FromBerTlv(Bytes(encoded));

        Assert.Equal(encoded, Hex(template.ToBerTlv()));
        Assert.Equal(template, ApplicationTemplate.FromValue(Bytes(AllIsoValue)));
    }

    /// <summary>EMV 4.1 Book 1, Table 47: a DDF entry has a DDF name (9D) and no AID.</summary>
    [Fact]
    public void fromValue_emvDDFEntry_noApplicationIdentifier()
    {
        ApplicationTemplate template = ApplicationTemplate.FromValue(Bytes("9D07A0000000031010"));

        Assert.Null(template.GetApplicationIdentifier());
        Assert.Equal("A0000000031010", Hex(template.GetDataObject(0x9D)));
    }

    /// <summary>EMV 4.1 Book 1, Table 48: an ADF entry with preferred name (9F12) and priority (87) is kept as read.</summary>
    [Fact]
    public void fromValue_emvADFEntry_unknownDataObjectsKept()
    {
        const string value = "4F07A0000000031010" + "500456495341" + "9F120456495341" + "870101";
        ApplicationTemplate template = ApplicationTemplate.FromValue(Bytes(value));

        Assert.Equal("56495341", Hex(template.GetDataObject(0x9F12)));
        Assert.Equal("01", Hex(template.GetDataObject(0x87)));
        Assert.Equal(value, Hex(template.GetValue()));
    }

    [Fact]
    public void fromValue_nestedTemplate()
    {
        ApplicationTemplate template = ApplicationTemplate.FromValue(Bytes("4F07A0000002471001" + "6103500141"));

        List<byte[]> nested = template.GetDataObjects(Iso7816.TagApplicationTemplate);
        Assert.Single(nested);
        Assert.Equal("41", Hex(ApplicationTemplate.FromValue(nested[0]).GetApplicationLabel()));
    }

    [Fact]
    public void fromValue_paddingSkipped() =>
        Assert.Equal("4F0101", Hex(ApplicationTemplate.FromValue(Bytes("00" + "4F0101" + "FFFF")).GetValue()));

    [Fact]
    public void fromValue_nullOrEmpty()
    {
        Assert.Empty(ApplicationTemplate.FromValue(null).GetTags());
        Assert.Empty(ApplicationTemplate.FromValue([]).GetTags());
    }

    [Theory]
    [InlineData("6203")]
    [InlineData("61044F07A000")]
    [InlineData("6103" + "4F0101" + "00")]
    [InlineData("")]
    public void fromBERTLV_malformed_ioException(string hex) =>
        Assert.ThrowsAny<IOException>(() => ApplicationTemplate.FromBerTlv(Bytes(hex)));

    [Fact]
    public void fromValue_malformed_ioException() =>
        Assert.ThrowsAny<IOException>(() => ApplicationTemplate.FromValue(Bytes("4F07A0000002471001" + "4F")));

    [Fact]
    public void builder_copiesValues()
    {
        byte[] aid = Bytes("A0000002471001");
        ApplicationTemplate template = ApplicationTemplate.CreateBuilder()
            .Add(Iso7816.TagApplicationIdentifier, aid).Add(Iso7816.TagApplicationLabel, [0x41]).Build();
        aid[0] = 0;

        Assert.Equal("610C4F07A0000002471001500141", Hex(template.ToBerTlv()));
        template.GetApplicationIdentifier()![0] = 0;
        Assert.Equal("A0000002471001", Hex(template.GetApplicationIdentifier()));
    }

    [Fact]
    public void builder_invalid()
    {
        Assert.ThrowsAny<ArgumentException>(() => ApplicationTemplate.CreateBuilder().Add(0, []));
        Assert.ThrowsAny<ArgumentException>(() => ApplicationTemplate.CreateBuilder().Add(0x4F, null!));
    }

    [Fact]
    public void equals_onDataObjects()
    {
        ApplicationTemplate a = ApplicationTemplate.FromValue(Bytes("4F0101"));

        Assert.Equal(a, ApplicationTemplate.FromValue(Bytes("004F0101FF")));
        Assert.Equal(a.GetHashCode(), ApplicationTemplate.FromValue(Bytes("004F0101FF")).GetHashCode());
        Assert.NotEqual(a, ApplicationTemplate.FromValue(Bytes("4F0102")));
        Assert.False(a.Equals((object?)null));
        Assert.Equal("ApplicationTemplate [4F0101]", a.ToString());
    }

    private static byte[] Bytes(string hex) => Convert.FromHexString(hex);

    private static string Hex(byte[]? bytes) => bytes == null ? "null" : Convert.ToHexString(bytes);
}

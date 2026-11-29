using nMRTD.SmartCards;

namespace nMRTD.Tests.Scuba;

/// <summary>
/// Port of SCUBA's <c>net.sf.scuba.smartcards.ATRInfoTest</c> (SCUBA 0.1.1, 6929330): the interindustry data objects
/// of the historical bytes and of EF.ATR/INFO, and the typed data objects.
/// </summary>
public class ATRInfoTest
{
    /// <summary>Historical bytes of a JCOP4 test card (ATS) and of a GSM SIM (contact ATR).</summary>
    private const string Jcop4HistoricalBytes = "8073C82110";
    private const string SimHistoricalBytes = "8031E073FE211B66D0016D850E00";

    /// <summary>Historical bytes of a Type B pseudo-ATR (PN7150): ATQB application data, protocol info, MBLI. Not DOs.</summary>
    private const string TypeBHistoricalBytes = "0000000080817400";

    /// <summary>EF.ATR/INFO in the style of Doc 9303 Part 10 (LDS2): card capabilities and extended length information.</summary>
    private const string EfAtrInfo = "4703C40160" + "7F6608" + "020203E8" + "020203E8";

    // ---- Historical bytes ----

    [Fact]
    public void historicalBytes_category80()
    {
        AtrInfo info = AtrInfo.FromHistoricalBytes(Bytes(Jcop4HistoricalBytes));
        Assert.Equal(0x80, info.GetCategoryIndicator());
        Assert.Equal([0x47], info.GetTags());
        CardCapabilities capabilities = info.GetCardCapabilities()!;
        Assert.True(capabilities.IsDfSelectionByFullDfName());
        Assert.True(capabilities.IsDfSelectionByPartialDfName());
        Assert.True(capabilities.IsImplicitDfSelection());
        Assert.False(capabilities.IsDfSelectionByPath());
        Assert.Equal(0x21, capabilities.GetDataCodingByte());
        Assert.False(capabilities.IsCommandChainingSupported());
        Assert.False(capabilities.IsExtendedLengthSupported());
        Assert.True(capabilities.IsLogicalChannelAssignmentByCard());
        Assert.Equal(1, capabilities.GetMaxLogicalChannels());
        Assert.Null(info.GetExtendedLengthInfo());
        Assert.Equal(Bytes(Jcop4HistoricalBytes), info.GetHistoricalBytes());
    }

    [Fact]
    public void historicalBytes_sim()
    {
        AtrInfo info = AtrInfo.FromHistoricalBytes(Bytes(SimHistoricalBytes));
        Assert.Equal([0x43, 0x47, 0x46], info.GetTags());
        CardServiceData serviceData = info.GetCardServiceData()!;
        Assert.True(serviceData.IsApplicationSelectionByFullDfName());
        Assert.True(serviceData.IsApplicationSelectionByPartialDfName());
        Assert.True(serviceData.IsDosInEfDir());
        Assert.False(serviceData.IsDosInEfAtrInfo());
        Assert.Equal(CardServiceData.AccessService.ReadRecord, serviceData.GetAccessService());
        Assert.True(serviceData.HasMf());
        CardCapabilities capabilities = info.GetCardCapabilities()!;
        Assert.True(capabilities.IsLogicalChannelAssignmentByCard());
        Assert.True(capabilities.IsLogicalChannelAssignmentByInterfaceDevice());
        Assert.Equal(4, capabilities.GetMaxLogicalChannels());
        Assert.Equal(Bytes("D0016D850E00"), info.GetDataObject(0x46));
    }

    [Theory]
    [InlineData(Jcop4HistoricalBytes)]
    [InlineData(SimHistoricalBytes)]
    [InlineData("80")]
    [InlineData("00" + "31C0" + "019000")]
    public void historicalBytes_roundTrip(string hex)
    {
        byte[] historicalBytes = Bytes(hex);
        AtrInfo info = AtrInfo.FromHistoricalBytes(historicalBytes);
        Assert.Equal(historicalBytes, info.ToHistoricalBytes(historicalBytes[0]));
    }

    [Fact]
    public void historicalBytes_category00_statusIndicatorIsNotADataObject()
    {
        AtrInfo info = AtrInfo.FromHistoricalBytes(Bytes("00" + "31C0" + "019000"));
        Assert.Equal(0x00, info.GetCategoryIndicator());
        Assert.Equal([0x43], info.GetTags());
    }

    /// <summary>Why <see cref="CardService.GetHistoricalBytes"/> returns null for Type B: these ATQB fields parse as category 00.</summary>
    [Fact]
    public void historicalBytes_typeB_madeUpDataObjects()
    {
        AtrInfo info = AtrInfo.FromHistoricalBytes(Bytes(TypeBHistoricalBytes));
        Assert.Equal(0x00, info.GetCategoryIndicator());
        Assert.NotEmpty(info.GetTags());
    }

    [Theory]
    [InlineData("4103000000000000000000029000")]
    [InlineData("10AB")]
    [InlineData("8122")]
    [InlineData("FF")]
    public void historicalBytes_proprietaryOrRFU_noDataObjects(string hex)
    {
        AtrInfo info = AtrInfo.FromHistoricalBytes(Bytes(hex));
        Assert.Empty(info.GetTags());
        Assert.Equal(Bytes(hex), info.GetHistoricalBytes());
    }

    [Fact]
    public void historicalBytes_malformed_keepsLeadingDataObjects()
    {
        AtrInfo info = AtrInfo.FromHistoricalBytes(Bytes("80" + "31C0" + "73C821"));
        Assert.Equal([0x43], info.GetTags());
        AtrInfo tooShort = AtrInfo.FromHistoricalBytes(Bytes("009000"));
        Assert.Empty(tooShort.GetTags());
    }

    [Fact]
    public void historicalBytes_nullOrEmpty()
    {
        AtrInfo none = AtrInfo.FromHistoricalBytes(null);
        Assert.Null(none.GetHistoricalBytes());
        Assert.Equal(-1, none.GetCategoryIndicator());
        AtrInfo empty = AtrInfo.FromHistoricalBytes([]);
        Assert.Empty(empty.GetHistoricalBytes()!);
        Assert.Equal(-1, empty.GetCategoryIndicator());
        Assert.Empty(empty.GetTags());
    }

    // ---- EF.ATR/INFO ----

    [Fact]
    public void berTLV_efATRInfo()
    {
        AtrInfo info = AtrInfo.FromBerTlv(Bytes(EfAtrInfo));
        Assert.Equal(-1, info.GetCategoryIndicator());
        Assert.Null(info.GetHistoricalBytes());
        Assert.Equal([0x47, 0x7F66], info.GetTags());
        CardCapabilities capabilities = info.GetCardCapabilities()!;
        Assert.True(capabilities.IsExtendedLengthSupported());
        Assert.True(capabilities.IsExtendedLengthInfoInEfAtrInfo());
        ExtendedLengthInfo extendedLengthInfo = info.GetExtendedLengthInfo()!;
        Assert.Equal(1000, extendedLengthInfo.GetMaxCommandApduLength());
        Assert.Equal(1000, extendedLengthInfo.GetMaxResponseApduLength());
        Assert.Equal(Bytes(EfAtrInfo), info.ToBerTlv());
    }

    [Fact]
    public void berTLV_padding()
    {
        AtrInfo info = AtrInfo.FromBerTlv(Bytes("FFFF00" + "4301A4" + "00FF" + "4F03A00000" + "0000FFFF"));
        Assert.Equal([0x43, 0x4F], info.GetTags());
        Assert.Equal(CardServiceData.AccessService.GetData, info.GetCardServiceData()!.GetAccessService());
        Assert.Equal(Bytes("A00000"), info.GetApplicationIdentifier());
        Assert.Equal(Bytes("4301A44F03A00000"), info.ToBerTlv());
    }

    [Fact]
    public void berTLV_emptyOrOnlyPadding()
    {
        Assert.Empty(AtrInfo.FromBerTlv(null).GetTags());
        Assert.Empty(AtrInfo.FromBerTlv([]).GetTags());
        Assert.Empty(AtrInfo.FromBerTlv(Bytes("FFFFFFFF")).GetTags());
    }

    [Theory]
    [InlineData("4705C401")]
    [InlineData("4301A4" + "7F")]
    [InlineData("4301A4" + "47")]
    public void berTLV_malformed_isRejected(string hex) =>
        Assert.ThrowsAny<IOException>(() => AtrInfo.FromBerTlv(Bytes(hex)));

    [Fact]
    public void berTLV_repeatedAndUnknownTags()
    {
        AtrInfo info = AtrInfo.FromBerTlv(Bytes("E00101" + "4301A4" + "E00102"));
        Assert.Equal([0xE0, 0x43], info.GetTags());
        Assert.Equal(Bytes("01"), info.GetDataObject(0xE0));
        List<byte[]> all = info.GetDataObjects(0xE0);
        Assert.Equal(2, all.Count);
        Assert.Equal(Bytes("02"), all[1]);
        Assert.Empty(info.GetDataObjects(0x47));
        Assert.Null(info.GetDataObject(0x47));
    }

    [Fact]
    public void berTLV_malformedTypedDataObject_isNullButRawValueRemains()
    {
        AtrInfo info = AtrInfo.FromBerTlv(Bytes("4302A4A4" + "7F6604" + "020203E8"));
        Assert.Null(info.GetCardServiceData());
        Assert.Equal(Bytes("A4A4"), info.GetDataObject(0x43));
        Assert.Null(info.GetExtendedLengthInfo());
        Assert.Equal(Bytes("020203E8"), info.GetDataObject(0x7F66));
    }

    // ---- Building and encoding ----

    [Fact]
    public void builder_efATRInfo()
    {
        AtrInfo info = AtrInfo.CreateBuilder()
            .Add(CardCapabilities.Of(Bytes("C40160")))
            .Add(ExtendedLengthInfo.Of(1000, 1000))
            .Build();
        Assert.Equal(Bytes(EfAtrInfo), info.ToBerTlv());
        Assert.Equal(info, AtrInfo.FromBerTlv(info.ToBerTlv()));
    }

    [Fact]
    public void builder_historicalBytes()
    {
        AtrInfo info = AtrInfo.CreateBuilder()
            .Add(CardServiceData.Of(0xE0))
            .Add(CardCapabilities.Of(Bytes("C82110")))
            .Add(0x4F, Bytes("A0000002471001"))
            .Build();
        byte[] historicalBytes = info.ToHistoricalBytes(0x80);
        Assert.Equal(Bytes("80" + "31E0" + "73C82110" + "F7A0000002471001"), historicalBytes);
        Assert.Equal(Bytes("00" + "31E0" + "000000"),
            AtrInfo.CreateBuilder().Add(CardServiceData.Of(0xE0)).Build().ToHistoricalBytes(0x00));
    }

    [Fact]
    public void toHistoricalBytes_limits()
    {
        AtrInfo withExtendedLengthInfo = AtrInfo.CreateBuilder().Add(ExtendedLengthInfo.Of(1000, 1000)).Build();
        Assert.Throws<InvalidOperationException>(() => withExtendedLengthInfo.ToHistoricalBytes(0x80));
        AtrInfo tooLong = AtrInfo.CreateBuilder().Add(0x4F, new byte[15]).Build();
        Assert.Throws<InvalidOperationException>(() => tooLong.ToHistoricalBytes(0x80));
        AtrInfo valueTooLong = AtrInfo.CreateBuilder().Add(0x45, new byte[16]).Build();
        Assert.Throws<InvalidOperationException>(() => valueTooLong.ToHistoricalBytes(0x80));
        AtrInfo fine = AtrInfo.CreateBuilder().Add(0x4F, new byte[13]).Build();
        Assert.Equal(15, fine.ToHistoricalBytes(0x80).Length);
        Assert.ThrowsAny<ArgumentException>(() => fine.ToHistoricalBytes(0x10));
    }

    [Fact]
    public void builder_rejectsBadInput()
    {
        Assert.ThrowsAny<ArgumentException>(() => AtrInfo.CreateBuilder().Add(0, new byte[1]));
        Assert.ThrowsAny<ArgumentException>(() => AtrInfo.CreateBuilder().Add(0x43, null!));
    }

    // ---- The typed data objects ----

    [Fact]
    public void cardServiceData_encoding()
    {
        CardServiceData serviceData = CardServiceData.Of(0x99);
        Assert.Equal(Bytes("430199"), serviceData.GetEncoded());
        Assert.Equal(serviceData, CardServiceData.Parse(serviceData.GetEncoded()));
        Assert.Equal(CardServiceData.AccessService.Rfu, CardServiceData.Of(0x0E).GetAccessService());
        Assert.False(CardServiceData.Of(0x01).HasMf());
        Assert.ThrowsAny<IOException>(() => CardServiceData.Parse(Bytes("4302A4A4")));
        Assert.ThrowsAny<IOException>(() => CardServiceData.Parse(Bytes("4701A4")));
        Assert.ThrowsAny<IOException>(() => CardServiceData.Parse(Bytes("4301A400")));
    }

    [Fact]
    public void cardCapabilities_shortTables_areNotIndicated()
    {
        CardCapabilities oneTable = CardCapabilities.Of(Bytes("FF"));
        Assert.True(oneTable.IsRecordIdentifierSupported());
        Assert.Equal(-1, oneTable.GetDataCodingByte());
        Assert.False(oneTable.IsExtendedLengthSupported());
        Assert.Equal(1, oneTable.GetMaxLogicalChannels());
        CardCapabilities extraByte = CardCapabilities.Parse(Bytes("4704000000FF"));
        Assert.Equal(1, extraByte.GetMaxLogicalChannels());
        Assert.Equal(Bytes("4704000000FF"), extraByte.GetEncoded());
        Assert.Equal(8, CardCapabilities.Of(Bytes("000017")).GetMaxLogicalChannels());
        Assert.ThrowsAny<ArgumentException>(() => CardCapabilities.Of([]));
        Assert.ThrowsAny<IOException>(() => CardCapabilities.Parse(Bytes("4700")));
    }

    [Fact]
    public void extendedLengthInfo_encodingAndParsing()
    {
        Assert.Equal(Bytes("7F6608020203E8020203E8"), ExtendedLengthInfo.Of(1000, 1000).GetEncoded());
        Assert.Equal(Bytes("7F660A02030100050203" + "00FFFF"), ExtendedLengthInfo.Of(65541, 65535).GetEncoded());
        // Unsigned, also without the DER sign byte.
        ExtendedLengthInfo unsigned = ExtendedLengthInfo.Parse(Bytes("7F6608" + "0202FFFF" + "0202FFFF"));
        Assert.Equal(65535, unsigned.GetMaxCommandApduLength());
        Assert.Equal(ExtendedLengthInfo.Of(65535, 65535), unsigned);
        // Further data objects are ignored.
        ExtendedLengthInfo extra = ExtendedLengthInfo.Parse(Bytes("7F660D" + "020203E8" + "020207D0" + "8001AA" + "0200"));
        Assert.Equal(2000, extra.GetMaxResponseApduLength());
    }

    [Theory]
    [InlineData("7F6604020203E8")]
    [InlineData("7F660702020000020103")]
    [InlineData("7F660B020501000000000202" + "03E8")]
    [InlineData("7F6606020002020101")]
    [InlineData("7F660A0204800000000202" + "03E8")]
    [InlineData("47020000")]
    public void extendedLengthInfo_malformed_isRejected(string hex) =>
        Assert.ThrowsAny<IOException>(() => ExtendedLengthInfo.Parse(Bytes(hex)));

    [Fact]
    public void extendedLengthInfo_notPositive_isRejected() =>
        Assert.ThrowsAny<ArgumentException>(() => ExtendedLengthInfo.Of(0, 1000));

    // ---- nMRTD only: the ATRs of the documents read with nMRTD.Cli (README, Tested documents) ----

    [Fact]
    public void realDocuments_italianPassport()
    {
        Atr atr = Atr.Parse(Bytes("3B8F80018091E1319865B0850300EF739441C08D"))!;
        Assert.True(atr.IsPseudoAtr());
        Assert.True(atr.IsTckValid());

        AtrInfo info = AtrInfo.FromHistoricalBytes(atr.GetHistoricalBytes());
        Assert.Equal(0x80, info.GetCategoryIndicator());
        Assert.Equal([0x49, 0x43, 0x46, 0x47], info.GetTags());
        CardCapabilities capabilities = info.GetCardCapabilities()!;
        Assert.True(capabilities.IsCommandChainingSupported());
        Assert.True(capabilities.IsExtendedLengthSupported());
        Assert.False(capabilities.IsExtendedLengthInfoInEfAtrInfo());
        Assert.Equal(1, capabilities.GetMaxLogicalChannels());
    }

    [Fact]
    public void realDocuments_italianIdentityCard()
    {
        Atr atr = Atr.Parse(Bytes("3B8F80018031806549544A3443120FFF8290008A"))!;
        Assert.True(atr.IsPseudoAtr());
        Assert.True(atr.IsTckValid());

        AtrInfo info = AtrInfo.FromHistoricalBytes(atr.GetHistoricalBytes());
        Assert.Equal([0x43, 0x46, 0x41, 0x48], info.GetTags());
        Assert.True(info.GetCardServiceData()!.IsApplicationSelectionByFullDfName());
        Assert.Equal("ITJ4C", System.Text.Encoding.ASCII.GetString(info.GetDataObject(0x46)!));
        Assert.Null(info.GetCardCapabilities());
    }

    // ---- nMRTD only: equality and text of the value classes ----

    [Fact]
    public void equalityAndText()
    {
        AtrInfo fromBytes = AtrInfo.FromHistoricalBytes(Bytes(Jcop4HistoricalBytes));
        Assert.Equal(fromBytes, AtrInfo.FromHistoricalBytes(Bytes(Jcop4HistoricalBytes)));
        Assert.Equal(fromBytes.GetHashCode(), AtrInfo.FromHistoricalBytes(Bytes(Jcop4HistoricalBytes)).GetHashCode());
        Assert.NotEqual(fromBytes, AtrInfo.FromBerTlv(Bytes("4703C82110")));
        Assert.False(fromBytes.Equals((object?)null));
        Assert.Equal("ATRInfo [historical bytes 8073C82110, data objects 4703C82110]", fromBytes.ToString());
        Assert.Equal("ATRInfo [data objects 4703C82110]", AtrInfo.FromBerTlv(Bytes("4703C82110")).ToString());

        Assert.Equal("CardServiceData [E0]", CardServiceData.Of(0xE0).ToString());
        Assert.Equal(CardServiceData.Of(0xE0).GetHashCode(), CardServiceData.Of(0xE0).GetHashCode());
        Assert.False(CardServiceData.Of(0xE0).Equals((object?)null));

        Assert.Equal("CardCapabilities [C82110]", CardCapabilities.Of(Bytes("C82110")).ToString());
        Assert.Equal(CardCapabilities.Of(Bytes("C82110")), CardCapabilities.Of(Bytes("C82110")));
        Assert.Equal(CardCapabilities.Of(Bytes("C82110")).GetHashCode(), CardCapabilities.Of(Bytes("C82110")).GetHashCode());
        Assert.False(CardCapabilities.Of(Bytes("C82110")).Equals((object?)null));

        Assert.Equal("ExtendedLengthInfo [maxCommandAPDULength=1000, maxResponseAPDULength=2000]", ExtendedLengthInfo.Of(1000, 2000).ToString());
        Assert.Equal(ExtendedLengthInfo.Of(1000, 2000).GetHashCode(), ExtendedLengthInfo.Of(1000, 2000).GetHashCode());
        Assert.False(ExtendedLengthInfo.Of(1000, 2000).Equals((object?)null));
    }

    private static byte[] Bytes(string hex) => Convert.FromHexString(hex);
}

using nMRTD.SmartCards;

namespace nMRTD.Tests.Scuba;

/// <summary>
/// Port of the GET DATA tests of SCUBA's <c>net.sf.scuba.smartcards.smartcardio.TerminalCardServiceTest</c> (SCUBA
/// 0.1.1, 064fcf5), on <see cref="ContactlessGetData"/>, which holds the logic of <see cref="PcscCardService"/>'s
/// <see cref="CardService.GetUid"/>, <see cref="CardService.GetIso14443Type"/> and
/// <see cref="CardService.GetHistoricalBytes"/>. ATRs and GET DATA answers as read with an OMNIKEY 5x21.
/// </summary>
public class ContactlessGetDataTest
{
    private static readonly byte[] TypeAPseudoAtr = Convert.FromHexString("3B8580018073C821100E");
    private static readonly byte[] TypeBPseudoAtr = Convert.FromHexString("3B88800100000000808174007C");
    private static readonly byte[] SimContactAtr = Convert.FromHexString("3B9E95801FC78031E073FE211B66D0016D850E00E4");

    [Fact]
    public void testGetData_TypeA()
    {
        var reader = new FakeReader(TypeAPseudoAtr, 0x9000, Convert.FromHexString("047F1E6A991590"), 0x9000);

        Assert.Equal(Convert.FromHexString("047F1E6A991590"), reader.GetData.GetUid());
        Assert.Equal(Iso14443Type.A, reader.GetData.GetIso14443Type());
        Assert.Equal(Convert.FromHexString("8073C82110"), reader.HistoricalBytes());
        Assert.Equal(2, reader.Commands.Count);
        Assert.Equal(ContactlessGetData.GetDataUid, reader.Commands[0]);
        Assert.Equal(ContactlessGetData.GetDataHistoricalBytes, reader.Commands[1]);
    }

    [Fact]
    public void testGetData_TypeB()
    {
        var reader = new FakeReader(TypeBPseudoAtr, 0x9000, Convert.FromHexString("12345678"), 0x6A81);

        Assert.Equal(Convert.FromHexString("12345678"), reader.GetData.GetUid());
        Assert.Equal(Iso14443Type.B, reader.GetData.GetIso14443Type());
        Assert.Null(reader.HistoricalBytes());
    }

    [Fact]
    public void testGetData_ContactCard_NothingSent()
    {
        var reader = new FakeReader(SimContactAtr, 0x6E00, null, 0x6E00);

        Assert.Null(reader.GetData.GetUid());
        Assert.Null(reader.GetData.GetIso14443Type());
        Assert.Equal(Convert.FromHexString("8031E073FE211B66D0016D850E00"), reader.HistoricalBytes());
        Assert.Empty(reader.Commands);
    }

    [Fact]
    public void testGetData_ReaderWithoutGetData()
    {
        var reader = new FakeReader(TypeAPseudoAtr, 0x6300, null, 0x6300);

        Assert.Null(reader.GetData.GetUid());
        Assert.Null(reader.GetData.GetIso14443Type());
        Assert.Null(reader.GetData.GetUid());
        Assert.Single(reader.Commands);
        Assert.Equal(Convert.FromHexString("8073C82110"), reader.HistoricalBytes());
    }

    [Fact]
    public void testGetData_OtherErrorForHistoricalBytes_TypeUnknown()
    {
        var reader = new FakeReader(TypeAPseudoAtr, 0x9000, Convert.FromHexString("08B148D0"), 0x6D00);

        Assert.Equal(Convert.FromHexString("08B148D0"), reader.GetData.GetUid());
        Assert.Null(reader.GetData.GetIso14443Type());
    }

    [Fact]
    public void testGetData_QueriedOncePerSession()
    {
        var reader = new FakeReader(TypeAPseudoAtr, 0x9000, Convert.FromHexString("08B148D0"), 0x9000);
        Assert.Empty(reader.Commands);

        reader.GetData.GetIso14443Type();
        reader.GetData.GetIso14443Type();
        reader.GetData.GetUid();
        reader.HistoricalBytes();
        Assert.Equal(2, reader.Commands.Count);

        byte[] uid = reader.GetData.GetUid()!;
        uid[0] = 0;
        Assert.Equal(Convert.FromHexString("08B148D0"), reader.GetData.GetUid());

        // nMRTD only: a new session asks again.
        reader.GetData.Reset();
        reader.GetData.GetIso14443Type();
        Assert.Equal(4, reader.Commands.Count);
    }

    [Fact]
    public void testGetData_TransmitFailure_Throws()
    {
        var reader = new FakeReader(TypeAPseudoAtr, 0x9000, Convert.FromHexString("08B148D0"), 0x9000) { IsFailing = true };

        Assert.ThrowsAny<CardServiceException>(() => reader.GetData.GetUid());
    }

    /// <summary>
    /// Read with a REINER SCT cyberJack, which reports 6A81 for <c>FF CA 01 00</c> for Type A cards too: an Italian
    /// passport and identity card (cyberJack RFID basis), a Dutch passport and emulated Type A cards with 8 and no
    /// historical bytes (cyberJack wave). SCUBA 0.1.2, 9c87b78 and 7524b10 (JMRTD bug #94).
    /// </summary>
    private static readonly byte[] CyberJackAtrPassportIt = Convert.FromHexString("3B8F80018091E1319865B0850300EF739441C08D");
    private static readonly byte[] CyberJackAtrIdCardIt = Convert.FromHexString("3B8F80018031806549544A3443120FFF8290008A");
    private static readonly byte[] CyberJackAtrPassportNl = Convert.FromHexString("3B85800180738421E0B2");
    private static readonly byte[] CyberJackAtr8HistoricalBytes = Convert.FromHexString("3B88800180738421000000005F");
    private static readonly byte[] CyberJackAtrNoHistoricalBytes = Convert.FromHexString("3B80800101");

    [Fact]
    public void testGetData_FunctionNotSupportedForTypeA_TypeUnknown()
    {
        var reader = new FakeReader(CyberJackAtrPassportIt, 0x9000, Convert.FromHexString("08B148D0"), 0x6A81);
        Assert.Null(reader.GetData.GetIso14443Type());
        // nMRTD only: the card capabilities of the passport remain available.
        Assert.True(AtrInfo.FromHistoricalBytes(reader.HistoricalBytes()).GetCardCapabilities()!.IsExtendedLengthSupported());

        reader = new FakeReader(CyberJackAtrIdCardIt, 0x9000, Convert.FromHexString("08B148D0"), 0x6A81);
        Assert.Null(reader.GetData.GetIso14443Type());
        Assert.Equal(Convert.FromHexString("8031806549544A3443120FFF829000"), reader.HistoricalBytes());

        reader = new FakeReader(CyberJackAtrPassportNl, 0x9000, Convert.FromHexString("087B0570"), 0x6A81);
        Assert.Null(reader.GetData.GetIso14443Type());
        Assert.Equal(Convert.FromHexString("80738421E0"), reader.HistoricalBytes());

        reader = new FakeReader(CyberJackAtrNoHistoricalBytes, 0x9000, Convert.FromHexString("11223344"), 0x6A81);
        Assert.Null(reader.GetData.GetIso14443Type());
        Assert.Empty(reader.HistoricalBytes()!);
    }

    [Fact]
    public void testGetData_FunctionNotSupportedForTypeA_8HistoricalBytes_TakenForTypeB()
    {
        var reader = new FakeReader(CyberJackAtr8HistoricalBytes, 0x9000, Convert.FromHexString("11223344"), 0x6A81);
        Assert.Equal(Iso14443Type.B, reader.GetData.GetIso14443Type());
        Assert.Null(reader.HistoricalBytes());
    }

    /// <summary>nMRTD only: an ATR that is not well-formed is not a contactless card.</summary>
    [Fact]
    public void testGetData_MalformedAtr_NothingSent()
    {
        var reader = new FakeReader(Convert.FromHexString("8073C82110"), 0x9000, Convert.FromHexString("08B148D0"), 0x9000);

        Assert.Null(reader.GetData.GetUid());
        Assert.Empty(reader.Commands);
    }

    /// <summary>A PC/SC reader that answers GET DATA as configured, and records the commands it receives.</summary>
    private sealed class FakeReader
    {
        private readonly byte[] _atr;
        private readonly int _uidSw;
        private readonly byte[]? _uid;
        private readonly int _historicalBytesSw;

        public FakeReader(byte[] atr, int uidSw, byte[]? uid, int historicalBytesSw)
        {
            _atr = atr;
            _uidSw = uidSw;
            _uid = uid;
            _historicalBytesSw = historicalBytesSw;
            GetData = new ContactlessGetData(() => _atr, Transmit);
        }

        public ContactlessGetData GetData { get; }

        public List<byte[]> Commands { get; } = [];

        public bool IsFailing { get; set; }

        /// <summary>What <see cref="PcscCardService.GetHistoricalBytes"/> returns.</summary>
        public byte[]? HistoricalBytes() =>
            GetData.GetIso14443Type() == Iso14443Type.B ? null : Atr.Parse(_atr)?.GetHistoricalBytes();

        private byte[] Transmit(byte[] command)
        {
            if (IsFailing)
            {
                throw new CardServiceException("card gone");
            }
            Commands.Add(command);
            if (command[0] == 0xFF && command[1] == 0xCA && command[2] == 0x00)
            {
                return Response(_uidSw, _uid);
            }
            if (command[0] == 0xFF && command[1] == 0xCA && command[2] == 0x01)
            {
                return Response(_historicalBytesSw, Convert.FromHexString("8073C82110"));
            }
            return [0x90, 0x00];
        }

        private static byte[] Response(int sw, byte[]? data) =>
            sw == 0x9000 ? [.. data!, 0x90, 0x00] : [(byte)(sw >> 8), (byte)sw];
    }
}

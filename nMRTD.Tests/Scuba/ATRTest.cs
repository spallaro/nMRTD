using nMRTD.SmartCards;

namespace nMRTD.Tests.Scuba;

/// <summary>
/// Port of SCUBA's <c>net.sf.scuba.smartcards.ATRTest</c> (SCUBA 0.1.1, 74650ba), and of the invariants of its
/// <c>ATRFuzzTest</c> on the fuzzer's seed inputs.
/// </summary>
public class ATRTest
{
    /// <summary>JCOP4 test card on a contactless PC/SC reader: Type A pseudo-ATR.</summary>
    private const string Jcop4PseudoAtr = "3B85800180 73C821100E";

    /// <summary>GSM SIM, contact: TA1, TD1 (T=0), TD2 (T=15), TA3 (global), 14 historical bytes, TCK.</summary>
    private const string SimAtr = "3B9E95801FC78031E073FE211B66D0016D850E00E4";

    /// <summary>PN7150 and PN7160 emulating a Type B card: application data, protocol info, MBLI 0.</summary>
    private const string Pn7150TypeBPseudoAtr = "3B8880010000000080817400 7C";
    private const string Pn7160TypeBPseudoAtr = "3B8880010000000080814400 4C";

    /// <summary>ACS tikitag reader (072F:90CC): the reader's own ATR, T=0 only, no TCK.</summary>
    private const string TikitagReaderAtr = "3BBE9600004103000000000000000000029000";

    [Fact]
    public void parse_nullOrEmpty_isNull()
    {
        Assert.Null(Atr.Parse(null));
        Assert.Null(Atr.Parse([]));
    }

    [Fact]
    public void parse_typeAPseudoATR()
    {
        Atr atr = Atr.Parse(Bytes(Jcop4PseudoAtr))!;
        Assert.Equal(Bytes("8073C82110"), atr.GetHistoricalBytes());
        Assert.Equal([0, 1], atr.GetProtocols());
        Assert.True(atr.IsTckValid());
        Assert.True(atr.IsPseudoAtr());
        Assert.Equal(Bytes(Jcop4PseudoAtr), atr.GetBytes());
    }

    [Fact]
    public void parse_globalInterfaceBytes_t15IsNotAProtocolButRequiresTCK()
    {
        Atr atr = Atr.Parse(Bytes(SimAtr))!;
        Assert.Equal([0], atr.GetProtocols());
        Assert.True(atr.IsTckValid());
        Assert.Equal(Bytes("8031E073FE211B66D0016D850E00"), atr.GetHistoricalBytes());
        Assert.False(atr.IsPseudoAtr());
    }

    [Fact]
    public void parse_simATRWithoutTCK_isTruncated() =>
        Assert.ThrowsAny<IOException>(() => Atr.Parse(Bytes(SimAtr[..^2])));

    [Fact]
    public void parse_typeBPseudoATRs()
    {
        Atr pn7150 = Atr.Parse(Bytes(Pn7150TypeBPseudoAtr))!;
        Assert.True(pn7150.IsPseudoAtr());
        Assert.True(pn7150.IsTckValid());
        Assert.Equal(Bytes("0000000080817400"), pn7150.GetHistoricalBytes());
        Atr pn7160 = Atr.Parse(Bytes(Pn7160TypeBPseudoAtr))!;
        Assert.True(pn7160.IsPseudoAtr());
        Assert.True(pn7160.IsTckValid());
    }

    [Fact]
    public void parse_onlyT0_noTCK()
    {
        Atr atr = Atr.Parse(Bytes(TikitagReaderAtr))!;
        Assert.Equal([0], atr.GetProtocols());
        Assert.True(atr.IsTckValid());
        Assert.Equal(14, atr.GetHistoricalBytes().Length);
        Assert.Equal(0x41, atr.GetHistoricalBytes()[0]);
        Assert.False(atr.IsPseudoAtr());

        Atr minimal = Atr.Parse(Bytes("3B021450"))!;
        Assert.Equal(Bytes("1450"), minimal.GetHistoricalBytes());
        Assert.Equal([0], minimal.GetProtocols());
    }

    [Fact]
    public void parse_noHistoricalBytes()
    {
        Atr atr = Atr.Parse(Bytes("3B80800101"))!;
        Assert.Empty(atr.GetHistoricalBytes());
        Assert.True(atr.IsPseudoAtr());
        Assert.True(atr.IsTckValid());
    }

    [Fact]
    public void parse_inverseConvention_isAccepted()
    {
        Atr atr = Atr.Parse(Bytes("3F00"))!;
        Assert.Equal([0], atr.GetProtocols());
        Assert.False(atr.IsPseudoAtr());
    }

    [Fact]
    public void parse_wrongTCK_isReportedNotRejected()
    {
        byte[] bytes = Bytes(Jcop4PseudoAtr);
        bytes[^1] ^= 0x01;
        Atr atr = Atr.Parse(bytes)!;
        Assert.False(atr.IsTckValid());
        Assert.Equal(Bytes("8073C82110"), atr.GetHistoricalBytes());
    }

    [Fact]
    public void parse_threeLevelTDChain()
    {
        // TD1: T=0, TD2 follows; TD2: T=1, TD3 follows; TD3: T=15, TA4 follows; then 2 historical bytes, TCK.
        Atr atr = Atr.Parse(WithTck("3B82" + "80" + "81" + "1F" + "C3" + "AABB"))!;
        Assert.Equal([0, 1], atr.GetProtocols());
        Assert.Equal(Bytes("AABB"), atr.GetHistoricalBytes());
        Assert.True(atr.IsTckValid());
    }

    [Fact]
    public void parse_duplicateProtocols_areReportedOnce()
    {
        // TD1: T=1, TD2 follows; TD2: T=1 again.
        Atr atr = Atr.Parse(WithTck("3B80" + "81" + "01"))!;
        Assert.Equal([1], atr.GetProtocols());
    }

    /// <summary>What Android returns from getATR() for this card: the historical bytes only.</summary>
    [Fact]
    public void parse_rawHistoricalBytes_areRejected() =>
        Assert.ThrowsAny<IOException>(() => Atr.Parse(Bytes("8073C82110")));

    [Theory]
    [InlineData("3B")]
    [InlineData("3B858001 8073C82110")] // JCOP4 pseudo-ATR without TCK
    [InlineData("3B858001 8073C821")] // and with a historical byte missing
    [InlineData("3B9011")] // T0 announces TA1 and TD1, only TA1 present
    public void parse_truncated_isRejected(string hex) =>
        Assert.ThrowsAny<IOException>(() => Atr.Parse(Bytes(hex)));

    [Theory]
    [InlineData(Jcop4PseudoAtr + "00")]
    [InlineData(TikitagReaderAtr + "00")]
    public void parse_bytesAfterTheEnd_areRejected(string hex) =>
        Assert.ThrowsAny<IOException>(() => Atr.Parse(Bytes(hex)));

    [Fact]
    public void parse_maximumLength()
    {
        // TA, TB, TC and TD at levels 1 to 3, TA, TB, TC at level 4, 15 historical bytes, TCK: 33 bytes.
        const string interfaceBytes = "111213F1" + "212223F1" + "31323371" + "414243";
        const string historicalBytes = "000102030405060708090A0B0C0D0E";
        byte[] maximum = WithTck("3BFF" + interfaceBytes + historicalBytes);
        Assert.Equal(33, maximum.Length);
        Atr atr = Atr.Parse(maximum)!;
        Assert.Equal(Bytes(historicalBytes), atr.GetHistoricalBytes());
        Assert.Equal([1], atr.GetProtocols());

        byte[] tooLong = WithTck("3BFF" + "111213F1" + "212223F1" + "313233F1" + "414243" + "71" + "515253" + historicalBytes);
        Assert.ThrowsAny<IOException>(() => Atr.Parse(tooLong));
    }

    [Fact]
    public void pseudoATR_matchesWhatReadersBuild()
    {
        Assert.Equal(Bytes(Jcop4PseudoAtr), Atr.PseudoAtr(Bytes("8073C82110")).GetBytes());
        Assert.Equal(Bytes("3B80800101"), Atr.PseudoAtr([]).GetBytes());
        Atr fifteen = Atr.PseudoAtr(Bytes("000102030405060708090A0B0C0D0E"));
        Assert.Equal(Atr.Parse(fifteen.GetBytes()), fifteen);
        Assert.True(fifteen.IsPseudoAtr());
        Assert.Equal([0, 1], fifteen.GetProtocols());
    }

    [Fact]
    public void pseudoATR_tooManyHistoricalBytes_isRejected()
    {
        Assert.ThrowsAny<ArgumentException>(() => Atr.PseudoAtr(new byte[16]));
        Assert.ThrowsAny<ArgumentException>(() => Atr.PseudoAtr(null!));
    }

    [Fact]
    public void pseudoATRTypeB_matchesWhatReadersBuild()
    {
        Atr pn7150 = Atr.PseudoAtrTypeB(Bytes("00000000"), Bytes("808174"), 0);
        Assert.Equal(Bytes(Pn7150TypeBPseudoAtr), pn7150.GetBytes());
        Atr pn7160 = Atr.PseudoAtrTypeB(Bytes("00000000"), Bytes("808144"), 0);
        Assert.Equal(Bytes(Pn7160TypeBPseudoAtr), pn7160.GetBytes());
        Atr withMbli = Atr.PseudoAtrTypeB(Bytes("11223344"), Bytes("556677"), 15);
        Assert.Equal(Bytes("11223344556677F0"), withMbli.GetHistoricalBytes());
        Assert.Equal(Atr.Parse(withMbli.GetBytes()), withMbli);
    }

    [Fact]
    public void pseudoATRTypeB_wrongArguments_areRejected()
    {
        Assert.ThrowsAny<ArgumentException>(() => Atr.PseudoAtrTypeB(new byte[3], new byte[3], 0));
        Assert.ThrowsAny<ArgumentException>(() => Atr.PseudoAtrTypeB(new byte[4], new byte[4], 0));
        Assert.ThrowsAny<ArgumentException>(() => Atr.PseudoAtrTypeB(null!, new byte[3], 0));
        Assert.ThrowsAny<ArgumentException>(() => Atr.PseudoAtrTypeB(new byte[4], null!, 0));
        Assert.ThrowsAny<ArgumentException>(() => Atr.PseudoAtrTypeB(new byte[4], new byte[3], 16));
        Assert.ThrowsAny<ArgumentException>(() => Atr.PseudoAtrTypeB(new byte[4], new byte[3], -1));
    }

    [Fact]
    public void equalsAndHashCode_useTheBytes()
    {
        Atr a = Atr.Parse(Bytes(Jcop4PseudoAtr))!;
        Atr b = Atr.PseudoAtr(Bytes("8073C82110"));
        Assert.Equal(a, b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());
        Assert.NotEqual(a, Atr.Parse(Bytes(SimAtr)));
        Assert.False(a.Equals((object?)null));
        Assert.Equal("ATR [3B8580018073C821100E]", a.ToString());
    }

    [Fact]
    public void arrays_areCopied()
    {
        byte[] input = Bytes(Jcop4PseudoAtr);
        Atr atr = Atr.Parse(input)!;
        input[4] = 0x00;
        atr.GetBytes()[4] = 0x00;
        atr.GetHistoricalBytes()[0] = 0x00;
        atr.GetProtocols()[0] = 7;
        Assert.Equal(Bytes(Jcop4PseudoAtr), atr.GetBytes());
        Assert.Equal(Bytes("8073C82110"), atr.GetHistoricalBytes());
        Assert.Equal([0, 1], atr.GetProtocols());
    }

    /// <summary>
    /// The invariants of SCUBA's <c>ATRFuzzTest</c> on its seed inputs: a malformed ATR is an <see cref="IOException"/>;
    /// a parsed one encodes to the input, has at most 15 historical bytes and distinct ascending protocols without
    /// T=15, and a pseudo-ATR with a valid TCK equals the pseudo-ATR built from its historical bytes.
    /// </summary>
    [Theory]
    [InlineData("3B8580018073C821100E")] // jcop4-pseudo-atr
    [InlineData("8073C82110")] // raw-historical-bytes
    [InlineData("3B9E95801FC78031E073FE211B66D0016D850E00E4")] // sim-contact-atr
    [InlineData("3B021450")] // t0-only
    [InlineData("3BBE9600004103000000000000000000029000")] // tikitag-reader-atr
    [InlineData("3B88800100000000808174007C")] // typeb-pseudo-atr
    public void fuzzSeeds_keepTheInvariants(string hex)
    {
        byte[] data = Bytes(hex);
        Atr? atr;
        try
        {
            atr = Atr.Parse(data);
        }
        catch (IOException)
        {
            return;
        }
        Assert.NotNull(atr);
        Assert.Equal(data, atr.GetBytes());
        byte[] historicalBytes = atr.GetHistoricalBytes();
        Assert.True(historicalBytes.Length <= 15);
        int[] protocols = atr.GetProtocols();
        Assert.NotEmpty(protocols);
        for (int i = 0; i < protocols.Length; i++)
        {
            Assert.InRange(protocols[i], 0, 14);
            Assert.True(i == 0 || protocols[i - 1] < protocols[i]);
        }
        if (atr.IsPseudoAtr() && atr.IsTckValid())
        {
            Assert.Equal(Atr.PseudoAtr(historicalBytes), atr);
        }
    }

    private static byte[] Bytes(string hex) => Convert.FromHexString(hex.Replace(" ", ""));

    /// <summary>Appends the TCK: the exclusive-or of all bytes after TS.</summary>
    private static byte[] WithTck(string hex)
    {
        byte[] bytes = Bytes(hex);
        int tck = 0;
        for (int i = 1; i < bytes.Length; i++)
        {
            tck ^= bytes[i];
        }
        return [.. bytes, (byte)tck];
    }
}

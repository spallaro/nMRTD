using nMRTD.Lds;
using nMRTD.Lds.Icao;

namespace nMRTD.Tests.Jmrtd.Lds.Icao;

/// <summary>Port of JMRTD's <c>org.jmrtd.lds.icao.DG13FileTest</c> (JMRTD 0.8.11, be9b4459).</summary>
public class DG13FileTest
{
    /// <summary>Issuer-defined content, here some TLV, followed by a byte that isn't.</summary>
    private const string Value = "5F0103414243" + "A003020101" + "FF";

    private const string File = "6D0C" + Value;

    [Fact]
    public void read_keepsTheValue()
    {
        var file = new DG13File(new MemoryStream(Convert.FromHexString(File)));

        Assert.Equal(Convert.FromHexString(Value), file.GetValue());
        Assert.Equal(File, Convert.ToHexString(file.GetEncoded()!));
    }

    [Fact]
    public void construct_encodes()
    {
        var file = new DG13File(Convert.FromHexString(Value));

        Assert.Equal(File, Convert.ToHexString(file.GetEncoded()!));
        Assert.Equal(12, file.GetLength());
    }

    [Fact]
    public void emptyValue()
    {
        var file = new DG13File(new MemoryStream(Convert.FromHexString("6D00")));

        Assert.Empty(file.GetValue());
        Assert.Equal(new DG13File([]), file);
        Assert.Equal(new DG13File([]).GetHashCode(), file.GetHashCode());
    }

    [Fact]
    public void getValue_returnsACopy()
    {
        var file = new DG13File(Convert.FromHexString(Value));
        file.GetValue()[0] = 0;

        Assert.Equal(Convert.FromHexString(Value), file.GetValue());
    }

    [Fact]
    public void truncated_thrown() =>
        Assert.ThrowsAny<Exception>(() => new DG13File(new MemoryStream(Convert.FromHexString("6D0C5F01"))));

    [Fact]
    public void nullValue_thrown() =>
        Assert.Throws<ArgumentException>(() => new DG13File((byte[])null!));

    [Fact]
    public void toStringAndEquals()
    {
        var file = new DG13File(Convert.FromHexString(Value));

        Assert.Equal("DG13File [12 bytes]", file.ToString());
        Assert.NotEqual(new DG13File([0x01]), file);
        Assert.False(file.Equals(null));
        Assert.True(file.Equals(file));
    }

    [Fact]
    public void ldsFileUtil() =>
        Assert.Equal(new DG13File(Convert.FromHexString(Value)),
            LDSFileUtil.GetLDSFile(PassportService.EF_DG13, new MemoryStream(Convert.FromHexString(File))));
}

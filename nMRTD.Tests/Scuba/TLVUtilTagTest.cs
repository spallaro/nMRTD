using nMRTD.SmartCards;

namespace nMRTD.Tests.Scuba;

/// <summary>Port of SCUBA's <c>net.sf.scuba.tlv.TLVUtilTagTest</c> (SCUBA 0.1.2, 4e1409c): <see cref="TlvUtil.GetTag"/>,
/// <see cref="TlvUtil.GetTagNumber"/> and <see cref="TlvUtil.GetTagClass"/>.</summary>
public class TLVUtilTagTest
{
    [Fact]
    public void getTag_lowTagNumbers()
    {
        Assert.Equal(0x02, TlvUtil.GetTag(TlvUtil.UniversalClass, false, 2));
        Assert.Equal(0x30, TlvUtil.GetTag(TlvUtil.UniversalClass, true, 16));
        Assert.Equal(0x4F, TlvUtil.GetTag(TlvUtil.ApplicationClass, false, 15));
        Assert.Equal(0x61, TlvUtil.GetTag(TlvUtil.ApplicationClass, true, 1));
        Assert.Equal(0x87, TlvUtil.GetTag(TlvUtil.ContextSpecificClass, false, 7));
        Assert.Equal(0xA1, TlvUtil.GetTag(TlvUtil.ContextSpecificClass, true, 1));
        Assert.Equal(0xBE, TlvUtil.GetTag(TlvUtil.ContextSpecificClass, true, 30));
        Assert.Equal(0xC0, TlvUtil.GetTag(TlvUtil.PrivateClass, false, 0));
    }

    [Fact]
    public void getTag_boundaries()
    {
        Assert.Equal(0xBF1F, TlvUtil.GetTag(TlvUtil.ContextSpecificClass, true, 31));
        Assert.Equal(0x5F50, TlvUtil.GetTag(TlvUtil.ApplicationClass, false, 0x50));
        Assert.Equal(0x7F66, TlvUtil.GetTag(TlvUtil.ApplicationClass, true, 0x66));
        // EMV's 9F12 uses the long form for tag number 18; ISO/IEC 8825-1 uses it only from 31, so this gives 92.
        Assert.Equal(0x92, TlvUtil.GetTag(TlvUtil.ContextSpecificClass, false, 0x12));
        Assert.Equal(0x12, TlvUtil.GetTagNumber(0x9F12));
        Assert.Equal(0xBF7F, TlvUtil.GetTag(TlvUtil.ContextSpecificClass, true, 127));
        Assert.Equal(0xBF8100, TlvUtil.GetTag(TlvUtil.ContextSpecificClass, true, 128));
        Assert.Equal(0xBF817F, TlvUtil.GetTag(TlvUtil.ContextSpecificClass, true, 255));
        Assert.Equal(0xBFFF7F, TlvUtil.GetTag(TlvUtil.ContextSpecificClass, true, 16383));
        Assert.Equal(unchecked((int)0xBF818000), TlvUtil.GetTag(TlvUtil.ContextSpecificClass, true, 16384));
        Assert.Equal(unchecked((int)0xFFFFFF7F), TlvUtil.GetTag(TlvUtil.PrivateClass, true, (1 << 21) - 1));
    }

    [Theory]
    [InlineData(-1, false, 1)]
    [InlineData(4, false, 1)]
    [InlineData(TlvUtil.UniversalClass, false, -1)]
    [InlineData(TlvUtil.UniversalClass, false, 1 << 21)]
    [InlineData(TlvUtil.UniversalClass, false, 0)]
    public void getTag_invalid(int tagClass, bool isConstructed, int tagNumber) =>
        Assert.ThrowsAny<ArgumentException>(() => TlvUtil.GetTag(tagClass, isConstructed, tagNumber));

    [Fact]
    public void getTagNumberAndClass_inverseOfGetTag()
    {
        int[] numbers = [0, 1, 30, 31, 127, 128, 255, 16383, 16384, (1 << 21) - 1];
        for (int tagClass = TlvUtil.UniversalClass; tagClass <= TlvUtil.PrivateClass; tagClass++)
        {
            foreach (bool isConstructed in new[] { false, true })
            {
                foreach (int number in numbers)
                {
                    if (tagClass == TlvUtil.UniversalClass && !isConstructed && number == 0)
                    {
                        continue;
                    }
                    int tag = TlvUtil.GetTag(tagClass, isConstructed, number);
                    Assert.Equal(number, TlvUtil.GetTagNumber(tag));
                    Assert.Equal(tagClass, TlvUtil.GetTagClass(tag));
                    Assert.Equal(!isConstructed, TlvUtil.IsPrimitive(tag));
                }
            }
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(0x1F)]
    [InlineData(0x4F01)]
    [InlineData(0x5F81)]
    [InlineData(0x5F0181)]
    public void getTagNumber_malformed(int tag) =>
        Assert.ThrowsAny<ArgumentException>(() => TlvUtil.GetTagNumber(tag));
}

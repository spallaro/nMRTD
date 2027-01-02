using nMRTD.Lds.Iso39794;
using Org.BouncyCastle.Asn1;

namespace nMRTD.Tests.Jmrtd.Lds.Iso39794;

/// <summary>Port of JMRTD's <c>org.jmrtd.lds.iso39794.OptionalValuesTest</c>: optional numbers that are not present are
/// -1, and stay absent when encoding again.</summary>
public class OptionalValuesTest
{
    [Fact]
    public void testRiskLevel()
    {
        PADDataBlock absent = new PADDataBlock(DerSequence.Empty);
        Assert.Equal(-1, absent.GetRiskLevel());
        AssertEncoded(DerSequence.Empty, absent);

        foreach (int riskLevel in new[] { 0, 100 })
        {
            DerSequence asn1Object = CreateSequence(5, riskLevel);
            PADDataBlock present = new PADDataBlock(asn1Object);
            Assert.Equal(riskLevel, present.GetRiskLevel());
            AssertEncoded(asn1Object, present);
        }
    }

    [Fact]
    public void testSubjectHeight()
    {
        FaceImageIdentityMetadataBlock absent = new FaceImageIdentityMetadataBlock(DerSequence.Empty);
        Assert.Equal(-1, absent.GetSubjectHeight());
        AssertEncoded(DerSequence.Empty, absent);

        DerSequence asn1Object = CreateSequence(3, 180);
        FaceImageIdentityMetadataBlock present = new FaceImageIdentityMetadataBlock(asn1Object);
        Assert.Equal(180, present.GetSubjectHeight());
        AssertEncoded(asn1Object, present);
    }

    [Fact]
    public void testIrisLocalisation()
    {
        IrisImageLocalisationBlock absent = new IrisImageLocalisationBlock(DerSequence.Empty);
        Assert.Equal(new[] { -1, -1, -1, -1, -1, -1 }, GetValues(absent));
        AssertEncoded(DerSequence.Empty, absent);

        for (int tag = 0; tag < 6; tag++)
        {
            int[] expected = { -1, -1, -1, -1, -1, -1 };
            expected[tag] = 300;
            DerSequence asn1Object = CreateSequence(tag, 300);
            IrisImageLocalisationBlock block = new IrisImageLocalisationBlock(asn1Object);
            Assert.Equal(expected, GetValues(block));
            AssertEncoded(asn1Object, block);
        }
    }

    private static int[] GetValues(IrisImageLocalisationBlock block) => new[]
    {
        block.GetIrisCenterXSmallest(), block.GetIrisCenterXLargest(),
        block.GetIrisCenterYSmallest(), block.GetIrisCenterYLargest(),
        block.GetIrisDiameterSmallest(), block.GetIrisDiameterLargest(),
    };

    private static DerSequence CreateSequence(int tag, int value) =>
        new DerSequence(new DerTaggedObject(false, tag, ASN1Util.EncodeInt(value)));

    private static void AssertEncoded(Asn1Encodable expected, Block block) =>
        Assert.Equal(expected.ToAsn1Object().GetEncoded("DER"), block.GetAsn1Object().ToAsn1Object().GetEncoded("DER"));
}

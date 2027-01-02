using nMRTD.Lds.Icao;
using nMRTD.Lds.Iso39794;
using nMRTD.Tests.Helpers;
using Org.BouncyCastle.Asn1;

namespace nMRTD.Tests.Jmrtd.Lds.Iso39794;

/// <summary>Port of JMRTD's <c>org.jmrtd.lds.iso39794.UnknownImageDataFormatTest</c>: images with an unknown image data
/// format code can be encoded again, with the same code.</summary>
public class UnknownImageDataFormatTest
{
    [Fact]
    public void testFace()
    {
        FaceImageInformation2DBlock original = ReadFace().GetImageRepresentation2DBlock()!.GetImageInformation2DBlock()!;
        Assert.NotNull(original.GetImageDataFormatCode());
        TestUnknownFormat(original, 0, asn1Object => new FaceImageInformation2DBlock(asn1Object),
            block => block.GetImageDataFormatCode());
    }

    [Fact]
    public void testFinger()
    {
        using Stream stream = Fixtures.GetInputStream("/lds/dg3/iso39794/sample-39794-4-ed-1-v1.der");
        FingerImageRepresentationBlock original = new FingerImageDataBlock(stream).GetRepresentationBlocks()[0];
        Assert.NotNull(original.GetImageDataFormat());
        TestUnknownFormat(original, 2, asn1Object => new FingerImageRepresentationBlock(asn1Object),
            block => block.GetImageDataFormat());
    }

    [Fact]
    public void testIris()
    {
        using Stream stream = Fixtures.GetInputStream("/lds/dg4/iso39794/sample-39794-6-ed-1-v1.der");
        IrisImageRepresentationBlock original = new IrisImageDataBlock(stream).GetRepresentationBlocks()[0];
        Assert.NotNull(original.GetImageDataFormat());
        TestUnknownFormat(original, 3, asn1Object => new IrisImageRepresentationBlock(asn1Object),
            block => block.GetImageDataFormat());
    }

    /// <summary>Not in JMRTD: the MIME type of a facial image threw an exception here, and the ICAO profile, which does
    /// not permit the format, still refuses to encode it.</summary>
    [Fact]
    public void testFaceMimeTypeAndIcaoProfile()
    {
        FaceImageRepresentationBlock original = ReadFace();
        FaceImageRepresentation2DBlock image = original.GetImageRepresentation2DBlock()!;
        FaceImageInformation2DBlock unknown = new FaceImageInformation2DBlock(
            ReplaceCode(image.GetImageInformation2DBlock()!.GetAsn1Object(), 0, 99));
        using MemoryStream imageBytes = new MemoryStream();
        image.GetRepresentationData2DInputStream().CopyTo(imageBytes);
        FaceImageRepresentationBlock representation = new FaceImageRepresentationBlock(original.GetRepresentationId(),
            new FaceImageRepresentation2DBlock(imageBytes.ToArray(), unknown, image.GetCaptureDevice2DBlock()),
            original.GetCaptureDateTimeBlock(), original.GetQualityBlocks(), null, original.GetSessionId(),
            original.GetDerivedFrom(), original.GetCaptureDeviceBlock(), original.GetIdentityMetadataBlock(),
            original.GetLandmarkBlocks());

        Assert.Equal("image/raw", representation.GetMimeType());
        FaceImageDataBlock dataBlock = new FaceImageDataBlock(new VersionBlock(3, 2019),
            new List<FaceImageRepresentationBlock> { representation }, null);
        ArgumentException e = Assert.Throws<ArgumentException>(
            () => dataBlock.GetAsn1Object(ISO39794EncodingProfile.Icao39794_5EmrtdV1));
        Assert.Contains("Image format is not permitted", e.Message);
    }

    private static FaceImageRepresentationBlock ReadFace()
    {
        using Stream stream = Fixtures.GetInputStream("/lds/dg2/dg2_silver_all_fields.bin");
        return ((FaceImageDataBlock)new DG2File(stream).GetSubRecords()[0]).GetRepresentationBlocks()[0];
    }

    private static void TestUnknownFormat<T>(T original, int formatTag, Func<Asn1Encodable, T> decoder,
        Func<T, object?> formatGetter)
        where T : Block
    {
        /* Decoding and encoding without changes gives the same format. */
        T unchanged = decoder(original.GetAsn1Object());
        Assert.Equal(original, unchanged);
        Assert.Equal(formatGetter(original), formatGetter(unchanged));

        Asn1Encodable asn1Object = ReplaceCode(original.GetAsn1Object(), formatTag, 99);
        T decoded = decoder(asn1Object);
        Assert.Null(formatGetter(decoded));
        Assert.Equal(GetEncoded(asn1Object), GetEncoded(decoded.GetAsn1Object()));
        Assert.Contains("unknown code 99", decoded.ToString());

        T decodedAgain = decoder(decoded.GetAsn1Object());
        Assert.Equal(decoded, decodedAgain);
        Assert.Equal(decoded.GetHashCode(), decodedAgain.GetHashCode());
        Assert.NotEqual(original, decoded);
        Assert.NotEqual(decoded, decoder(ReplaceCode(original.GetAsn1Object(), formatTag, 98)));
    }

    private static DerSequence ReplaceCode(Asn1Encodable asn1Object, int tag, int code)
    {
        Asn1Encodable[] elements = Asn1Sequence.GetInstance(asn1Object).ToArray();
        int index = Array.FindIndex(elements, element => Asn1TaggedObject.GetInstance(element).TagNo == tag);
        elements[index] = new DerTaggedObject(false, tag, ISO39794Util.EncodeCodeAsChoiceExtensionBlockFallback(code));
        return new DerSequence(elements);
    }

    private static byte[] GetEncoded(Asn1Encodable asn1Object) => asn1Object.ToAsn1Object().GetEncoded("DER");
}

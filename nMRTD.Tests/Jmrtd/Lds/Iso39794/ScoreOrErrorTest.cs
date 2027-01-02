using System.Text;
using nMRTD.Cbeff;
using nMRTD.Lds;
using nMRTD.Lds.Icao;
using nMRTD.Lds.Iso19794;
using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;
using nMRTD.Tests.Jmrtd.Lds.Icao;
using nMRTD.Lds.Iso39794;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;

namespace nMRTD.Tests.Jmrtd.Lds.Iso39794;

/// <summary>Port of JMRTD's <c>org.jmrtd.lds.iso39794.ScoreOrErrorTest</c>.</summary>
/// <remarks>ADAPTATION: Java's <c>getASN1Object(true)</c> (extension block fallback) is the ICAO 39794-5 eMRTD profile here.</remarks>
public class ScoreOrErrorTest
{

    [Fact]
    public void testScore()
    {
        ScoreOrError scoreOrError = new ScoreOrError(99);

        Assert.True(scoreOrError.IsScore());
        Assert.False(scoreOrError.IsError());
        Assert.Equal(99, scoreOrError.GetScore());
        Assert.Null(scoreOrError.GetErrorCode());
        Assert.Equal(scoreOrError, new ScoreOrError(scoreOrError.GetAsn1Object()));
    }

    [Fact]
    public void testFailureToAssessUsingBaseEncoding()
    {
        ScoreOrError scoreOrError = new ScoreOrError(ScoreOrError.ScoringErrorCode.FailureToAssess);

        Assert.False(scoreOrError.IsScore());
        Assert.True(scoreOrError.IsError());
        Assert.Null(scoreOrError.GetScore());
        Assert.Equal(ScoreOrError.ScoringErrorCode.FailureToAssess, scoreOrError.GetErrorCode());
        Assert.Equal(scoreOrError, new ScoreOrError(scoreOrError.GetAsn1Object()));
    }

    [Fact]
    public void testFailureToAssessUsingExtensionFallbackEncoding()
    {
        ScoreOrError scoreOrError = new ScoreOrError(ScoreOrError.ScoringErrorCode.FailureToAssess);

        Assert.Equal(scoreOrError, new ScoreOrError(scoreOrError.GetAsn1Object(ISO39794EncodingProfile.Icao39794_5EmrtdV1)));
        Assert.False(Enumerable.SequenceEqual(scoreOrError.GetAsn1Object().ToAsn1Object().GetEncoded(),
                scoreOrError.GetAsn1Object(ISO39794EncodingProfile.Icao39794_5EmrtdV1).ToAsn1Object().GetEncoded()));
    }

    /// <summary>An error code from a later version of the standard.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void testUnknownErrorCode(bool useExtensionBlock)
    {
        Asn1Encodable asn1Object = CreateUnknownError(99, useExtensionBlock);
        ScoreOrError scoreOrError = new ScoreOrError(asn1Object);

        Assert.False(scoreOrError.IsScore());
        Assert.True(scoreOrError.IsError());
        Assert.Null(scoreOrError.GetScore());
        Assert.Null(scoreOrError.GetErrorCode());
        Assert.Contains("99", scoreOrError.ToString());
        Assert.Equal(GetEncoded(asn1Object), GetEncoded(scoreOrError.GetAsn1Object(useExtensionBlock)));
        ScoreOrError decodedAgain = new ScoreOrError(scoreOrError.GetAsn1Object(useExtensionBlock));
        Assert.Equal(scoreOrError, decodedAgain);
        Assert.Equal(scoreOrError.GetHashCode(), decodedAgain.GetHashCode());
        Assert.NotEqual(scoreOrError, new ScoreOrError(CreateUnknownError(98, useExtensionBlock)));
        Assert.NotEqual(scoreOrError, new ScoreOrError(ScoreOrError.ScoringErrorCode.FailureToAssess));
    }

    /// <summary>Unknown error codes in the quality and PAD scores don't make the facial image unreadable.</summary>
    [Theory]
    [InlineData(ISO39794EncodingProfile.Base)]
    [InlineData(ISO39794EncodingProfile.Icao39794_5EmrtdV1)]
    public void testUnknownErrorCodeInFaceImage(ISO39794EncodingProfile profile)
    {
        using Stream stream = Fixtures.GetInputStream("/lds/dg2/dg2_silver_all_fields.bin");
        FaceImageDataBlock silver = (FaceImageDataBlock)new DG2File(stream).GetSubRecords()[0];
        FaceImageRepresentationBlock original = silver.GetRepresentationBlocks()[0];
        byte[] imageBytes = ReadBytes(original.GetImageInputStream()!);
        Assert.NotEmpty(imageBytes);

        ScoreOrError unknownError = new ScoreOrError(CreateUnknownError(99, false));
        PADDataBlock padDataBlock = new PADDataBlock(null,
                new List<PADScoreBlock> { new PADScoreBlock(new RegistryIdBlock(1, 1), unknownError) },
                null, null, null, 1, null, null, null, null);
        FaceImageDataBlock dataBlock = new FaceImageDataBlock(silver.GetVersionBlock(),
                new List<FaceImageRepresentationBlock> { new FaceImageRepresentationBlock(original.GetRepresentationId(),
                        original.GetImageRepresentation2DBlock(), original.GetCaptureDateTimeBlock(),
                        new List<QualityBlock> { new QualityBlock(new RegistryIdBlock(1, 1), unknownError) },
                        new List<PADDataBlock> { padDataBlock }, original.GetSessionId(), original.GetDerivedFrom(),
                        original.GetCaptureDeviceBlock(), original.GetIdentityMetadataBlock(), original.GetLandmarkBlocks()) },
                null);

        byte[] encoded = GetEncoded(dataBlock.GetAsn1Object(profile));
        FaceImageDataBlock decoded = new FaceImageDataBlock(null, Asn1Object.FromByteArray(encoded));
        FaceImageRepresentationBlock representationBlock = decoded.GetRepresentationBlocks()[0];

        Assert.Equal(imageBytes, ReadBytes(representationBlock.GetImageInputStream()!));
        Assert.Equal(-1, representationBlock.GetQualityBlocks()![0].GetScore());
        Assert.Equal(unknownError, representationBlock.GetQualityBlocks()![0].GetScoreOrError());
        PADScoreBlock padScoreBlock = representationBlock.GetPadDataBlocks()![0].GetPadScoreBlocks()![0];
        Assert.Equal(-1, padScoreBlock.GetScore());
        Assert.Equal(unknownError, padScoreBlock.GetScoreOrError());
        Assert.Equal(encoded, GetEncoded(decoded.GetAsn1Object(profile)));
    }

    [Fact]
    public void testLegacyQualityBlockErrorValue()
    {
        QualityBlock qualityBlock = new QualityBlock(new RegistryIdBlock(1, 1), -1);
        QualityBlock reconstructed = new QualityBlock(qualityBlock.GetAsn1Object());

        Assert.Equal(qualityBlock, reconstructed);
        Assert.Equal(-1, reconstructed.GetScore());
        Assert.Equal(ScoreOrError.ScoringErrorCode.FailureToAssess, reconstructed.GetScoreOrError().GetErrorCode());
    }

    [Fact]
    public void testLegacyPADScoreBlockErrorValue()
    {
        PADScoreBlock scoreBlock = new PADScoreBlock(new RegistryIdBlock(1, 1), -1);
        PADScoreBlock reconstructed = new PADScoreBlock(scoreBlock.GetAsn1Object());

        Assert.Equal(scoreBlock, reconstructed);
        Assert.Equal(-1, reconstructed.GetScore());
        Assert.Equal(ScoreOrError.ScoringErrorCode.FailureToAssess, reconstructed.GetScoreOrError().GetErrorCode());
    }

    [Fact]
    public void testFingerSegmentFailureToAssessIsNotAbsent()
    {
        FingerImageSegmentBlock segmentBlock = new FingerImageSegmentBlock(
                FingerImagePositionCode.RightIndexFinger,
                new List<CoordinateCartesian2DUnsignedShortBlock> { new CoordinateCartesian2DUnsignedShortBlock(0, 0),
                        new CoordinateCartesian2DUnsignedShortBlock(1, 1) },
                null, null, new ScoreOrError(ScoreOrError.ScoringErrorCode.FailureToAssess));
        FingerImageSegmentBlock reconstructed = new FingerImageSegmentBlock(segmentBlock.GetAsn1Object());

        Assert.Equal(segmentBlock, reconstructed);
        Assert.True(reconstructed.GetConfidenceScoreOrError()!.IsError());
        Assert.Equal(ScoreOrError.ScoringErrorCode.FailureToAssess,
                reconstructed.GetConfidenceScoreOrError()!.GetErrorCode()!);
    }

    /* ScoreOrError: [1] ScoringError, with the code ([0]) directly or as the fallback in an extension block ([1]). */
    private static DerSequence CreateUnknownError(int code, bool useExtensionBlock)
    {
        DerSequence scoringError = new DerSequence(new DerTaggedObject(false, 0, ASN1Util.EncodeInt(code)));
        if (useExtensionBlock)
        {
            scoringError = new DerSequence(new DerTaggedObject(false, 1, scoringError));
        }
        return new DerSequence(new DerTaggedObject(false, 1, scoringError));
    }

    private static byte[] GetEncoded(Asn1Encodable asn1Object) => asn1Object.ToAsn1Object().GetEncoded("DER");

    private static byte[] ReadBytes(Stream stream)
    {
        using MemoryStream bytes = new MemoryStream();
        stream.CopyTo(bytes);
        return bytes.ToArray();
    }
}

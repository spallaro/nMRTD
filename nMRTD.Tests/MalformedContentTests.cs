using nMRTD.Lds;
using nMRTD.Lds.Icao;
using nMRTD.Lds.Iso39794;
using nMRTD.Tests.Helpers;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Icao;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;

namespace nMRTD.Tests;

/// <summary>Malformed content of a file gives one of the exceptions that the documentation names, whatever the parser
/// throws inside.</summary>
public class MalformedContentTests
{
    private static bool IsDocumented(Exception e) =>
        e is IOException or ArgumentException or FormatException or InvalidOperationException or NotSupportedException;

    [Theory]
    [InlineData("/lds/dg2/dg2_silver_all_fields.bin")]
    [InlineData("/lds/dg2/dg2_silver_mandatory_fields.bin")]
    [InlineData("/lds/bsi2008/Datagroup3.bin")]
    [InlineData("/lds/bsi2008/Datagroup14.bin")]
    [InlineData("/lds/bsi2008/EF_SOD.bin")]
    public void AlteredFileGivesADocumentedException(string fixture)
    {
        byte[] original = Fixtures.GetBytes(fixture);
        short fid = LDSFileUtil.LookupFIDByTag(original[0]);
        var random = new Random(20261228);
        for (int i = 0; i < 3000; i++)
        {
            byte[] altered = (byte[])original.Clone();
            for (int change = random.Next(1, 4); change > 0; change--)
            {
                altered[random.Next(1, Math.Min(altered.Length, 400))] = (byte)random.Next(256);
            }

            Exception? e = Record.Exception(() =>
            {
                object file = LDSFileUtil.GetLDSFile(fid, new MemoryStream(altered));
                _ = (file as DG2File)?.GetEncoded();
                _ = (file as SODFile)?.GetDataGroupHashes();
            });

            Assert.True(e == null || IsDocumented(e), $"{Convert.ToBase64String(altered.AsSpan(0, Math.Min(altered.Length, 400)).ToArray())}: {e}");
        }
    }

    [Fact]
    public void BiometricBlockWithoutItsFieldsIsAnIOException()
    {
        // 7F61: one template, whose 7F2E has an empty sequence: no version block.
        byte[] group = Tlv.Encode(0x7F61, [.. Tlv.Encode(0x02, [1]), .. Tlv.Encode(0x7F60, [.. Tlv.Encode(0xA1, []), .. Tlv.Encode(0x7F2E, Tlv.Encode(0xA1, [0x65, 0x00]))])]);

        IOException e = Assert.Throws<IOException>(() => new DG2File(new MemoryStream(Tlv.Encode(0x75, group))));

        Assert.IsType<KeyNotFoundException>(e.InnerException);
    }

    [Fact]
    public void DataGroupNumberOutOfRangeInTheSodIsAnIOException()
    {
        var number = new DerSequence(new DerInteger(new Org.BouncyCastle.Math.BigInteger("4294967297")), new DerOctetString(new byte[32]));
        var other = new DerSequence(new DerInteger(2), new DerOctetString(new byte[32]));
        var security = new DerSequence(new DerInteger(0), new AlgorithmIdentifier(NistObjectIdentifiers.IdSha256), new DerSequence(number, other));
        var signedData = new Org.BouncyCastle.Asn1.Cms.SignedData(new DerSet(),
            new Org.BouncyCastle.Asn1.Cms.ContentInfo(IcaoObjectIdentifiers.IdIcaoLdsSecurityObject, new DerOctetString(security.GetEncoded())), null, null, new DerSet());
        byte[] content = new Org.BouncyCastle.Asn1.Cms.ContentInfo(Org.BouncyCastle.Asn1.Cms.CmsObjectIdentifiers.SignedData, signedData).GetEncoded(Asn1Encodable.Der);

        IOException e = Assert.Throws<IOException>(() => new SODFile(new MemoryStream(Tlv.Encode(0x77, content))));

        Assert.IsAssignableFrom<ArithmeticException>(e.InnerException);
    }

    [Fact]
    public void EmptyValuesAreRejected()
    {
        Assert.Throws<FormatException>(() => ASN1Util.DecodeBigInteger(new DerOctetString([])));
        Assert.Throws<ArgumentException>(() => ASN1Util.DecodeBoolean(new DerOctetString([])));
    }

    [Fact]
    public void RepresentationWithoutAnImageCannotBeEncoded()
    {
        var block = new FaceImageRepresentationBlock(Org.BouncyCastle.Math.BigInteger.One, null!, null, null, null, null, null, null, null, null);

        Assert.Throws<InvalidOperationException>(() => block.GetEncoded());
    }

    /// <summary>The access key is personal data: it must not end up in a log.</summary>
    [Fact]
    public void AccessKeysAreNotPrinted()
    {
        var bac = new BacKey("L898902C", "690806", "940623");
        PaceKeySpec can = PaceKeySpec.CreateCanKey("123456");

        Assert.Equal("BacKey", bac.ToString());
        Assert.Equal("PACEKeySpec [keyReference: CAN]", can.ToString());
    }

    [Fact]
    public void PaceKeyIsNotChangedThroughTheReturnedArray()
    {
        PaceKeySpec key = PaceKeySpec.CreateCanKey("123456");

        Array.Clear(key.GetKey(), 0, key.GetKey().Length);

        Assert.Equal(PaceKeySpec.CreateCanKey("123456"), key);
    }
}

using nMRTD.Io;
using nMRTD.Lds;
using nMRTD.Lds.Icao;
using nMRTD.Tests.Helpers;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;

namespace nMRTD.Tests;

/// <summary>
/// Public keys with integers that are not minimally encoded, as some documents write the prime and the order of P-521
/// (JMRTD 9ca4ddb1: <c>testECP521NonMinimalIntegersInExplicitParameters</c> of DG14FileTest and DG15FileTest, and the
/// <c>decodeWithLenientIntegerRetry</c> cases of UtilTest, for this port's way to accept them).
/// </summary>
public class NonMinimalIntegerTests
{
    private static readonly AsymmetricCipherKeyPair P521 = KeyPairs.EC("P-521");

    private static byte[] Tlv(int tag, params byte[][] values)
    {
        byte[] value = [.. values.SelectMany(v => v)];
        byte[] length = value.Length < 0x80 ? [(byte)value.Length]
            : value.Length <= 0xFF ? [0x81, (byte)value.Length]
            : [0x82, (byte)(value.Length >> 8), (byte)value.Length];
        return [(byte)tag, .. length, .. value];
    }

    private static byte[] Oid(string oid) => new DerObjectIdentifier(oid).GetEncoded();

    /// <summary>The unsigned value with one superfluous zero byte more than its minimal encoding.</summary>
    private static byte[] Padded(BigInteger value) => Tlv(0x02, [0x00, .. value.ToByteArray()]);

    /// <summary>An EC SubjectPublicKeyInfo with explicit parameters, with p and n zero-padded.</summary>
    private static byte[] PaddedEcKey(byte[]? point = null)
    {
        var key = (ECPublicKeyParameters)P521.Public;
        ECDomainParameters d = key.Parameters;
        byte[] parameters = Tlv(0x30,
            Tlv(0x02, [0x01]),
            Tlv(0x30, Oid("1.2.840.10045.1.1"), Padded(d.Curve.Field.Characteristic)),
            Tlv(0x30, Tlv(0x04, d.Curve.A.GetEncoded()), Tlv(0x04, d.Curve.B.GetEncoded())),
            Tlv(0x04, d.G.GetEncoded(false)),
            Padded(d.N),
            Tlv(0x02, [0x01]));
        return Tlv(0x30, Tlv(0x30, Oid("1.2.840.10045.2.1"), parameters), Tlv(0x03, [0x00], point ?? key.Q.GetEncoded(false)));
    }

    private static byte[] PaddedSecurityInfos() => Tlv(0x31,
        Tlv(0x30, Oid(SecurityInfo.ID_PK_ECDH), PaddedEcKey(), Tlv(0x02, [0x12])),
        Tlv(0x30, Oid(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_256), Tlv(0x02, [0x01]), Tlv(0x02, [0x12])));

    private static void AssertIsP521(AsymmetricKeyParameter? actual)
    {
        var expected = (ECPublicKeyParameters)P521.Public;
        var key = Assert.IsType<ECPublicKeyParameters>(actual);
        Assert.Equal(expected.Q, key.Q);
        Assert.Equal(expected.Parameters.Curve.Field.Characteristic, key.Parameters.Curve.Field.Characteristic);
        Assert.Equal(expected.Parameters.N, key.Parameters.N);
    }

    private static void AssertSecurityInfos(IReadOnlyCollection<SecurityInfo> securityInfos)
    {
        Assert.Equal(2, securityInfos.Count);
        ChipAuthenticationPublicKeyInfo info = Assert.Single(securityInfos.OfType<ChipAuthenticationPublicKeyInfo>());
        Assert.Equal(BigInteger.ValueOf(0x12), info.GetKeyId());
        AssertIsP521(info.GetSubjectPublicKey());
    }

    /// <summary>Bouncy Castle rejects these keys: without this, the other tests would prove nothing.</summary>
    [Fact]
    public void BouncyCastleRejectsThePaddedKey() =>
        Assert.ThrowsAny<Exception>(() => Asn1Object.FromByteArray(PaddedEcKey()));

    [Fact]
    public void Dg15WithPaddedParameters()
    {
        byte[] encoded = Tlv(0x6F, PaddedEcKey());
        var dg15 = new DG15File(new MemoryStream(encoded));
        AssertIsP521(dg15.GetPublicKey());
        Assert.Equal(encoded, dg15.GetEncoded()); // As read.
    }

    [Fact]
    public void Dg14WithPaddedParameters()
    {
        var dg14 = new DG14File(new MemoryStream(Tlv(0x6E, PaddedSecurityInfos())));
        AssertSecurityInfos(dg14.GetSecurityInfos());

        // Written canonically, so Bouncy Castle reads it.
        byte[] encoded = dg14.GetEncoded()!;
        Assert.Same(encoded, LenientAsn1.WithMinimalIntegers(encoded));
        AssertSecurityInfos(new DG14File(new MemoryStream(encoded)).GetSecurityInfos());
    }

    [Fact]
    public void CardAccessWithPaddedParameters() =>
        AssertSecurityInfos(new CardAccessFile(new MemoryStream(PaddedSecurityInfos())).GetSecurityInfos());

    [Fact]
    public void CardSecurityWithPaddedParameters()
    {
        byte[] content = PaddedSecurityInfos();
        TestPki.Issuer csca = TestPki.Csca("CN=Test", TestPki.Rsa());
        var contentInfo = new Org.BouncyCastle.Asn1.Cms.ContentInfo(
            new DerObjectIdentifier("0.4.0.127.0.7.3.2.1"), new DerOctetString(content));
        Org.BouncyCastle.Asn1.Cms.SignedData signedData = SignedDataUtil.CreateSignedData(
            "SHA-256", "SHA256withRSA", "0.4.0.127.0.7.3.2.1", contentInfo, new byte[256], csca.Certificate);
        using var stream = new MemoryStream();
        SignedDataUtil.WriteData(signedData, stream);

        var file = new CardSecurityFile(new MemoryStream(stream.ToArray()));
        AssertSecurityInfos(file.GetSecurityInfos());
    }

    [Fact]
    public void RsaKeyWithPaddedIntegers()
    {
        var expected = (RsaKeyParameters)TestPki.Rsa().Public;
        byte[] key = Tlv(0x30, Padded(expected.Modulus), Padded(expected.Exponent));
        byte[] encoded = Tlv(0x6F, Tlv(0x30, Tlv(0x30, Oid("1.2.840.113549.1.1.1"), Tlv(0x05)), Tlv(0x03, [0x00], key)));

        var actual = Assert.IsAssignableFrom<RsaKeyParameters>(new DG15File(new MemoryStream(encoded)).GetPublicKey());
        Assert.Equal(expected.Modulus, actual.Modulus);
        Assert.Equal(expected.Exponent, actual.Exponent);
    }

    [Fact]
    public void DhKeyWithPaddedValue()
    {
        var parameters = (DHParameters)PACEInfo.ToParameterSpec(0);
        var expected = (DHPublicKeyParameters)KeyPairs.DH(parameters).Public;
        var algorithm = new AlgorithmIdentifier(X9ObjectIdentifiers.DHPublicNumber,
            new DHDomainParameters(new DerInteger(parameters.P), new DerInteger(parameters.G), new DerInteger(parameters.Q), null, null));

        var actual = Assert.IsType<DHPublicKeyParameters>(Util.ToPublicKey(new SubjectPublicKeyInfo(algorithm, Padded(expected.Y))));
        Assert.Equal(expected.Y, actual.Y);
    }

    /// <summary>A key that is broken in another way still yields no key (JMRTD's testToPublicKeyStillRejectsBrokenKey).</summary>
    [Fact]
    public void PointNotOnTheCurveIsStillRejected()
    {
        byte[] point = ((ECPublicKeyParameters)P521.Public).Q.GetEncoded(false);
        point[^1] ^= 0x01;
        Assert.Null(new DG15File(new MemoryStream(Tlv(0x6F, PaddedEcKey(point)))).GetPublicKey());
    }

    [Theory]
    [InlineData("02020001", "020101")] // 1
    [InlineData("0203000080", "02020080")] // 128: one zero is needed
    [InlineData("0202FF80", "020180")] // -128
    [InlineData("0203FFFF7F", "0202FF7F")] // -129
    [InlineData("0203000000", "020100")] // 0
    [InlineData("30080204000000010500", "30050201010500")] // followed by another object
    [InlineData("7F490402020005", "7F4903020105")] // tag of two bytes
    [InlineData("300A02020001300402020002", "30080201013003020102")] // nested
    public void IntegersBecomeMinimal(string encoded, string expected)
    {
        Assert.Equal(Convert.FromHexString(expected), LenientAsn1.WithMinimalIntegers(Convert.FromHexString(encoded)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("0200")] // empty
    [InlineData("020100")]
    [InlineData("02020080")]
    [InlineData("0202FF7F")]
    [InlineData("040402020001")] // in an octet string
    [InlineData("3080020200010000")] // indefinite length
    [InlineData("3005020200")] // truncated
    [InlineData("02")]
    [InlineData("3F")]
    [InlineData("3FFF")]
    [InlineData("0282")]
    [InlineData("0285000000000100")]
    [InlineData("0284FFFFFFFF00")]
    public void TheRestStaysAsItIs(string encoded)
    {
        byte[] data = Convert.FromHexString(encoded);
        Assert.Same(data, LenientAsn1.WithMinimalIntegers(data));
    }

    /// <summary>The lengths around a shortened integer change size too.</summary>
    [Theory]
    [InlineData(0x80)]
    [InlineData(0x100)]
    [InlineData(0x10000)]
    public void LengthsAreRewritten(int size)
    {
        byte[] other = new DerOctetString(new byte[size - 8]).GetEncoded();
        byte[] padded = new DLSequenceBytes(other, [0x02, 0x07, 0, 0, 0, 0, 0, 0, 1]).Encoded;
        byte[] expected = new DLSequenceBytes(other, [0x02, 0x01, 1]).Encoded;
        Assert.Equal(expected, LenientAsn1.WithMinimalIntegers(padded));
    }

    /// <summary>Deeply nested data from a chip does not exhaust the stack.</summary>
    [Fact]
    public void DeepNestingIsNotFollowed()
    {
        using var stream = new MemoryStream();
        const int depth = 200_000;
        for (int i = depth; i > 0; i--)
        {
            int length = (i - 1) * 5 + 4;
            stream.Write([0x30, 0x83, (byte)(length >> 16), (byte)(length >> 8), (byte)length], 0, 5);
        }
        stream.Write([0x02, 0x02, 0x00, 0x01], 0, 4);
        byte[] data = stream.ToArray();
        Assert.Same(data, LenientAsn1.WithMinimalIntegers(data));
    }

    [Fact]
    public void DecodeDoesNotRetryAfterSuccess()
    {
        int calls = 0;
        byte[] data = [0x02, 0x02, 0x00, 0x01];
        Assert.Equal(4, LenientAsn1.Decode(data, bytes => { calls++; return bytes.Length; }));
        Assert.Equal(1, calls);
    }

    [Fact]
    public void DecodeDoesNotRetryWithTheSameData()
    {
        int calls = 0;
        Assert.Throws<IOException>(() => LenientAsn1.Decode<int>([0x02, 0x01, 0x01], _ => { calls++; throw new IOException(); }));
        Assert.Equal(1, calls);
    }

    [Fact]
    public void DecodeThrowsTheFirstException()
    {
        int calls = 0;
        IOException e = Assert.Throws<IOException>(() =>
            LenientAsn1.Decode<int>([0x02, 0x02, 0x00, 0x01], _ => throw new IOException($"attempt {++calls}")));
        Assert.Equal("attempt 1", e.Message);
        Assert.Equal(2, calls);
    }

    /// <summary>A sequence of objects that are already encoded.</summary>
    private sealed record DLSequenceBytes(params byte[][] Objects)
    {
        public byte[] Encoded
        {
            get
            {
                byte[] value = [.. Objects.SelectMany(o => o)];
                int count = value.Length < 0x80 ? 0 : value.Length <= 0xFF ? 1 : value.Length <= 0xFFFF ? 2 : 3;
                var result = new List<byte> { 0x30, (byte)(count == 0 ? value.Length : 0x80 | count) };
                for (int shift = 8 * (count - 1); shift >= 0; shift -= 8)
                {
                    result.Add((byte)(value.Length >> shift));
                }
                result.AddRange(value);
                return [.. result];
            }
        }
    }
}

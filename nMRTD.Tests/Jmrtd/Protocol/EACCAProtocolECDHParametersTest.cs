using nMRTD.Lds;
using nMRTD.Protocol;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

namespace nMRTD.Tests.Jmrtd.Protocol;

/// <summary>
/// Port of JMRTD's <c>org.jmrtd.protocol.EACCAProtocolECDHParametersTest</c> (JMRTD 0.8.11, 7d8089df). EAC-CA with
/// ECDH: chip public keys (as in DG14) whose EC domain parameters use the optional or alternative encodings of X9.62 /
/// TR-03111. Unlike the private value length <c>l</c> of DH parameters, nothing in EC domain parameters describes only
/// the chip's private key: the PCD's ephemeral key pair is generated with the chip's parameters as they are, and the
/// shared secret must be the one the chip computes.
/// </summary>
/// <remarks>
/// ADAPTATION: Java generates the PCD's key pair with <c>Util.generateKeyAgreementKeyPair</c>; in nMRTD the generation
/// is private to <see cref="EACCAProtocol"/>, so the test uses Bouncy Castle's <see cref="ECKeyPairGenerator"/> with the
/// parameters of the decoded key, as <see cref="EACCAProtocol"/> does.
/// </remarks>
public class EACCAProtocolECDHParametersTest
{
    /// <summary>The chip's (static) private key in the tests.</summary>
    private static readonly BigInteger ChipPrivateKey = new("1234567890ABCDEF1234567890ABCDEF", 16);

    /// <summary>How the chip's public key is encoded.</summary>
    public sealed record Encoding(
        bool NamedCurve = false,
        bool Cofactor = true,
        int CofactorValue = 1,
        bool Seed = false,
        bool CompressedGenerator = false,
        bool MinimalCurveCoefficients = false,
        bool CompressedPublicPoint = false);

    public static TheoryData<string, string, Encoding> Encodings()
    {
        var data = new TheoryData<string, string, Encoding>();
        foreach (string curveName in new[] { "brainpoolP256r1", "secp256r1", "brainpoolP384r1" })
        {
            data.Add(curveName, "explicit", new Encoding());
            data.Add(curveName, "explicit, without (optional) cofactor", new Encoding(Cofactor: false));
            data.Add(curveName, "explicit, with curve seed", new Encoding(Seed: true));
            data.Add(curveName, "explicit, compressed generator", new Encoding(CompressedGenerator: true));
            data.Add(curveName, "explicit, a and b without leading zeros", new Encoding(MinimalCurveCoefficients: true));
            data.Add(curveName, "explicit, compressed public point", new Encoding(CompressedPublicPoint: true));
            data.Add(curveName, "explicit, wrong cofactor", new Encoding(CofactorValue: 4));
            data.Add(curveName, "named curve", new Encoding(NamedCurve: true));
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(Encodings))]
    public void testChipAuthenticationKeyAgreement(string curveName, string description, Encoding encoding)
    {
        _ = description;
        X9ECParameters curve = ECNamedCurveTable.GetByName(curveName);
        ECPoint chipPublicPoint = curve.G.Multiply(ChipPrivateKey).Normalize();
        AsymmetricKeyParameter? decodedKey = Util.ToPublicKey(CreateSubjectPublicKeyInfo(curveName, curve, chipPublicPoint, encoding));
        Assert.NotNull(decodedKey);

        var chipPublicKey = (ECPublicKeyParameters)new ChipAuthenticationPublicKeyInfo(decodedKey, BigInteger.One).GetSubjectPublicKey();
        Assert.Equal(chipPublicPoint.AffineXCoord.ToBigInteger(), chipPublicKey.Q.Normalize().AffineXCoord.ToBigInteger());
        Assert.Equal(chipPublicPoint.AffineYCoord.ToBigInteger(), chipPublicKey.Q.Normalize().AffineYCoord.ToBigInteger());

        var generator = new ECKeyPairGenerator();
        generator.Init(new ECKeyGenerationParameters(chipPublicKey.Parameters, new SecureRandom()));
        AsymmetricCipherKeyPair pcdKeyPair = generator.GenerateKeyPair();
        byte[] sharedSecret = EACCAProtocol.ComputeSharedSecret("ECDH", chipPublicKey, pcdKeyPair.Private);

        // What the chip computes: its private key times the PCD's public point, x-coordinate.
        ECPoint pcdW = ((ECPublicKeyParameters)pcdKeyPair.Public).Q.Normalize();
        ECPoint chipSide = curve.Curve.CreatePoint(pcdW.AffineXCoord.ToBigInteger(), pcdW.AffineYCoord.ToBigInteger()).Multiply(ChipPrivateKey).Normalize();
        Assert.Equal(chipSide.AffineXCoord.GetEncoded(), sharedSecret);
    }

    /// <summary>A cofactor of 0 is not valid X9.62: the key is not decoded (and Chip Authentication cannot start).</summary>
    [Fact]
    public void testZeroCofactorIsNotDecoded()
    {
        X9ECParameters curve = ECNamedCurveTable.GetByName("brainpoolP256r1");
        ECPoint chipPublicPoint = curve.G.Multiply(ChipPrivateKey).Normalize();

        Assert.Null(Util.ToPublicKey(CreateSubjectPublicKeyInfo("brainpoolP256r1", curve, chipPublicPoint, new Encoding(CofactorValue: 0))));
    }

    /// <summary>In DG14, a ChipAuthenticationPublicKeyInfo with a cofactor of 0 is rejected too; without the cofactor,
    /// it is decoded with the computed one.</summary>
    [Fact]
    public void chipAuthenticationPublicKeyInfo_cofactor()
    {
        X9ECParameters curve = ECNamedCurveTable.GetByName("brainpoolP256r1");
        ECPoint chipPublicPoint = curve.G.Multiply(ChipPrivateKey).Normalize();
        DerSequence Info(Encoding encoding) => new(new DerObjectIdentifier(SecurityInfo.ID_PK_ECDH),
            CreateSubjectPublicKeyInfo("brainpoolP256r1", curve, chipPublicPoint, encoding));

        Assert.Throws<ArgumentException>(() => SecurityInfo.GetInstance(Info(new Encoding(CofactorValue: 0))));
        var info = Assert.IsType<ChipAuthenticationPublicKeyInfo>(SecurityInfo.GetInstance(Info(new Encoding(Cofactor: false))));
        Assert.Equal(BigInteger.One, ((ECPublicKeyParameters)info.GetSubjectPublicKey()).Parameters.H);
    }

    private static SubjectPublicKeyInfo CreateSubjectPublicKeyInfo(string curveName, X9ECParameters curve, ECPoint publicPoint, Encoding encoding)
    {
        Asn1Encodable parameters = encoding.NamedCurve
            ? new X962Parameters(ECNamedCurveTable.GetOid(curveName))
            : CreateExplicitParameters(curve, encoding);
        return new SubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, parameters),
            publicPoint.GetEncoded(encoding.CompressedPublicPoint));
    }

    /*
     * ECParameters ::= SEQUENCE {
     *   version INTEGER { ecpVer1(1) } (ecpVer1),
     *   fieldID FieldID {{FieldTypes}},
     *   curve Curve,       -- SEQUENCE { a, b, seed BIT STRING OPTIONAL }
     *   base ECPoint,
     *   order INTEGER,
     *   cofactor INTEGER OPTIONAL
     * }
     */
    private static DerSequence CreateExplicitParameters(X9ECParameters curve, Encoding encoding)
    {
        int fieldLength = (curve.Curve.FieldSize + 7) / 8;
        BigInteger p = curve.Curve.Field.Characteristic;
        BigInteger a = curve.Curve.A.ToBigInteger();
        BigInteger b = curve.Curve.B.ToBigInteger();
        var curveVector = new Asn1EncodableVector
        {
            new DerOctetString(encoding.MinimalCurveCoefficients ? BigIntegers.AsUnsignedByteArray(a) : BigIntegers.AsUnsignedByteArray(fieldLength, a)),
            new DerOctetString(encoding.MinimalCurveCoefficients ? BigIntegers.AsUnsignedByteArray(b) : BigIntegers.AsUnsignedByteArray(fieldLength, b)),
        };
        if (encoding.Seed)
        {
            curveVector.Add(new DerBitString(new byte[20]));
        }
        var vector = new Asn1EncodableVector
        {
            new DerInteger(1),
            new DerSequence(X9ObjectIdentifiers.PrimeField, new DerInteger(p)),
            new DerSequence(curveVector),
            new DerOctetString(curve.G.GetEncoded(encoding.CompressedGenerator)),
            new DerInteger(curve.N),
        };
        if (encoding.Cofactor)
        {
            vector.Add(new DerInteger(encoding.CofactorValue));
        }
        return new DerSequence(vector);
    }
}

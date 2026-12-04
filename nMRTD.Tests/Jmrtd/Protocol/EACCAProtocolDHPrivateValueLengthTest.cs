using nMRTD.Lds;
using nMRTD.Protocol;
using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace nMRTD.Tests.Jmrtd.Protocol;

/// <summary>
/// Port of the tests of JMRTD 0.8.11, 58a3d628 (<c>UtilTest.testGenerateKeyAgreementKeyPair*</c>,
/// <c>UtilTest.testWithoutPrivateValueLengthKeepsSubgroupOrder</c> and
/// <c>EACCAProtocolTest.testDoCAWithDHKeyWithInvalidPrivateValueLength</c>): in EAC-CA with DH, the PCD's ephemeral key
/// pair ignores the private value length <c>l</c> of the chip's parameters. In nMRTD the generation is private to
/// <see cref="EACCAProtocol"/>, so the Util tests are on <see cref="EACCAProtocol.WithoutPrivateValueLength"/> and on
/// <see cref="EACCAProtocol.DoCA"/>.
/// </summary>
public class EACCAProtocolDHPrivateValueLengthTest
{
    /// <summary>
    /// Some documents encode X9.42 DH domain parameters (<c>p, g, q</c>) under the PKCS #3 <c>dhKeyAgreement</c> OID,
    /// so that <c>q</c> is decoded as the private value length <c>l</c>.
    /// </summary>
    internal static DHPublicKeyParameters CreateDHPublicKeyWithQEncodedAsPrivateValueLength()
    {
        DHParameters parameters = Util.RFC5114_2048_224;
        BigInteger y = parameters.G.ModPow(BigInteger.ValueOf(0x1234567L), parameters.P);
        var subjectPublicKeyInfo = new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(PkcsObjectIdentifiers.DhKeyAgreement,
                new DerSequence(new DerInteger(parameters.P), new DerInteger(parameters.G), new DerInteger(parameters.Q))),
            new DerInteger(y));
        return Assert.IsType<DHPublicKeyParameters>(Util.ToPublicKey(subjectPublicKeyInfo));
    }

    [Fact]
    public void withoutPrivateValueLength_keyWithQEncodedAsL_generates()
    {
        DHParameters chipParameters = CreateDHPublicKeyWithQEncodedAsPrivateValueLength().Parameters;
        Assert.NotEqual(0, chipParameters.L);

        AsymmetricCipherKeyPair keyPair = Generate(EACCAProtocol.WithoutPrivateValueLength(chipParameters));

        DHParameters generated = ((DHPublicKeyParameters)keyPair.Public).Parameters;
        Assert.Equal(chipParameters.P, generated.P);
        Assert.Equal(chipParameters.G, generated.G);
    }

    /// <summary>The chip's <c>l</c> (here one that is accepted) does not limit the PCD's private value.</summary>
    [Fact]
    public void withoutPrivateValueLength_acceptedL_doesNotLimitThePrivateValue()
    {
        DHParameters parameters = Util.RFC5114_2048_224;
        var chipParameters = new DHParameters(parameters.P, parameters.G, null, 256);

        AsymmetricCipherKeyPair keyPair = Generate(EACCAProtocol.WithoutPrivateValueLength(chipParameters));

        Assert.True(((DHPrivateKeyParameters)keyPair.Private).X.BitLength > 256);
        Assert.Equal(parameters.P, ((DHPublicKeyParameters)keyPair.Public).Parameters.P);
    }

    [Fact]
    public void withoutPrivateValueLength_keepsTheSubgroupOrder()
    {
        DHParameters parameters = Util.RFC5114_2048_224;
        var withL = new DHParameters(parameters.P, parameters.G, parameters.Q, 160, 2047);

        DHParameters withoutL = EACCAProtocol.WithoutPrivateValueLength(withL);

        Assert.Equal(0, withoutL.L);
        Assert.Equal(parameters.P, withoutL.P);
        Assert.Equal(parameters.G, withoutL.G);
        Assert.Equal(parameters.Q, withoutL.Q);
        Assert.Same(parameters, EACCAProtocol.WithoutPrivateValueLength(parameters));
    }

    /// <summary>A DG14 DH key whose <c>l</c> can't be used for the PCD's key: EAC-CA generates the key pair without it.</summary>
    [Fact]
    public void doCA_dhKeyWithInvalidPrivateValueLength()
    {
        DHPublicKeyParameters piccPublicKey = CreateDHPublicKeyWithQEncodedAsPrivateValueLength();
        var service = new ScriptedCardService(new ResponseApdu([0x90, 0x00]));
        var sender = new EACCAAPDUSender(new SecureMessagingAPDUSender(service));
        var protocol = new EACCAProtocol(sender, null!, 256, true);

        EACCAResult result = protocol.DoCA(null, SecurityInfo.ID_CA_DH_3DES_CBC_CBC, SecurityInfo.ID_PK_DH, piccPublicKey);

        DHParameters pcdParameters = ((DHPublicKeyParameters)result.PCDPublicKey!).Parameters;
        Assert.Equal(piccPublicKey.Parameters.P, pcdParameters.P);
        Assert.Equal(piccPublicKey.Parameters.G, pcdParameters.G);
        Assert.Single(service.GetCommands());
    }

    private static AsymmetricCipherKeyPair Generate(DHParameters parameters)
    {
        var generator = new DHKeyPairGenerator();
        generator.Init(new DHKeyGenerationParameters(new SecureRandom(), parameters));
        return generator.GenerateKeyPair();
    }
}

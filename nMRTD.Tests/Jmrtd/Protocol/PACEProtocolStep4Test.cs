using nMRTD.Lds;
using nMRTD.Protocol;
using nMRTD.SmartCards;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace nMRTD.Tests.Jmrtd.Protocol;

/// <summary>
/// Port of JMRTD's <c>org.jmrtd.protocol.PACEProtocolStep4Test</c> (JMRTD 0.8.11, c0223776). The PICC's response to the
/// last GENERAL AUTHENTICATE of PACE (mutual authentication): the authentication token is data object <c>0x86</c>
/// (Doc 9303-11 (8th ed.), 4.4.5, Table 4). The port is deliberately lenient about the tag, not about the token.
/// </summary>
public class PACEProtocolStep4Test
{
    private const string Oid = SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128;

    [Fact]
    public void testCorrectTag() => Assert.Null(new Step4().Run(0x86, false));

    /// <summary>
    /// The correct token under tag <c>0x96</c> instead of <c>0x86</c> is accepted (with a warning). Conformance test
    /// ISO7816_C_25 of ICAO TR RF and Protocol Testing Part 4 (ISO7816_G_25 of BSI TR-03105-5.1) expects an abort; the
    /// port prefers reading such a chip, as the token itself is still checked.
    /// </summary>
    [Fact]
    public void testWrongTagCorrectToken() => Assert.Null(new Step4().Run(0x96, false));

    /// <summary>A wrong token is rejected, whatever the tag.</summary>
    [Theory]
    [InlineData(0x86)]
    [InlineData(0x96)]
    public void testWrongToken(int tag)
    {
        var e = Assert.Throws<CardServiceProtocolException>(() => new Step4().Run(tag, true));
        Assert.Equal(4, e.Step);
    }

    /// <summary>The keys of both sides, and a PICC that answers step 4 with its token under a given tag.</summary>
    private sealed class Step4
    {
        private readonly AsymmetricCipherKeyPair _pcdKeyPair;

        private readonly AsymmetricCipherKeyPair _piccKeyPair;

        private readonly KeyParameter _macKey = new(new byte[16]);

        public Step4()
        {
            var generator = new ECKeyPairGenerator();
            generator.Init(new ECKeyGenerationParameters((ECDomainParameters)PACEInfo.ToParameterSpec(PACEInfo.PARAM_ID_ECP_BRAINPOOL_P256_R1), new SecureRandom()));
            _pcdKeyPair = generator.GenerateKeyPair();
            _piccKeyPair = generator.GenerateKeyPair();
        }

        public byte[]? Run(int tag, bool isTokenWrong)
        {
            byte[] piccToken = PaceProtocol.GenerateAuthenticationToken(Oid, _macKey, _pcdKeyPair.Public);
            if (isTokenWrong)
            {
                piccToken[^1]++;
            }
            var protocol = new PaceProtocol(new RespondingService(TlvUtil.WrapDO(tag, piccToken)), null, 256, true);
            return protocol.DoPaceStep4(Oid, PACEInfo.MappingType.GM, _pcdKeyPair, _piccKeyPair.Public, _macKey);
        }
    }

    private sealed class RespondingService(byte[] response) : IApduLevelPaceCapable
    {
        public void SendMseSetAtMutualAuth(IApduWrapper? wrapper, string oid, int refPublicKeyOrSecretKey, byte[] refPrivateKeyOrForComputingSessionKey)
        {
        }

        public byte[] SendGeneralAuthenticate(IApduWrapper? wrapper, byte[] data, int le, bool isLast) => response;
    }
}

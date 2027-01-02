using nMRTD.Cert;
using nMRTD.Lds;
using nMRTD.Protocol;
using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;

namespace nMRTD.Tests.Jmrtd.Protocol;

/// <summary>Port of JMRTD's <c>org.jmrtd.protocol.EACCAProtocolTest</c>.</summary>
/// <remarks>
/// Java-only, not ported: <c>testGetKeyHashNonBouncyCastleKey</c> (a JCA <c>ECPublicKey</c> from another
/// provider; nMRTD only has Bouncy Castle keys).
/// </remarks>
/**
  * Tests for the pure (non-APDU) helper logic in {@link EACCAProtocol}:
  * the OID-driven secure messaging key derivation in
  * {@link EACCAProtocol#restartSecureMessaging} and the best-effort OID
  * inference in {@code inferChipAuthenticationOIDfromPublicKeyOID}.
  */
public class EACCAProtocolTest
{

    /*
      * Doc 9303-11 (8th ed.), Appendix D.1 BAC worked example key seed, reused
      * here as a stand-in Chip Authentication shared secret since restartSecureMessaging
      * applies the same KDF (Doc 9303-11 (8th ed.), 9.7.1.1: DESede, ENC/MAC mode)
      * as BAC does; see UtilTest.testBACKeyDerivationICAOWorkedExample for the
      * independent verification of this vector.
      */
    private static readonly byte[] DESEDE_SHARED_SECRET = TestData.Hex("239AB9CB282DAF66231DC5A4DF6BFBAE");
    private static readonly byte[] EXPECTED_DESEDE_ENC_KEY = TestData.Hex("AB94FCEDF2664EDFB9B291F85D7F77F2AB94FCEDF2664EDF");
    private static readonly byte[] EXPECTED_DESEDE_MAC_KEY = TestData.Hex("7862D9ECE03C1BCD4D77089DCF1314427862D9ECE03C1BCD");

    /*
      * BSI TR-03110 / Doc 9303-11 (8th ed.), Appendix G.1 ECDH-GM worked example
      * shared secret and resulting AES-128 session keys, reused here since
      * restartSecureMessaging applies the same KDF (Doc 9303-11 (8th ed.), 9.7.1.2: AES, 128-bit
      * key length, ENC/MAC mode) as PACE post-key-agreement does; see
      * PACEProtocolTest.testSupplementSampleECDHGM for the full worked example.
      */
    private static readonly byte[] AES_SHARED_SECRET = TestData.Hex(
            "28768D20701247DAE81804C9E780EDE582A9996DB4A315020B2733197DB84925");
    private static readonly byte[] EXPECTED_AES_ENC_KEY = TestData.Hex("F5F0E35C0D7161EE6724EE513A0D9A7F");
    private static readonly byte[] EXPECTED_AES_MAC_KEY = TestData.Hex("FE251C7858B356B24514B3BD5F4297D1");

    [Fact]
    public void testRestartSecureMessagingDESede()
    {
        SecureMessagingWrapper wrapper = EACCAProtocol.RestartSecureMessaging(
                SecurityInfo.ID_CA_ECDH_3DES_CBC_CBC, DESEDE_SHARED_SECRET, 256, true);

        Assert.IsType<DESedeSecureMessagingWrapper>(wrapper);
        Assert.Equal(EXPECTED_DESEDE_ENC_KEY, wrapper.EncryptionKey.GetKey());
        Assert.Equal(EXPECTED_DESEDE_MAC_KEY, wrapper.MacKey.GetKey());
        Assert.Equal(0L, wrapper.SendSequenceCounter);
        Assert.Equal(256, wrapper.MaxTransceiveLength);
        Assert.True(wrapper.ShouldCheckMac);
    }

    [Fact]
    public void testRestartSecureMessagingAES()
    {
        SecureMessagingWrapper wrapper = EACCAProtocol.RestartSecureMessaging(
                SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128, AES_SHARED_SECRET, 65536, false);

        Assert.IsType<AESSecureMessagingWrapper>(wrapper);
        Assert.Equal(EXPECTED_AES_ENC_KEY, wrapper.EncryptionKey.GetKey());
        Assert.Equal(EXPECTED_AES_MAC_KEY, wrapper.MacKey.GetKey());
        Assert.Equal(0L, wrapper.SendSequenceCounter);
        Assert.Equal(65536, wrapper.MaxTransceiveLength);
        Assert.False(wrapper.ShouldCheckMac);
    }

    [Fact]
    public void testInferChipAuthenticationOIDfromPublicKeyOID()
    {
        Assert.Equal(SecurityInfo.ID_CA_ECDH_3DES_CBC_CBC,
                inferChipAuthenticationOIDfromPublicKeyOID(SecurityInfo.ID_PK_ECDH));
        Assert.Equal(SecurityInfo.ID_CA_DH_3DES_CBC_CBC,
                inferChipAuthenticationOIDfromPublicKeyOID(SecurityInfo.ID_PK_DH));
        Assert.Null(inferChipAuthenticationOIDfromPublicKeyOID("1.2.3.4.5"));
        Assert.Null(inferChipAuthenticationOIDfromPublicKeyOID(null));
    }

    private static string? inferChipAuthenticationOIDfromPublicKeyOID(string? publicKeyOID)
    {
        System.Reflection.MethodInfo method = typeof(EACCAProtocol).GetMethod("InferChipAuthenticationOidFromPublicKeyOid",
                System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        return (string?)method.Invoke(null, [publicKeyOID]);
    }

    /*
      * The key hash (Comp) of a non-BouncyCastle EC key is the same as of the BouncyCastle key
      * (was a ClassCastException), and is the x-coordinate of fixed length.
      */
    /*
      * An EC public key that is not a BouncyCastle key (as from another provider, for example on Android).
      */
}

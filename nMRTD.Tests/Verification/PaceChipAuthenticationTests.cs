using nMRTD.Lds;
using nMRTD.Protocol;
using nMRTD.Tests.Helpers;
using nMRTD.Verification;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using static nMRTD.Tests.EndToEnd.EndToEnd;
using static nMRTD.Tests.Helpers.TestPki;

namespace nMRTD.Tests.Verification;

/// <summary>The proof of PACE with Chip Authentication Mapping, genuine chips, copies,
/// and EF.CardSecurity files that prove nothing.</summary>
public partial class PaceChipAuthenticationTests
{
    private const string Cam = SecurityInfo.ID_PACE_ECDH_CAM_AES_CBC_CMAC_128;
    private const int BrainpoolP256 = 13;

    private static readonly Issuer Country = Csca("C=UT, O=Utopia, CN=CSCA Utopia", Rsa());
    private static readonly Issuer OtherCountry = Csca("C=XY, O=Elsewhere, CN=CSCA Elsewhere", Rsa());
    private static readonly AsymmetricCipherKeyPair SignerKey = Rsa();
    private static readonly X509Certificate Signer = DocumentSigner(Country, SignerKey.Public);
    private static readonly CscaTrustStore Trusted = new([Country.Certificate, OtherCountry.Certificate]);

    private static SimulatedDocument Document(string oid = Cam, int parameterId = BrainpoolP256, AsymmetricCipherKeyPair? chipKey = null)
    {
        var document = new SimulatedDocument { DocumentSignerKey = SignerKey.Private, DocumentSignerCertificate = Signer };
        document.Pace.Add(new SimulatedChip.PaceSupport(oid, parameterId));
        document.ChipAuthenticationKeys.Add(new SimulatedChip.CaKey(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128,
            chipKey ?? SimulatedDocument.GenerateEc(parameterId)));
        return document;
    }

    /// <summary>What an application does: PACE, EF.CardSecurity, and Passive Authentication on the data groups.</summary>
    private static (PaceChipAuthenticationResult Pace, PassiveAuthenticationResult Document) Verify(SimulatedDocument document,
        SimulatedChip.ChipFault fault = SimulatedChip.ChipFault.None, CscaTrustStore? trustStore = null)
    {
        SimulatedChip chip = document.Build();
        chip.Fault = fault;
        PassportService service = Open(chip);
        service.ReadMasterFileBytes(PassportService.EF_CARD_ACCESS);
        SimulatedChip.PaceSupport support = document.Pace[0];
        BigInteger parameterId = BigInteger.ValueOf(support.ParameterId);
        PACEResult pace = service.DoPace(PaceKeySpec.CreateCanKey(SimulatedDocument.Can), support.Oid,
            support.ExplicitParameters ?? PACEInfo.ToParameterSpec(parameterId), parameterId);
        byte[]? cardSecurity = service.ReadMasterFileBytes(PassportService.EF_CARD_SECURITY);
        var dataGroups = new Dictionary<int, byte[]> { [1] = document.Files[0x0101], [14] = document.Files[0x010E] };
        var sod = new SODFile(new MemoryStream(document.Files[PassportService.EF_SOD]));
        return (PaceChipAuthentication.Verify(pace, cardSecurity, trustStore ?? Trusted),
            PassiveAuthentication.Verify(sod, dataGroups, trustStore ?? Trusted));
    }

    // ---- The check itself ----

    private static PACECAMResult CamResult(ECDomainParameters domain, ECPublicKeyParameters mappingKey, byte[]? data) =>
        new(null, "ECDH", "AES", "SHA-1", 128,
            new PACEGMWithECDHMappingResult(domain, [1], mappingKey, null, domain.G, domain), null, null, null, data, null);

    /// <summary>Doc 9303-11, Appendix I: the official worked example, with its key in an EF.CardSecurity signed here.</summary>
    [Theory]
    [InlineData(0, ChipProofStatus.Succeeded)]
    [InlineData(1, ChipProofStatus.Failed)]
    public void OfficialWorkedExample(byte change, ChipProofStatus expected)
    {
        var domain = (ECDomainParameters)PACEInfo.ToParameterSpec(BigInteger.ValueOf(BrainpoolP256));
        var mappingKey = new ECPublicKeyParameters(domain.Curve.CreatePoint(
            new BigInteger("A234236AA9B9621E8EFB73B5245C0E09D2576E5277183C1208BDD55280CAE8B3", 16),
            new BigInteger("04F365713A356E65A451E165ECC9AC0AC46E3771342C8FE5AEDD092685338E23", 16)), domain);
        byte[] data = Convert.FromHexString("85DC3FA93D0952BFA82F5FD189EE75BD82F11D1F0B8ED4BF5319AC9B53C426B3");
        data[^1] ^= change;
        var info = (ChipAuthenticationPublicKeyInfo)SecurityInfo.GetInstance(Asn1Object.FromByteArray(Convert.FromHexString(
            "3062060904007F000702020102305230" + "0C060704007F0007010202010D034200" + "041872709494399E7470A6431BE25E83"
            + "EEE24FEA568C2ED28DB48E05DB3A610D" + "C884D256A40E35EFCB59BF6753D3A489" + "D28C7A4D973C2DA138A6E7A4A08F68E1" + "6F02010D")))!;
        byte[] cardSecurity = new CardSecurityFile("SHA-256", "SHA256withRSA", [info], SignerKey.Private, Signer).GetEncoded()!;

        PaceChipAuthenticationResult result = PaceChipAuthentication.Verify(CamResult(domain, mappingKey, data), cardSecurity, Trusted);

        Assert.Equal(expected, result.Status);
        Assert.Equal(SodSignatureStatus.Valid, result.Signature);
        Assert.Equal(expected == ChipProofStatus.Succeeded ? BigInteger.ValueOf(13) : null, result.PublicKeyInfo?.GetKeyId());
    }

    /// <summary>The data has the length of the group order (FE2OS): it can start with zeros, and it is a scalar between 1
    /// and the order.</summary>
    [Fact]
    public void ScalarIsCheckedAndMayHaveLeadingZeros()
    {
        AsymmetricCipherKeyPair chipKey = Ec();
        var publicKey = (ECPublicKeyParameters)chipKey.Public;
        ECDomainParameters domain = publicKey.Parameters;
        byte[] cardSecurity = SimulatedDocument.CreateCardSecurity(SignerKey.Private, Signer, publicKey);
        var scalar = new BigInteger("123456789", 16);
        var mappingKey = new ECPublicKeyParameters(publicKey.Q.Multiply(scalar).Normalize(), domain);

        ChipProofStatus Status(byte[]? data) => PaceChipAuthentication.Verify(CamResult(domain, mappingKey, data), cardSecurity).Status;

        Assert.Equal(ChipProofStatus.Succeeded, Status(Org.BouncyCastle.Utilities.BigIntegers.AsUnsignedByteArray(32, scalar)));
        Assert.Equal(ChipProofStatus.Failed, Status(new byte[32]));
        Assert.Equal(ChipProofStatus.Failed, Status(scalar.Add(domain.N).ToByteArrayUnsigned()));
        Assert.Equal(ChipProofStatus.Failed, Status([]));
        Assert.Equal(ChipProofStatus.Failed, Status(null));
    }

    // ---- Genuine chips ----

    [Theory]
    [InlineData(SecurityInfo.ID_PACE_ECDH_CAM_AES_CBC_CMAC_128, 12)]
    [InlineData(SecurityInfo.ID_PACE_ECDH_CAM_AES_CBC_CMAC_128, 13)]
    [InlineData(SecurityInfo.ID_PACE_ECDH_CAM_AES_CBC_CMAC_192, 15)]
    [InlineData(SecurityInfo.ID_PACE_ECDH_CAM_AES_CBC_CMAC_256, 17)]
    public void GenuineChipIsTheOneOfTheDocument(string oid, int parameterId)
    {
        (PaceChipAuthenticationResult pace, PassiveAuthenticationResult document) = Verify(Document(oid, parameterId));

        Assert.Equal(ChipProofStatus.Succeeded, pace.Status);
        Assert.Null(pace.Error);
        Assert.Equal(SodSignatureStatus.Valid, pace.Signature);
        Assert.Equal(DocumentSignerStatus.Trusted, pace.DocumentSignerStatus);
        Assert.Equal(Signer, pace.DocumentSigner);
        Assert.True(document.IsAuthentic);
        Assert.True(pace.IsChipOf(document));
    }

    [Fact]
    public void OtherMappingsAreNotAffected()
    {
        SimulatedDocument document = Document(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128);
        document.CardSecurity = [0x30, 0x00];

        Assert.Equal(ChipProofStatus.NotAvailable, Verify(document).Pace.Status);
    }

    // ---- Copies ----

    [Fact]
    public void CopyWithoutThePrivateKeyFails()
    {
        SimulatedDocument genuine = Document();
        genuine.Build();
        SimulatedDocument copy = Document();
        copy.CardSecurity = SimulatedDocument.CreateCardSecurity(SignerKey.Private, Signer, genuine.ChipAuthenticationKeys[0].KeyPair.Public);

        (PaceChipAuthenticationResult pace, PassiveAuthenticationResult document) = Verify(copy);

        Assert.Equal(ChipProofStatus.Failed, pace.Status);
        Assert.Equal(SodSignatureStatus.Valid, pace.Signature);
        Assert.False(pace.IsChipOf(document));
    }

    /// <summary>EF.CardAccess is not signed: a copy can choose the generator so that the equation holds without the
    /// private key. PACE itself succeeds.</summary>
    [Fact]
    public void CopyThatChoosesTheGeneratorFails()
    {
        (PaceChipAuthenticationResult pace, PassiveAuthenticationResult document) =
            Verify(CopyWithForgedGenerator(), SimulatedChip.ChipFault.PaceCamForgedGenerator);

        Assert.Equal(SodSignatureStatus.Valid, pace.Signature);
        Assert.Equal(ChipProofStatus.Failed, pace.Status);
        Assert.False(pace.IsChipOf(document));
    }

    private static SimulatedDocument CopyWithForgedGenerator()
    {
        var genuineKey = (ECPublicKeyParameters)Ec().Public;
        ECDomainParameters domain = genuineKey.Parameters;
        SimulatedDocument copy = Document();
        copy.CardSecurity = SimulatedDocument.CreateCardSecurity(SignerKey.Private, Signer, genuineKey);
        copy.Pace.Clear();
        copy.Pace.Add(new SimulatedChip.PaceSupport(Cam, 32, new ECDomainParameters(domain.Curve, genuineKey.Q, domain.N, domain.H)));
        return copy;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ChipWithoutUsableDataFails(bool undecryptable)
    {
        Assert.Equal(ChipProofStatus.Failed, Verify(Document(), Fault(undecryptable)).Pace.Status);
    }

    private static SimulatedChip.ChipFault Fault(bool undecryptable) => undecryptable
        ? SimulatedChip.ChipFault.PaceCamUndecryptableChipAuthenticationData
        : SimulatedChip.ChipFault.PaceCamNoChipAuthenticationData;

    [Theory]
    [InlineData("")]
    [InlineData("3000")]
    [InlineData("FFFF")]
    public void ChipWithoutAReadableCardSecurityFails(string content)
    {
        SimulatedDocument document = Document();
        document.CardSecurity = Convert.FromHexString(content);

        PaceChipAuthenticationResult result = Verify(document).Pace;

        Assert.Equal(ChipProofStatus.Failed, result.Status);
        Assert.NotEqual(SodSignatureStatus.Valid, result.Signature);
    }

    // ---- The chip has the key, but whose is it? ----

    /// <summary>The chip has the private key of an EF.CardSecurity that is not good: the proof alone succeeds.</summary>
    [Theory]
    [InlineData("other content")]
    [InlineData("self-signed")]
    [InlineData("revoked")]
    [InlineData("other country")]
    public void KeyThatIsNotOfTheDocumentProvesNothing(string signedBy)
    {
        (SimulatedDocument simulated, CscaTrustStore store) = DocumentWithForeignKey(signedBy);

        (PaceChipAuthenticationResult pace, PassiveAuthenticationResult document) = Verify(simulated, trustStore: store);

        Assert.Equal(ChipProofStatus.Succeeded, pace.Status);
        Assert.True(document.IsAuthentic);
        Assert.False(pace.IsChipOf(document));
    }

    private static (SimulatedDocument Document, CscaTrustStore Store) DocumentWithForeignKey(string signedBy)
    {
        AsymmetricCipherKeyPair chipKey = Ec();
        AsymmetricCipherKeyPair key = Rsa();
        X509Certificate certificate = signedBy switch
        {
            "self-signed" => Csca("C=UT, O=Copy, CN=Copy", key).Certificate,
            "other country" => DocumentSigner(OtherCountry, key.Public),
            _ => DocumentSigner(Country, key.Public),
        };
        SimulatedDocument document = Document(chipKey: chipKey);
        document.CardSecurity = SimulatedDocument.CreateCardSecurity(key.Private, certificate, chipKey.Public);
        if (signedBy == "other content")
        {
            // The signature of a genuine file, on the key of the copy.
            var genuine = new CardSecurityFile(new MemoryStream(SimulatedDocument.CreateCardSecurity(key.Private, certificate, Ec().Public)));
            document.CardSecurity = new CardSecurityFile("SHA-256", "SHA256withRSA", [new ChipAuthenticationPublicKeyInfo(chipKey.Public)],
                genuine.GetEncryptedDigest(), certificate).GetEncoded();
        }
        X509Crl[] crls = signedBy == "revoked" ? [Crl(Country, revoked: certificate)] : [];
        return (document, new CscaTrustStore([Country.Certificate, OtherCountry.Certificate], crls));
    }

    [Fact]
    public void WithoutTrustedCertificatesTheChipIsNotProven()
    {
        (PaceChipAuthenticationResult pace, PassiveAuthenticationResult document) = Verify(Document(), trustStore: new CscaTrustStore([]));

        Assert.Equal(ChipProofStatus.Succeeded, pace.Status);
        Assert.False(pace.IsChipOf(document));
    }
}

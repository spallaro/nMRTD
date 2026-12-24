using nMRTD.Lds;
using nMRTD.Lds.Icao;
using nMRTD.SmartCards;
using nMRTD.Tests.Helpers;
using nMRTD.Verification;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using static nMRTD.Tests.EndToEnd.EndToEnd;
using static nMRTD.Tests.Helpers.TestPki;

namespace nMRTD.Tests.Verification;

/// <summary>Passive, Chip and Active Authentication (<c>nMRTD.Verification</c>) on genuine, altered and copied
/// simulated documents.</summary>
public class DocumentVerificationTests
{
    private const string Utopia = "C=UT, O=Utopia, CN=CSCA Utopia";

    private static readonly Issuer Country = Csca(Utopia, Rsa());
    private static readonly AsymmetricCipherKeyPair SignerKey = Rsa();
    private static readonly X509Certificate Signer = DocumentSigner(Country, SignerKey.Public);
    private static readonly CscaTrustStore Trusted = new([Country.Certificate]);

    private static SimulatedDocument Document() => new() { DocumentSignerKey = SignerKey.Private, DocumentSignerCertificate = Signer };

    private static (SODFile Sod, Dictionary<int, byte[]> DataGroups) Files(SimulatedDocument document)
    {
        document.Build();
        var dataGroups = new Dictionary<int, byte[]>();
        foreach (int number in new[] { 1, 2, 14, 15 })
        {
            if (document.Files.TryGetValue((short)(0x0100 + number), out byte[]? bytes))
            {
                dataGroups[number] = bytes;
            }
        }
        return (new SODFile(new MemoryStream(document.Files[PassportService.EF_SOD])), dataGroups);
    }

    // ---- Passive Authentication ----

    [Fact]
    public void GenuineDocumentIsAuthentic()
    {
        (SODFile sod, Dictionary<int, byte[]> dataGroups) = Files(Document());

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(sod, dataGroups, Trusted);

        Assert.True(result.IsAuthentic);
        Assert.All(result.DataGroups.Values, status => Assert.Equal(DataGroupHashStatus.Match, status));
        Assert.Equal([3], result.DataGroupsNotGiven);
        Assert.Equal("SHA-256", result.DigestAlgorithm);
        Assert.Equal(SodSignatureStatus.Valid, result.Signature);
        Assert.Equal("SHA256withRSA", result.SignatureAlgorithm);
        Assert.Null(result.SignatureDetail);
        Assert.Equal(Signer, result.DocumentSigner);
        Assert.Equal(DocumentSignerStatus.Trusted, result.DocumentSignerStatus);
        Assert.Same(Country.Certificate, result.Csca);
        Assert.Equal(RevocationStatus.NotChecked, result.Revocation);
        Assert.Equal("UTO", result.IssuingState);
        Assert.Equal(IssuingStateStatus.Match, result.IssuingStateStatus);
        Assert.True(result.IsDataGroupSigned(1));
        Assert.False(result.IsDataGroupSigned(3)); // not given
    }

    /// <summary>Anyone can make an EF.SOD with a certificate of their own.</summary>
    [Fact]
    public void WithoutTrustedCertificatesNothingIsAuthentic()
    {
        (SODFile sod, Dictionary<int, byte[]> dataGroups) = Files(Document());

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(sod, dataGroups);

        Assert.False(result.IsAuthentic);
        Assert.Equal(SodSignatureStatus.Valid, result.Signature);
        Assert.Equal(DocumentSignerStatus.NotChecked, result.DocumentSignerStatus);
        Assert.Equal(IssuingStateStatus.NotChecked, result.IssuingStateStatus);
        Assert.False(PassiveAuthentication.Verify(sod, dataGroups, new CscaTrustStore([])).IsAuthentic);
    }

    [Fact]
    public void DocumentSignedByAnotherCountryKeyIsNotAuthentic()
    {
        (SODFile sod, Dictionary<int, byte[]> dataGroups) = Files(new SimulatedDocument
        {
            DocumentSignerKey = SignerKey.Private,
            DocumentSignerCertificate = DocumentSigner(Csca(Utopia, Rsa()), SignerKey.Public),
        });

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(sod, dataGroups, Trusted);

        Assert.False(result.IsAuthentic);
        Assert.Equal(DocumentSignerStatus.Untrusted, result.DocumentSignerStatus);
        Assert.Null(result.Csca);
        Assert.NotNull(result.DocumentSignerDetail);
    }

    [Fact]
    public void AlteredDataGroupIsNotAuthentic()
    {
        (SODFile sod, Dictionary<int, byte[]> dataGroups) = Files(Document());
        dataGroups[1] = (byte[])dataGroups[1].Clone();
        dataGroups[1][^1] ^= 0x01;

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(sod, dataGroups, Trusted);

        Assert.False(result.IsAuthentic);
        Assert.Equal(DataGroupHashStatus.Mismatch, result.DataGroups[1]);
        Assert.Equal(DataGroupHashStatus.Match, result.DataGroups[2]);
        Assert.False(result.IsDataGroupSigned(1));
        Assert.True(result.IsDataGroupSigned(2));
    }

    [Fact]
    public void DataGroupThatNobodySignedIsNotAuthentic()
    {
        (SODFile sod, Dictionary<int, byte[]> dataGroups) = Files(Document());
        dataGroups[11] = [0x6B, 0x00];

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(sod, dataGroups, Trusted);

        Assert.False(result.IsAuthentic);
        Assert.Equal(DataGroupHashStatus.NotInSod, result.DataGroups[11]);
    }

    [Fact]
    public void NoDataGroupsIsNotAuthentic()
    {
        (SODFile sod, _) = Files(Document());

        Assert.False(PassiveAuthentication.Verify(sod, new Dictionary<int, byte[]>(), Trusted).IsAuthentic);
    }

    /// <summary>A copy that hides DG14 and DG15, to avoid Chip and Active Authentication, is noticed.</summary>
    [Fact]
    public void HiddenDataGroupsAreReported()
    {
        SimulatedDocument document = Document();
        document.ActiveAuthenticationKey = SimulatedDocument.RsaKey1024;
        (SODFile sod, Dictionary<int, byte[]> dataGroups) = Files(document);
        dataGroups.Remove(15);

        Assert.Equal([3, 15], PassiveAuthentication.Verify(sod, dataGroups, Trusted).DataGroupsNotGiven);
    }

    /// <summary>The certificate of a genuine signer with the signature of another key.</summary>
    [Fact]
    public void ForgedSignatureIsNotAuthentic()
    {
        (SODFile sod, Dictionary<int, byte[]> dataGroups) = Files(new SimulatedDocument
        {
            DocumentSignerKey = Rsa().Private,
            DocumentSignerCertificate = Signer,
        });

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(sod, dataGroups, Trusted);

        Assert.False(result.IsAuthentic);
        Assert.Equal(SodSignatureStatus.Invalid, result.Signature);
        Assert.Equal(DocumentSignerStatus.Trusted, result.DocumentSignerStatus);
        Assert.False(result.IsDataGroupSigned(1));
    }

    /// <summary>The hashes of EF.SOD changed after signing: the message digest attribute does not match.</summary>
    [Fact]
    public void AlteredHashesInTheSodAreNotAuthentic()
    {
        SimulatedDocument document = Document();
        (_, Dictionary<int, byte[]> dataGroups) = Files(document);
        byte[] hash = Org.BouncyCastle.Security.DigestUtilities.CalculateDigest("SHA-256", dataGroups[1]);
        byte[] sod = (byte[])document.Files[PassportService.EF_SOD].Clone();
        int position = Enumerable.Range(0, sod.Length - hash.Length).First(i => sod.AsSpan(i, hash.Length).SequenceEqual(hash));
        sod[position] ^= 0x01;

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(new SODFile(new MemoryStream(sod)), dataGroups, Trusted);

        Assert.False(result.IsAuthentic);
        Assert.Equal(SodSignatureStatus.Invalid, result.Signature);
        Assert.Equal(DataGroupHashStatus.Mismatch, result.DataGroups[1]);
    }

    [Theory]
    [InlineData(RevocationStatus.Revoked, false)]
    [InlineData(RevocationStatus.NotRevoked, true)]
    [InlineData(RevocationStatus.NoCrl, true)]
    [InlineData(RevocationStatus.CrlInvalid, true)]
    public void OnlyARevokedSignerIsNotAuthentic(RevocationStatus expected, bool isAuthentic)
    {
        (SODFile sod, Dictionary<int, byte[]> dataGroups) = Files(Document());
        X509Crl crl = expected switch
        {
            RevocationStatus.Revoked => Crl(Country, revoked: Signer),
            RevocationStatus.NotRevoked => Crl(Country),
            RevocationStatus.NoCrl => Crl(Csca("C=XX, CN=CSCA Elsewhere", Rsa())),
            _ => Crl(Csca(Utopia, Rsa())),
        };

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(sod, dataGroups, new CscaTrustStore([Country.Certificate], [crl]));

        Assert.Equal(expected, result.Revocation);
        Assert.NotNull(result.RevocationDetail);
        Assert.Equal(isAuthentic, result.IsAuthentic);
    }

    /// <summary>A trusted state cannot sign documents of another one. The codes of the MRZ have three letters and
    /// those of the certificates two, some in lower case; Germany has <c>D</c> alone in the MRZ.</summary>
    [Theory]
    [InlineData("UTO", "C=ut, CN=CSCA", IssuingStateStatus.Match)]
    [InlineData("UTO", "C=IT, CN=CSCA", IssuingStateStatus.Mismatch)]
    [InlineData("ITA", "C=IT, CN=CSCA", IssuingStateStatus.Match)]
    [InlineData("D", "C=DE, CN=CSCA", IssuingStateStatus.Match)]
    [InlineData("D", "C=DK, CN=CSCA", IssuingStateStatus.Mismatch)]
    [InlineData("RKS", "C=KS, CN=CSCA", IssuingStateStatus.Match)]
    [InlineData("EUE", "C=EU, CN=CSCA", IssuingStateStatus.Match)]
    [InlineData("GBD", "C=GB, CN=CSCA", IssuingStateStatus.Match)]
    [InlineData("ITA", "O=Nowhere, CN=CSCA", IssuingStateStatus.NotVerifiable)]
    [InlineData("QQQ", "C=IT, CN=CSCA", IssuingStateStatus.NotVerifiable)]
    [InlineData("XBA", "C=XX, CN=CSCA", IssuingStateStatus.NotVerifiable)]
    public void CscaMustBeOfTheIssuingState(string issuingState, string csca, IssuingStateStatus expected)
    {
        Issuer issuer = Csca(csca, Rsa());
        byte[] dg1 = new DG1File(MRZInfo.CreateTD3MRZInfo("P<", issuingState, "SPECIMEN", "TEST", "TST123456", "UTO",
            "800101", Gender.Female, "351231", "")).GetEncoded()!;
        var hashes = new Dictionary<int, byte[]> { [1] = Org.BouncyCastle.Security.DigestUtilities.CalculateDigest("SHA-256", dg1), [2] = new byte[32] };
        var sod = new SODFile("SHA-256", "SHA256withRSA", hashes, SignerKey.Private, DocumentSigner(issuer, SignerKey.Public));

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(
            sod, new Dictionary<int, byte[]> { [1] = dg1 }, new CscaTrustStore([issuer.Certificate]));

        Assert.Equal(DocumentSignerStatus.Trusted, result.DocumentSignerStatus);
        Assert.Equal(expected, result.IssuingStateStatus);
        Assert.Equal(expected == IssuingStateStatus.Match, result.IsAuthentic);
    }

    [Fact]
    public void WithoutDg1TheIssuingStateIsNotChecked()
    {
        (SODFile sod, Dictionary<int, byte[]> dataGroups) = Files(Document());
        dataGroups.Remove(1);

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(sod, dataGroups, Trusted);

        Assert.Equal(IssuingStateStatus.NotChecked, result.IssuingStateStatus);
        Assert.Null(result.IssuingState);
        Assert.Contains(1, result.DataGroupsNotGiven);
        Assert.True(result.IsAuthentic);
    }

    [Fact]
    public void PassiveAuthenticationNeedsItsArguments()
    {
        (SODFile sod, _) = Files(Document());

        Assert.Throws<ArgumentNullException>(() => PassiveAuthentication.Verify(null!, new Dictionary<int, byte[]>()));
        Assert.Throws<ArgumentNullException>(() => PassiveAuthentication.Verify(sod, null!));
    }

    // ---- Chip Authentication ----

    private static SimulatedDocument WithChipAuthentication()
    {
        SimulatedDocument document = Document();
        document.ChipAuthenticationKeys.Add(new SimulatedChip.CaKey(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128, SimulatedDocument.GenerateEc(13), 1));
        return document;
    }

    private static DG14File ReadDg14(PassportService service) => new(new MemoryStream(Read(service, PassportService.EF_DG14)));

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void GenuineChipPassesChipAuthentication(bool isSfiEnabled, bool readComBefore)
    {
        SimulatedChip chip = WithChipAuthentication().Build();
        PassportService service = Open(chip, isSfiEnabled);
        DoBac(service);
        DG14File dg14 = ReadDg14(service);
        if (readComBefore)
        {
            Read(service, PassportService.EF_COM);
        }

        ChipAuthenticationResult result = ChipAuthentication.Perform(service, dg14);

        Assert.Equal(ChipProofStatus.Succeeded, result.Status);
        Assert.Null(result.Error);
        Assert.Equal(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128, result.ProtocolInfo!.GetObjectIdentifier());
        Assert.NotNull(result.PublicKeyInfo);
        Assert.Same(service.GetWrapper(), result.Agreement!.Wrapper);
        // The chip itself answered in the new session, and the files can still be read.
        Assert.Contains(chip.Reads, read => read.Fid == PassportService.EF_COM && read.Session == chip.Session);
        Assert.Equal(chip.ApplicationFiles[PassportService.EF_COM], Read(service, PassportService.EF_COM));
        AssertDg1AndDg2(service, chip);
    }

    /// <summary>A copy has the genuine DG14 but not its private key. It must fail also if EF.COM was read before: the
    /// service then has EF.COM in memory, and reading it again would not ask the chip anything.</summary>
    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(true, false)]
    public void CopiedChipFailsChipAuthentication(bool readComBefore, bool shouldCheckMac)
    {
        SimulatedChip chip = WithChipAuthentication().Build();
        chip.ChipAuthenticationKeys.Clear();
        chip.ChipAuthenticationKeys.Add(new SimulatedChip.CaKey(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128, SimulatedDocument.GenerateEc(13), 1));
        PassportService service = Open(chip, shouldCheckMac: shouldCheckMac);
        DoBac(service);
        DG14File dg14 = ReadDg14(service);
        if (readComBefore)
        {
            Read(service, PassportService.EF_COM);
        }

        ChipAuthenticationResult result = ChipAuthentication.Perform(service, dg14);

        Assert.Equal(ChipProofStatus.Failed, result.Status);
        Assert.NotNull(result.Error);
    }

    /// <summary>Without the check of the MACs an answer does not show who sent it: even a genuine chip is not
    /// proved.</summary>
    [Fact]
    public void ChipAuthenticationWithoutTheMacCheckProvesNothing()
    {
        PassportService service = Open(WithChipAuthentication().Build(), shouldCheckMac: false);
        DoBac(service);

        ChipAuthenticationResult result = ChipAuthentication.Perform(service, ReadDg14(service));

        Assert.Equal(ChipProofStatus.NotVerifiable, result.Status);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public void ChipAuthenticationNotOffered()
    {
        PassportService service = Open(Document().Build());

        Assert.Equal(ChipProofStatus.NotAvailable, ChipAuthentication.Perform(service, null).Status);
        Assert.Equal(ChipProofStatus.NotAvailable, ChipAuthentication.Perform(service, new DG14File([new TerminalAuthenticationInfo()])).Status);
        Assert.Throws<ArgumentNullException>(() => ChipAuthentication.Perform(null!, null));
    }

    /// <summary>A lost connection says nothing about the chip: it is an exception, not a failed check.</summary>
    [Fact]
    public void LostConnectionIsAnException()
    {
        DG14File dg14;
        {
            SimulatedDocument document = WithChipAuthentication();
            document.Build();
            dg14 = new DG14File(new MemoryStream(document.Files[PassportService.EF_DG14]));
        }
        var service = new PassportService(new RemovedCard(), PassportService.NormalMaxTransceiveLength, PassportService.DefaultMaxBlocksize, false, true);

        Assert.ThrowsAny<CardServiceException>(() => ChipAuthentication.Perform(service, dg14));
        Assert.ThrowsAny<CardServiceException>(() => ActiveAuthentication.Perform(service, new DG15File(SimulatedDocument.RsaKey1024.Public)));
    }

    private sealed class RemovedCard : CardService
    {
        public override void Open() { }
        public override bool IsOpen => true;
        public override ResponseApdu Transmit(CommandApdu commandApdu) => throw new CardServiceException("removed");
        public override byte[] GetAtr() => [];
        public override bool IsConnectionLost(Exception exception) => true;
        public override void Close() { }
    }

    // ---- Active Authentication ----

    private static ActiveAuthenticationResult PerformActiveAuthentication(AsymmetricCipherKeyPair key, SimulatedChip.ChipFault fault = SimulatedChip.ChipFault.None)
    {
        SimulatedDocument document = Document();
        document.ActiveAuthenticationKey = key;
        SimulatedChip chip = document.Build();
        chip.Fault = fault;
        PassportService service = Open(chip);
        DoBac(service);
        var dg15 = new DG15File(new MemoryStream(Read(service, PassportService.EF_DG15)));
        DG14File? dg14 = chip.ApplicationFiles.ContainsKey(PassportService.EF_DG14) ? ReadDg14(service) : null;
        return ActiveAuthentication.Perform(service, dg15, dg14);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ActiveAuthenticationTellsACopy(bool rsa)
    {
        AsymmetricCipherKeyPair key = rsa ? SimulatedDocument.RsaKey1024 : SimulatedDocument.GenerateEc(13);

        Assert.Equal(new ActiveAuthenticationResult(ChipProofStatus.Succeeded, rsa ? "RSA ISO/IEC 9796-2, SHA-1" : "SHA256withECDSA"),
            PerformActiveAuthentication(key));
        Assert.Equal(ChipProofStatus.Failed, PerformActiveAuthentication(key, SimulatedChip.ChipFault.ActiveAuthenticationSignature).Status);
    }

    /// <summary>A copy that has DG15 but not its key, and answers the challenge with an error.</summary>
    [Fact]
    public void ChipThatRefusesToSignFailsActiveAuthentication()
    {
        var dg15 = new DG15File(SimulatedDocument.RsaKey1024.Public);
        PassportService service = Open(Document().Build());
        DoBac(service);

        ActiveAuthenticationResult result = ActiveAuthentication.Perform(service, dg15);

        Assert.Equal(ChipProofStatus.Failed, result.Status);
        Assert.IsAssignableFrom<CardServiceException>(result.Error);
    }

    [Fact]
    public void ActiveAuthenticationNotOffered()
    {
        PassportService service = Open(Document().Build());

        Assert.Equal(new ActiveAuthenticationResult(ChipProofStatus.NotAvailable), ActiveAuthentication.Perform(service, null));
        Assert.Throws<ArgumentNullException>(() => ActiveAuthentication.Perform(null!, null));
    }

    /// <summary>Answers that are not signatures at all fail: in particular one that is longer than the key, or a number
    /// larger than the modulus, for which Bouncy Castle throws.</summary>
    [Theory]
    [InlineData(0, 0x00)]
    [InlineData(1, 0xFF)]
    [InlineData(128, 0x00)]
    [InlineData(128, 0xFF)]
    [InlineData(129, 0xFF)]
    [InlineData(300, 0x5A)]
    public void AnswerThatIsNotASignatureFails(int length, int value)
    {
        byte[] response = Enumerable.Repeat((byte)value, length).ToArray();

        Assert.Equal(ChipProofStatus.Failed, ActiveAuthentication.Verify(SimulatedDocument.RsaKey1024.Public, null, new byte[8], response).Status);
        Assert.Equal(ChipProofStatus.Failed, ActiveAuthentication.Verify(
            SimulatedDocument.GenerateEc(13).Public, ActiveAuthenticationInfo.ECDSA_PLAIN_SHA256_OID, new byte[8], response).Status);
    }

    [Fact]
    public void AnswerThatCannotBeVerified()
    {
        AsymmetricKeyParameter ec = SimulatedDocument.GenerateEc(13).Public;

        Assert.Equal(ChipProofStatus.NotVerifiable, ActiveAuthentication.Verify(ec, null, new byte[8], new byte[64]).Status);
        Assert.Equal(ChipProofStatus.NotVerifiable, ActiveAuthentication.Verify(ec, "1.2.3", new byte[8], new byte[64]).Status);
        Assert.Equal(ChipProofStatus.NotVerifiable, ActiveAuthentication.Verify(SimulatedDocument.GenerateDh().Public, null, new byte[8], new byte[64]).Status);
    }

    [Fact]
    public void DocumentSignerWithDeeplyNestedEcdsaSignatureIsNotAuthentic()
    {
        // An ECDSA signature is a DER SEQUENCE{r,s} that Bouncy Castle decodes inside VerifySignature; a deeply
        // nested one would overflow the stack (uncatchable). Sign EF.SOD with ECDSA, then replace only the
        // SignerInfo signature with deep nesting, leaving the content and signed attributes intact so the check
        // reaches the signature. The guard must make this NotVerifiable, not crash the process.
        Issuer ecCsca = Csca("C=UT, O=Utopia, CN=CSCA Utopia EC", Ec(), "SHA256WITHECDSA");
        AsymmetricCipherKeyPair ecSignerKey = Ec();
        X509Certificate ecSigner = DocumentSigner(ecCsca, ecSignerKey.Public, "SHA256WITHECDSA");
        var document = new SimulatedDocument
        {
            DocumentSignerKey = ecSignerKey.Private,
            DocumentSignerCertificate = ecSigner,
            DocumentSignerAlgorithm = "SHA256withECDSA",
        };
        (_, Dictionary<int, byte[]> dataGroups) = Files(document);
        byte[] tampered = ReplaceSignerInfoSignature(document.Files[PassportService.EF_SOD], DeepNesting(5000));
        var sod = new SODFile(new MemoryStream(tampered));

        PassiveAuthenticationResult result = PassiveAuthentication.Verify(sod, dataGroups, new CscaTrustStore([ecCsca.Certificate]));

        Assert.Equal(SodSignatureStatus.NotVerifiable, result.Signature);
        Assert.False(result.IsAuthentic);
    }

    /// <summary>A run of indefinite-length nested SEQUENCEs (<c>30 80</c> per level).</summary>
    private static byte[] DeepNesting(int depth)
    {
        byte[] bytes = new byte[depth * 2];
        for (int i = 0; i < depth; i++)
        {
            bytes[2 * i] = 0x30;
            bytes[2 * i + 1] = 0x80;
        }
        return bytes;
    }

    /// <summary>Rebuilds a CMS SignedData, replacing only the single SignerInfo's signature (encryptedDigest).</summary>
    private static byte[] ReplaceSignerInfoSignature(byte[] sod, byte[] signature)
    {
        // EF.SOD is [APPLICATION 23] (0x77) wrapping a ContentInfo SEQUENCE { contentType OID, [0] EXPLICIT
        // content }; the SignedData is inside the [0] tag.
        var sodWrapper = (Asn1TaggedObject)Asn1Object.FromByteArray(sod);
        var contentInfo = (Asn1Sequence)sodWrapper.GetExplicitBaseObject().ToAsn1Object();
        var contentType = (DerObjectIdentifier)contentInfo[0];
        var signedData = Org.BouncyCastle.Asn1.Cms.SignedData.GetInstance(SignedDataUtil.GetObjectFromTaggedObject(contentInfo[1]));
        var signerInfo = Org.BouncyCastle.Asn1.Cms.SignerInfo.GetInstance(signedData.SignerInfos[0]);
        var tamperedSignerInfo = new Org.BouncyCastle.Asn1.Cms.SignerInfo(
            signerInfo.SignerID,
            signerInfo.DigestAlgorithm,
            signerInfo.AuthenticatedAttributes,
            signerInfo.DigestEncryptionAlgorithm,
            new DerOctetString(signature),
            signerInfo.UnauthenticatedAttributes);
        var tamperedSignedData = new Org.BouncyCastle.Asn1.Cms.SignedData(
            signedData.DigestAlgorithms,
            signedData.EncapContentInfo,
            signedData.Certificates,
            signedData.CRLs,
            new DerSet(new Asn1EncodableVector { tamperedSignerInfo }));
        var newContentInfo = new DerSequence(contentType, new DerTaggedObject(0, tamperedSignedData));
        return new DerTaggedObject(true, Asn1Tags.Application, 23, newContentInfo).GetEncoded();
    }
}

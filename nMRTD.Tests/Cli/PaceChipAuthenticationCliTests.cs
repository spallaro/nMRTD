using nMRTD.Cli;
using nMRTD.Lds;
using nMRTD.Tests.Cli;
using nMRTD.Tests.Helpers;
using nMRTD.Verification;
using Org.BouncyCastle.Crypto;
using static nMRTD.Tests.Helpers.TestPki;

namespace nMRTD.Tests.Verification;

/// <summary>The same in the command-line tool.</summary>
public partial class PaceChipAuthenticationTests
{
    private static ReadReport Read(SimulatedDocument document, SimulatedChip.ChipFault fault = SimulatedChip.ChipFault.None,
        CscaTrustStore? trustStore = null, bool skipPassiveAuthentication = false)
    {
        SimulatedChip chip = document.Build();
        chip.Fault = fault;
        return DocumentReaderTests.Run(chip, new AccessCredentials(AccessKeyMode.Can, null, SimulatedDocument.Can),
            skipPassiveAuthentication: skipPassiveAuthentication, trustStore: skipPassiveAuthentication ? null : trustStore ?? Trusted).Report;
    }

    [Fact]
    public void GenuineChipPassesInTheTool()
    {
        ReadReport report = Read(Document());

        Assert.Equal("succeeded", report.PaceChipAuthentication.Status);
        Assert.True(report.PaceChipAuthentication.KeyAuthenticated);
        Assert.Equal("EC [brainpoolP256r1]", report.PaceChipAuthentication.PublicKey);
        Assert.Equal("trusted", report.PaceChipAuthentication.Csca);
        Assert.Equal("match", report.PaceChipAuthentication.CountryCheck);
        Assert.Equal("succeeded", report.ChipAuthentication.Status);
        Assert.Empty(report.FailedChecks());
        Assert.Equal(ExitCodes.Success, report.ExitCode());
    }

    /// <summary>Such a chip also offers another mapping, which can come first: the tool chooses the one with the proof.</summary>
    [Fact]
    public void ToolPrefersChipAuthenticationMapping()
    {
        SimulatedDocument document = Document();
        document.Pace.Insert(0, new SimulatedChip.PaceSupport(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, BrainpoolP256));

        ReadReport report = Read(document);

        Assert.Equal(Cam, report.PaceProtocol);
        Assert.Equal("succeeded", report.PaceChipAuthentication.Status);
    }

    [Fact]
    public void ToolDoesNotReadCardSecurityWithOtherMappings()
    {
        SimulatedDocument document = Document(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128);
        SimulatedChip chip = document.Build();
        chip.MasterFiles[PassportService.EF_CARD_SECURITY] = [0x30, 0x00];

        ReadReport report = DocumentReaderTests.Run(chip, new AccessCredentials(AccessKeyMode.Can, null, SimulatedDocument.Can), trustStore: Trusted).Report;

        Assert.Equal("not-available", report.PaceChipAuthentication.Status);
        Assert.Equal(ExitCodes.Success, report.ExitCode());
        // The first file read after EF.CardAccess is not EF.CardSecurity.
        Assert.NotEqual(PassportService.EF_CARD_SECURITY, chip.Reads.First(read => read.Fid != PassportService.EF_CARD_ACCESS).Fid);
    }

    [Fact]
    public void ToolReportsACopyThatChoosesTheGenerator()
    {
        ReadReport report = Read(CopyWithForgedGenerator(), SimulatedChip.ChipFault.PaceCamForgedGenerator);

        Assert.Equal("PACE", report.AccessProtocol);
        Assert.Equal("valid", report.PaceChipAuthentication.Signature);
        Assert.Equal("failed", report.PaceChipAuthentication.Status);
        Assert.Equal(ExitCodes.ChipAuthenticationFailed, report.ExitCode());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ToolReportsMissingData(bool undecryptable)
    {
        Assert.Equal(ExitCodes.ChipAuthenticationFailed, Read(Document(), Fault(undecryptable)).ExitCode());
    }

    [Theory]
    [InlineData("")]
    [InlineData("3000")]
    public void ToolReportsAnUnreadableCardSecurity(string content)
    {
        SimulatedDocument document = Document();
        document.CardSecurity = Convert.FromHexString(content);

        ReadReport report = Read(document);

        Assert.Equal("failed", report.PaceChipAuthentication.Status);
        Assert.Equal(ExitCodes.ChipAuthenticationFailed, report.ExitCode());
    }

    [Theory]
    [InlineData("other content", ExitCodes.KeyNotAuthenticated)]
    [InlineData("self-signed", ExitCodes.DocumentSignerNotTrusted)]
    [InlineData("revoked", ExitCodes.DocumentSignerRevoked)]
    [InlineData("other country", ExitCodes.IssuingStateMismatch)]
    public void ToolReportsAKeyThatIsNotOfTheDocument(string signedBy, int exitCode)
    {
        (SimulatedDocument document, CscaTrustStore store) = DocumentWithForeignKey(signedBy);

        ReadReport report = Read(document, trustStore: store);

        Assert.Equal("succeeded", report.PaceChipAuthentication.Status);
        Assert.Equal(exitCode, report.ExitCode());
        Assert.Single(report.FailedChecks());
    }

    /// <summary>A signature algorithm that is not supported leaves the key without proof.</summary>
    [Fact]
    public void UnsupportedSignatureIsNotAPass()
    {
        AsymmetricCipherKeyPair chipKey = Ec();
        SimulatedDocument document = Document(chipKey: chipKey);
        AsymmetricCipherKeyPair key = Ec(); // The certificate has an EC key, the signature says RSA.
        document.CardSecurity = new CardSecurityFile("SHA-256", "SHA256withRSA", [new ChipAuthenticationPublicKeyInfo(chipKey.Public)],
            new byte[64], DocumentSigner(Country, key.Public)).GetEncoded();

        ReadReport report = Read(document);

        Assert.Equal("error", report.PaceChipAuthentication.Signature);
        Assert.Equal([ExitCodes.KeyNotAuthenticated, ExitCodes.PassiveAuthenticationNotVerifiable], report.FailedChecks().Select(check => check.Code));
    }

    [Fact]
    public void SkippedPassiveAuthenticationLeavesOnlyTheProof()
    {
        AsymmetricCipherKeyPair chipKey = Ec();
        SimulatedDocument document = Document(chipKey: chipKey);
        document.CardSecurity = new CardSecurityFile("SHA-256", "SHA256withRSA", [new ChipAuthenticationPublicKeyInfo(chipKey.Public)],
            new byte[256], Signer).GetEncoded();

        ReadReport report = Read(document, skipPassiveAuthentication: true);

        Assert.Equal("succeeded", report.PaceChipAuthentication.Status);
        Assert.False(report.PaceChipAuthentication.KeyAuthenticated);
        Assert.Equal(ExitCodes.Success, report.ExitCode());
    }

    [Fact]
    public void SharedResultHasNoNames()
    {
        ReadReport report = Read(Document());

        string Json(bool share)
        {
            using var output = new MemoryStream();
            ReportOutput.Write(report, new OutputOptions(Share: share), OutputFormat.Json, output);
            return System.Text.Encoding.UTF8.GetString(output.ToArray());
        }

        Assert.Contains("paceChipAuthentication", Json(share: true));
        Assert.Contains("Utopia", Json(share: false));
        Assert.DoesNotContain("Utopia", Json(share: true));
    }
}

using nMRTD.Cli;
using nMRTD.Tests.Helpers;
using nMRTD.Verification;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using static nMRTD.Tests.Helpers.TestPki;

namespace nMRTD.Tests.Cli;

/// <summary>The command-line tool with trusted CSCA certificates and CRLs (<c>--csca</c>), on the simulated chip.</summary>
public sealed class DocumentReaderCscaTests
{
    private const string Utopia = "C=UT, O=Utopia, CN=CSCA Utopia";

    /// <summary>The whole flow on the simulated chip, with an EF.SOD signed by a Document Signer of a test CSCA.</summary>
    [Theory]
    [InlineData(true, "trusted")]
    [InlineData(false, "untrusted")]
    public void DocumentReaderChecksTheDocumentSigner(bool trustTheCsca, string expected)
    {
        Issuer csca = Csca(Utopia, Rsa());
        AsymmetricCipherKeyPair signerKey = Rsa();
        var document = new SimulatedDocument
        {
            DocumentSignerKey = signerKey.Private,
            DocumentSignerCertificate = DocumentSigner(csca, signerKey.Public),
        };
        var store = new CscaTrustStore(trustTheCsca ? [csca.Certificate] : [Csca(Utopia, Rsa()).Certificate]);

        (ReadReport report, StringWriter log) = DocumentReaderTests.Run(document.Build(), new AccessCredentials(AccessKeyMode.Mrz,
            new BacKey(SimulatedDocument.DocumentNumber, SimulatedDocument.DateOfBirth, SimulatedDocument.DateOfExpiry), null), trustStore: store);

        Assert.Equal("valid", report.PassiveAuthentication.Signature);
        Assert.Equal(expected, report.PassiveAuthentication.Csca);
        Assert.Equal(trustTheCsca ? ExitCodes.Success : ExitCodes.DocumentSignerNotTrusted, report.ExitCode());
        Assert.True(report.PassiveAuthentication.SignerCertificateValidNow);
        Assert.Contains(trustTheCsca ? "revocation is not checked: no certificate revocation list" : "Revocation is not checked: the Document Signer certificate is not trusted", log.ToString());
        Assert.Equal("not-checked", report.PassiveAuthentication.Revocation);
        if (trustTheCsca)
        {
            Assert.Contains("CN=CSCA Utopia", report.PassiveAuthentication.CscaSubject);
        }
    }

    /// <summary>The whole flow: a revoked Document Signer fails with -46; without a CRL revocation is not
    /// checked.</summary>
    [Theory]
    [InlineData("revoked", ExitCodes.DocumentSignerRevoked)]
    [InlineData("not-revoked", ExitCodes.Success)]
    [InlineData("not-checked", ExitCodes.Success)]
    [InlineData("revoked", ExitCodes.DocumentSignerRevoked, true)]
    [InlineData("not-revoked", ExitCodes.Success, true)]
    public void DocumentReaderChecksTheRevocation(string revocation, int exitCode, bool cscaRenamed = false)
    {
        Issuer csca = Csca(Utopia, Rsa());
        AsymmetricCipherKeyPair signerKey = Rsa();
        X509Certificate signer = DocumentSigner(csca, signerKey.Public);
        var document = new SimulatedDocument { DocumentSignerKey = signerKey.Private, DocumentSignerCertificate = signer };
        Issuer crlIssuer = cscaRenamed ? Csca(Utopia + " 2", Rsa()) : csca;
        X509Certificate[] trusted = cscaRenamed ? [csca.Certificate, crlIssuer.Certificate, Link(csca, crlIssuer)] : [csca.Certificate];
        X509Crl[] crls = revocation switch
        {
            "revoked" => [Crl(crlIssuer, revoked: signer)],
            "not-revoked" => [Crl(crlIssuer)],
            _ => [],
        };

        (ReadReport report, StringWriter log) = DocumentReaderTests.Run(document.Build(), new AccessCredentials(AccessKeyMode.Mrz,
            new BacKey(SimulatedDocument.DocumentNumber, SimulatedDocument.DateOfBirth, SimulatedDocument.DateOfExpiry), null),
            trustStore: new CscaTrustStore(trusted, crls));

        Assert.Equal("trusted", report.PassiveAuthentication.Csca);
        Assert.Equal(revocation, report.PassiveAuthentication.Revocation);
        Assert.Equal(exitCode, report.ExitCode());
        if (revocation == "revoked")
        {
            Assert.Equal([new FailedCheck(ExitCodes.DocumentSignerRevoked, "Document Signer certificate is revoked")], report.FailedChecks());
        }
        if (revocation == "not-checked")
        {
            Assert.Contains("revocation is not checked", log.ToString());
        }
    }

    /// <summary>A document of Utopia signed by another country, which is trusted too.</summary>
    [Theory]
    [InlineData(Utopia, "match", ExitCodes.Success)]
    [InlineData("C=IT, O=Italy, CN=CSCA Italy", "mismatch", ExitCodes.IssuingStateMismatch)]
    [InlineData("O=Nowhere, CN=CSCA", "not-verifiable", ExitCodes.Success)]
    public void CscaOfAnotherCountryFails(string cscaName, string expected, int exitCode)
    {
        Issuer csca = Csca(cscaName, Rsa());
        AsymmetricCipherKeyPair signerKey = Rsa();
        var document = new SimulatedDocument
        {
            DocumentSignerKey = signerKey.Private,
            DocumentSignerCertificate = DocumentSigner(csca, signerKey.Public),
        };
        var mrz = new AccessCredentials(AccessKeyMode.Mrz,
            new BacKey(SimulatedDocument.DocumentNumber, SimulatedDocument.DateOfBirth, SimulatedDocument.DateOfExpiry), null);

        (ReadReport report, _) = DocumentReaderTests.Run(document.Build(), mrz, trustStore: new CscaTrustStore([csca.Certificate]));

        Assert.Equal("trusted", report.PassiveAuthentication.Csca);
        Assert.Equal(expected, report.PassiveAuthentication.IssuingStateCheck);
        Assert.Equal(exitCode, report.ExitCode());
    }
}

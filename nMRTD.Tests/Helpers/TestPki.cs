using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Icao;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace nMRTD.Tests.Helpers;

/// <summary>
/// A throwaway passive authentication PKI built at run time (no certificate files in the repository):
/// Country Signing CAs and Document Signer certificates issued by them, and ICAO CSCA master lists.
/// </summary>
internal static class TestPki
{
    public sealed record Issuer(AsymmetricCipherKeyPair KeyPair, X509Certificate Certificate);

    private static readonly SecureRandom Random = new();
    private static long serial = 1000;

    public static readonly DateTime Now = DateTime.UtcNow;

    public static AsymmetricCipherKeyPair Rsa(int bits = 2048)
    {
        var generator = new RsaKeyPairGenerator();
        generator.Init(new KeyGenerationParameters(Random, bits));
        return generator.GenerateKeyPair();
    }

    public static AsymmetricCipherKeyPair Ec() => SimulatedDocument.GenerateEc(13); // brainpoolP256r1

    /// <summary>A self-signed CSCA certificate with a subject key identifier.</summary>
    public static Issuer Csca(string subject, AsymmetricCipherKeyPair keyPair, string signatureAlgorithm = "SHA256WITHRSA",
        DateTime? notBefore = null, DateTime? notAfter = null, byte[]? rawSubjectKeyIdentifier = null)
    {
        var name = new X509Name(subject);
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(Interlocked.Increment(ref serial)));
        generator.SetIssuerDN(name);
        generator.SetSubjectDN(name);
        generator.SetNotBefore(notBefore ?? Now.AddYears(-5));
        generator.SetNotAfter(notAfter ?? Now.AddYears(10));
        generator.SetPublicKey(keyPair.Public);
        generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(0));
        if (rawSubjectKeyIdentifier != null)
        {
            return new Issuer(keyPair, WithRawSubjectKeyIdentifier(name, keyPair, signatureAlgorithm, notBefore, notAfter, rawSubjectKeyIdentifier));
        }
        generator.AddExtension(X509Extensions.SubjectKeyIdentifier, false, X509ExtensionUtilities.CreateSubjectKeyIdentifier(keyPair.Public));
        return new Issuer(keyPair, generator.Generate(new Asn1SignatureFactory(signatureAlgorithm, keyPair.Private)));
    }

    /// <summary>A self-signed CSCA certificate whose subject key identifier extension holds
    /// <paramref name="rawExtensionValue"/> as it is (the certificate generator would wrap it in an OCTET STRING).</summary>
    private static X509Certificate WithRawSubjectKeyIdentifier(X509Name name, AsymmetricCipherKeyPair keyPair, string signatureAlgorithm,
        DateTime? notBefore, DateTime? notAfter, byte[] rawExtensionValue)
    {
        var signatureFactory = new Asn1SignatureFactory(signatureAlgorithm, keyPair.Private);
        var tbs = new V3TbsCertificateGenerator();
        tbs.SetSerialNumber(new DerInteger(Interlocked.Increment(ref serial)));
        tbs.SetIssuer(name);
        tbs.SetSubject(name);
        tbs.SetStartDate(new Org.BouncyCastle.Asn1.X509.Time(notBefore ?? Now.AddYears(-5)));
        tbs.SetEndDate(new Org.BouncyCastle.Asn1.X509.Time(notAfter ?? Now.AddYears(10)));
        tbs.SetSubjectPublicKeyInfo(Org.BouncyCastle.X509.SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keyPair.Public));
        tbs.SetSignature((AlgorithmIdentifier)signatureFactory.AlgorithmDetails);
        var extensions = new Dictionary<DerObjectIdentifier, X509Extension>
        {
            [X509Extensions.BasicConstraints] = new X509Extension(true, new DerOctetString(new BasicConstraints(0))),
            [X509Extensions.SubjectKeyIdentifier] = new X509Extension(false, new DerOctetString(rawExtensionValue)),
        };
        tbs.SetExtensions(new X509Extensions(extensions));
        TbsCertificateStructure tbsCertificate = tbs.GenerateTbsCertificate();
        Org.BouncyCastle.Crypto.IStreamCalculator<Org.BouncyCastle.Crypto.IBlockResult> calculator = signatureFactory.CreateCalculator();
        using (Stream stream = calculator.Stream)
        {
            byte[] encoded = tbsCertificate.GetDerEncoded();
            stream.Write(encoded, 0, encoded.Length);
        }
        byte[] signature = calculator.GetResult().Collect();
        return new X509Certificate(new X509CertificateStructure(tbsCertificate, (AlgorithmIdentifier)signatureFactory.AlgorithmDetails, new DerBitString(signature)));
    }

    /// <summary>A Document Signer certificate issued by <paramref name="csca"/>, with an authority key identifier.</summary>
    public static X509Certificate DocumentSigner(Issuer csca, AsymmetricKeyParameter publicKey, string signatureAlgorithm = "SHA256WITHRSA",
        DateTime? notBefore = null, DateTime? notAfter = null, bool authorityKeyId = true, Action<X509V3CertificateGenerator>? customize = null)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(Interlocked.Increment(ref serial)));
        generator.SetIssuerDN(csca.Certificate.SubjectDN);
        generator.SetSubjectDN(new X509Name("C=UT, O=Utopia, CN=Document Signer " + serial));
        generator.SetNotBefore(notBefore ?? Now.AddMonths(-1));
        generator.SetNotAfter(notAfter ?? Now.AddYears(5));
        generator.SetPublicKey(publicKey);
        if (authorityKeyId)
        {
            generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(csca.KeyPair.Public));
        }
        customize?.Invoke(generator);
        return generator.Generate(new Asn1SignatureFactory(signatureAlgorithm, csca.KeyPair.Private));
    }

    /// <summary>A link certificate: from the name and key of <paramref name="from"/> to those of <paramref name="to"/>
    /// (signed with <paramref name="signedWith"/> instead, if given).</summary>
    public static X509Certificate Link(Issuer from, Issuer to, Issuer? signedWith = null)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(Interlocked.Increment(ref serial)));
        generator.SetIssuerDN(from.Certificate.SubjectDN);
        generator.SetSubjectDN(to.Certificate.SubjectDN);
        generator.SetNotBefore(Now.AddYears(-1));
        generator.SetNotAfter(Now.AddYears(5));
        generator.SetPublicKey(to.KeyPair.Public);
        generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(0));
        return generator.Generate(new Asn1SignatureFactory("SHA256WITHRSA", (signedWith ?? from).KeyPair.Private));
    }

    /// <summary>A CRL without entries whose issuer alternative name has <paramref name="previousName"/>.</summary>
    public static X509Crl CrlWithPreviousName(Issuer csca, X509Name previousName)
    {
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(csca.Certificate.SubjectDN);
        generator.SetThisUpdate(Now.AddDays(-1));
        generator.SetNextUpdate(Now.AddMonths(3));
        generator.AddExtension(X509Extensions.IssuerAlternativeName, false,
            new GeneralNames([new GeneralName(GeneralName.Rfc822Name, "csca@example.org"), new GeneralName(previousName)]));
        return generator.Generate(new Asn1SignatureFactory("SHA256WITHRSA", csca.KeyPair.Private));
    }

    /// <summary>A certificate revocation list issued and signed by <paramref name="csca"/>, revoking
    /// <paramref name="revoked"/> (each with the key compromise reason, revoked a week ago).</summary>
    public static X509Crl Crl(Issuer csca, DateTime? thisUpdate = null, DateTime? nextUpdate = null, params X509Certificate[] revoked)
    {
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(csca.Certificate.SubjectDN);
        generator.SetThisUpdate(thisUpdate ?? Now.AddDays(-1));
        generator.SetNextUpdate(nextUpdate ?? Now.AddMonths(3));
        foreach (X509Certificate certificate in revoked)
        {
            generator.AddCrlEntry(certificate.SerialNumber, Now.AddDays(-7), CrlReason.KeyCompromise);
        }
        generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(csca.KeyPair.Public));
        return generator.Generate(new Asn1SignatureFactory("SHA256WITHRSA", csca.KeyPair.Private));
    }

    /// <summary>A CRL with one more extension.</summary>
    public static X509Crl CrlWithExtension(Issuer csca, DerObjectIdentifier oid, bool critical, Asn1Encodable value, DateTime thisUpdate, params X509Certificate[] revoked)
    {
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(csca.Certificate.SubjectDN);
        generator.SetThisUpdate(thisUpdate);
        generator.SetNextUpdate(Now.AddMonths(3));
        foreach (X509Certificate certificate in revoked)
        {
            generator.AddCrlEntry(certificate.SerialNumber, Now.AddDays(-7), CrlReason.KeyCompromise);
        }
        generator.AddExtension(oid, critical, value);
        return generator.Generate(new Asn1SignatureFactory("SHA256WITHRSA", csca.KeyPair.Private));
    }

    /// <summary>An ICAO CSCA master list (CMS SignedData with content type id-icao-cscaMasterList). It carries
    /// no signer: the trust store does not check the signature of a master list.</summary>
    public static byte[] MasterList(params X509Certificate[] certificates)
    {
        var list = new CscaMasterList(certificates.Select(c => c.CertificateStructure).ToArray());
        var content = new ContentInfo(IcaoObjectIdentifiers.IdIcaoCscaMasterList, new DerOctetString(list.GetEncoded(Asn1Encodable.Der)));
        var signedData = new SignedData(new DerSet(), content, null, null, new DerSet());
        return new ContentInfo(CmsObjectIdentifiers.SignedData, signedData).GetEncoded(Asn1Encodable.Der);
    }
}

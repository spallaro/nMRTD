using System.IO;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Eac;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using nMRTD.Io;
using nMRTD.Lds;
using nMRTD.Lds.Icao;
using nMRTD.Tests.Helpers;

namespace nMRTD.Tests;

/// <summary>
/// Regression tests for the guard against deeply nested ASN.1 from the chip. Before the guard, a file
/// of nested constructed objects overflowed the stack inside Bouncy Castle, which tears down the whole
/// process with an uncatchable <c>StackOverflowException</c>. If that regressed, these tests would
/// crash the test host, which still fails the build.
/// </summary>
public class Asn1DepthTests
{
    /// <summary>A run of indefinite-length nested SEQUENCEs (<c>30 80</c> per level), the cheapest deep nesting.</summary>
    private static byte[] IndefiniteNesting(int depth)
    {
        byte[] bytes = new byte[depth * 2];
        for (int i = 0; i < depth; i++)
        {
            bytes[2 * i] = 0x30;
            bytes[2 * i + 1] = 0x80;
        }
        return bytes;
    }

    /// <summary>A complete definite-length object: <paramref name="depth"/> nested SEQUENCEs around a NULL.</summary>
    private static byte[] DefiniteNesting(int depth)
    {
        byte[] current = [0x05, 0x00];
        for (int i = 0; i < depth; i++)
        {
            int length = current.Length;
            byte[] wrapped = new byte[length + 6];
            wrapped[0] = 0x30;
            wrapped[1] = 0x84;
            wrapped[2] = (byte)(length >> 24);
            wrapped[3] = (byte)(length >> 16);
            wrapped[4] = (byte)(length >> 8);
            wrapped[5] = (byte)length;
            current.CopyTo(wrapped, 6);
            current = wrapped;
        }
        return current;
    }

    /// <summary><paramref name="depth"/> nested SEQUENCEs, each with a non-minimal 5-octet (leading-zero) length.</summary>
    private static byte[] LeadingZeroLengthNesting(int depth)
    {
        byte[] current = [0x05, 0x00];
        for (int i = 0; i < depth; i++)
        {
            int length = current.Length;
            byte[] wrapped = new byte[length + 7];
            wrapped[0] = 0x30;
            wrapped[1] = 0x85;
            wrapped[2] = 0x00;
            wrapped[3] = (byte)(length >> 24);
            wrapped[4] = (byte)(length >> 16);
            wrapped[5] = (byte)(length >> 8);
            wrapped[6] = (byte)length;
            current.CopyTo(wrapped, 7);
            current = wrapped;
        }
        return current;
    }

    [Fact]
    public void NonMinimalLengthOctetsDoNotBypassTheLimit()
    {
        // A pass-through scanner that rejected >4 length octets would miss this; the guard must still count it.
        Assert.Throws<Asn1TooDeepException>(() => Asn1Depth.EnsureDepth(LeadingZeroLengthNesting(Asn1Depth.MaxDepth + 1)));
    }

    [Fact]
    public void ChildrenThatOverrunTheirParentDoNotBypassTheLimit()
    {
        // Each level declares 0x7FFF bytes of content it does not have; depth is still counted at every opening.
        using var ms = new MemoryStream();
        for (int i = 0; i < Asn1Depth.MaxDepth + 1; i++)
        {
            ms.Write([0x30, 0x82, 0x7F, 0xFF]);
        }
        Assert.Throws<Asn1TooDeepException>(() => Asn1Depth.EnsureDepth(ms.ToArray()));
    }

    [Fact]
    public void NestingUpToTheLimitIsAccepted()
    {
        // Exactly MaxDepth nested SEQUENCEs: the depth gate lets it through (it fails later, or not, on its own merits).
        Asn1Depth.EnsureDepth(DefiniteNesting(Asn1Depth.MaxDepth));
    }

    [Fact]
    public void NestingBeyondTheLimitIsRejected()
    {
        Assert.Throws<Asn1TooDeepException>(() => Asn1Depth.EnsureDepth(DefiniteNesting(Asn1Depth.MaxDepth + 1)));
    }

    [Fact]
    public void DeepIndefiniteNestingIsRejected()
    {
        Assert.Throws<Asn1TooDeepException>(() => Asn1Depth.EnsureDepth(IndefiniteNesting(5000)));
    }

    [Fact]
    public void TheExceptionIsAnIOException()
    {
        // So that the existing handlers for malformed files catch it too.
        Assert.IsAssignableFrom<IOException>(new Asn1TooDeepException(Asn1Depth.MaxDepth));
    }

    [Fact]
    public void MalformedButShallowDataIsLeftToTheRealParser()
    {
        // EnsureDepth only ever adds a depth refusal; a truncated-but-shallow buffer passes it silently.
        Asn1Depth.EnsureDepth([0x30, 0x05, 0x02, 0x01]); // SEQUENCE claiming 5 bytes, truncated
    }

    [Fact]
    public void ReadObjectReturnsNullAtEndOfStream()
    {
        using var stream = new MemoryStream([]);
        Assert.Null(Asn1Depth.ReadObject(stream));
    }

    [Fact]
    public void ReadObjectReadsExactlyOneObjectAndLeavesTheRest()
    {
        // Two objects back to back: NULL (05 00) then a one-byte INTEGER (02 01 07).
        using var stream = new MemoryStream([0x05, 0x00, 0x02, 0x01, 0x07]);

        byte[]? first = Asn1Depth.ReadObject(stream);
        Assert.Equal([0x05, 0x00], first);

        byte[]? second = Asn1Depth.ReadObject(stream);
        Assert.Equal([0x02, 0x01, 0x07], second);

        Assert.Null(Asn1Depth.ReadObject(stream));
    }

    [Fact]
    public void ReadObjectRejectsDeepNesting()
    {
        using var stream = new MemoryStream(IndefiniteNesting(5000));
        Assert.Throws<Asn1TooDeepException>(() => Asn1Depth.ReadObject(stream));
    }

    [Fact]
    public void ReadObjectDoesNotAllocateFromAnOversizedDeclaredLength()
    {
        // OCTET STRING declaring 100 MB over a stream that holds only 4 bytes: must end in EndOfStream, not OOM.
        using var stream = new MemoryStream([0x04, 0x84, 0x05, 0xF5, 0xE1, 0x00, 0x01, 0x02, 0x03, 0x04]);
        Assert.Throws<EndOfStreamException>(() => Asn1Depth.ReadObject(stream));
    }

    [Fact]
    public void CardAccessFileRejectsDeepNestingWithoutCrashing()
    {
        // EF.CardAccess is read before PACE, so this is the unauthenticated case.
        Assert.Throws<Asn1TooDeepException>(() => new CardAccessFile(new MemoryStream(IndefiniteNesting(5000))));
    }

    [Fact]
    public void ReadSignedDataRejectsDeepNestingWithoutCrashing()
    {
        Assert.Throws<Asn1TooDeepException>(() => SignedDataUtil.ReadSignedData(new MemoryStream(IndefiniteNesting(5000))));
    }

    [Fact]
    public void CardAccessKeyWithDeepNestingDoesNotCrash()
    {
        // The public key is ASN.1 inside a bit string that the outer scan treats as opaque; without the guard,
        // PublicKeyFactory re-parsing it overflows the stack (uncatchable) while reading EF.CardAccess, before PACE.
        // A SubjectPublicKeyInfo whose key bit string is 5000 nested SEQUENCEs, in a ChipAuthenticationPublicKeyInfo.
        var subjectPublicKeyInfo = new SubjectPublicKeyInfo(
            new AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption),
            new DerBitString(IndefiniteNesting(5000)));
        var securityInfo = new DerSequence(EacObjectIdentifiers.id_PK_DH, subjectPublicKeyInfo.ToAsn1Object());
        byte[] cardAccess = new DerSet(new Asn1EncodableVector { securityInfo }).GetDerEncoded();

        // Reaching here without crashing is the test; the malformed security info is skipped.
        var file = new CardAccessFile(new MemoryStream(cardAccess));
        Assert.Empty(file.GetSecurityInfos());
    }

    [Fact]
    public void DocumentSignerCertificateWithDeepKeyDoesNotCrash()
    {
        // The Document Signer certificate embedded in EF.SOD is attacker-controlled. Its public key is ASN.1
        // inside a bit string that Bouncy Castle re-parses lazily during verification (GetPublicKey); without
        // the guard a deeply nested key overflows the stack (uncatchable). Build a certificate structure whose
        // key bit string is 5000 nested SEQUENCEs and confirm DecodeCertificate rejects it as an IOException.
        var sigAlg = new AlgorithmIdentifier(PkcsObjectIdentifiers.Sha256WithRsaEncryption, DerNull.Instance);
        var tbs = new DerSequence(
            new DerTaggedObject(true, 0, new DerInteger(2)),
            new DerInteger(1),
            sigAlg,
            new X509Name("CN=t"),
            new DerSequence(new DerUtcTime("250101000000Z"), new DerUtcTime("350101000000Z")),
            new X509Name("CN=t"),
            new DerSequence(
                new AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption, DerNull.Instance),
                new DerBitString(IndefiniteNesting(5000))));
        var certificate = X509CertificateStructure.GetInstance(new DerSequence(tbs, sigAlg, new DerBitString(new byte[] { 0 })));

        Assert.Throws<Asn1TooDeepException>(() => SignedDataUtil.DecodeCertificate(certificate));
    }

    [Theory]
    [InlineData("2.5.29.19")] // BasicConstraints: Bouncy Castle parses it eagerly in the certificate constructor
    [InlineData("2.5.29.15")] // KeyUsage: also parsed eagerly
    [InlineData("2.5.29.14")] // SubjectKeyIdentifier: parsed lazily, when the extension is read
    public void DocumentSignerCertificateWithDeepExtensionDoesNotCrash(string oid)
    {
        // An extension value is an OCTET STRING whose content Bouncy Castle parses as ASN.1; for some extensions
        // in the certificate constructor, for others only when the extension is read. Without the guard a deeply
        // nested value overflows the stack. A shallow public key keeps the key guard from firing first, so this
        // exercises the extension path. Extensions are [3] EXPLICIT SEQUENCE OF Extension.
        var sigAlg = new AlgorithmIdentifier(PkcsObjectIdentifiers.Sha256WithRsaEncryption, DerNull.Instance);
        var spki = new DerSequence(
            new AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption, DerNull.Instance),
            new DerBitString(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 }));
        var extensions = new DerTaggedObject(true, 3, new DerSequence(new Asn1EncodableVector
        {
            new DerSequence(new DerObjectIdentifier(oid), new DerOctetString(IndefiniteNesting(5000))),
        }));
        var tbs = new DerSequence(
            new DerTaggedObject(true, 0, new DerInteger(2)),
            new DerInteger(1),
            sigAlg,
            new X509Name("CN=t"),
            new DerSequence(new DerUtcTime("250101000000Z"), new DerUtcTime("350101000000Z")),
            new X509Name("CN=t"),
            spki,
            extensions);
        var certificate = X509CertificateStructure.GetInstance(new DerSequence(tbs, sigAlg, new DerBitString(new byte[] { 0 })));

        Assert.Throws<Asn1TooDeepException>(() => SignedDataUtil.DecodeCertificate(certificate));
    }

    [Fact]
    public void DocumentSignerCertificateWithDeepSignatureDoesNotCrash()
    {
        // A DSA/ECDSA signature on the certificate is ASN.1 that Bouncy Castle decodes when the certificate is
        // verified against its issuer; without the guard a deeply nested one overflows the stack. The signature
        // bit string is 5000 nested SEQUENCEs; a shallow key and an ECDSA signature algorithm reach the guard.
        var ecdsaAlg = new AlgorithmIdentifier(new DerObjectIdentifier("1.2.840.10045.4.3.2")); // ecdsa-with-SHA256
        var spki = new DerSequence(
            new AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption, DerNull.Instance),
            new DerBitString(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 }));
        var tbs = new DerSequence(
            new DerTaggedObject(true, 0, new DerInteger(2)),
            new DerInteger(1),
            ecdsaAlg,
            new X509Name("CN=t"),
            new DerSequence(new DerUtcTime("250101000000Z"), new DerUtcTime("350101000000Z")),
            new X509Name("CN=t"),
            spki);
        var certificate = X509CertificateStructure.GetInstance(new DerSequence(tbs, ecdsaAlg, new DerBitString(IndefiniteNesting(5000))));

        Assert.Throws<Asn1TooDeepException>(() => SignedDataUtil.DecodeCertificate(certificate));
    }

    [Fact]
    public void DeeplyNestedEmbeddedCertificateIsSkippedNotDecoded()
    {
        // GetCertificates decodes each embedded certificate and skips the ones that fail; a deeply nested key must
        // make it fail cleanly, not overflow the stack while reading the signed data. The malformed one is dropped.
        var spki = new DerSequence(
            new AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption, DerNull.Instance),
            new DerBitString(IndefiniteNesting(5000)));
        var sigAlg = new AlgorithmIdentifier(PkcsObjectIdentifiers.Sha256WithRsaEncryption, DerNull.Instance);
        var tbs = new DerSequence(
            new DerTaggedObject(true, 0, new DerInteger(2)),
            new DerInteger(1),
            sigAlg,
            new X509Name("CN=t"),
            new DerSequence(new DerUtcTime("250101000000Z"), new DerUtcTime("350101000000Z")),
            new X509Name("CN=t"),
            spki);
        var certificate = new DerSequence(tbs, sigAlg, new DerBitString(new byte[] { 0 }));
        var signedData = new Org.BouncyCastle.Asn1.Cms.SignedData(
            new DerSet(),
            new Org.BouncyCastle.Asn1.Cms.ContentInfo(PkcsObjectIdentifiers.Data, null),
            new DerSet(new Asn1EncodableVector { certificate }),
            null,
            new DerSet());

        Assert.Empty(SignedDataUtil.GetCertificates(signedData));
    }

    [Fact]
    public void RealFilesStillParse()
    {
        using (Stream sod = Fixtures.GetInputStream("/lds/bsi2008/EF_SOD.bin"))
        {
            _ = new SODFile(sod);
        }
        using (Stream dg14 = Fixtures.GetInputStream("/lds/bsi2008/Datagroup14.bin"))
        {
            _ = new DG14File(dg14);
        }
    }
}

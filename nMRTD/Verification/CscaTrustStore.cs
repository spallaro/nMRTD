/*
 * nMRTD - A .Net API for accessing Machine Readable Travel Documents.
 *
 * Copyright (C) Sebastiano Pallaro.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 *
 * Distributed under the terms of GNU LGPL v3.
 * See LICENSE for more information.
 */

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Icao;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace nMRTD.Verification;

/// <summary>
/// The Country Signing CA certificates the application trusts, and the check that a Document Signer certificate was
/// issued by one of them and is not revoked: the last step of Passive Authentication (ICAO Doc 9303-12). Which
/// certificates to trust is the application's choice: none is included or downloaded.
/// </summary>
/// <remarks>
/// Not part of JMRTD. Certificates are read from files (<c>.cer</c>, <c>.crt</c>, <c>.der</c>, <c>.pem</c>, DER or PEM, one or
/// more per file) or ICAO CSCA master lists (<c>.ml</c>). The signature of a master list itself is not
/// verified: loading one means trusting where it came from. Certificate revocation lists (<c>.crl</c>, DER or
/// PEM) published by the CSCAs are read too, and used to check that a Document Signer certificate is not
/// revoked; a CRL counts only if its signature verifies with a trusted CSCA certificate.
/// </remarks>
public sealed class CscaTrustStore
{
    private static readonly string[] CertificateExtensions = [".cer", ".crt", ".der", ".pem"];

    /// <summary>The first byte of a DER certificate, CRL or SignedData: the tag of a SEQUENCE.</summary>
    private const byte SequenceTag = 0x30;

    /// <summary>The type of a PEM block with a CMS SignedData, which can hold certificates and CRLs.</summary>
    private const string Pkcs7PemType = "PKCS7";

    private readonly List<X509Certificate> certificates = [];

    private readonly List<X509Crl> crls = [];

    private readonly List<string> warnings = [];

    /// <summary>The trusted CSCA certificates.</summary>
    public IReadOnlyList<X509Certificate> Certificates => certificates;

    /// <summary>The certificate revocation lists that were read (not yet checked against the CSCAs).</summary>
    public IReadOnlyList<X509Crl> Crls => crls;

    /// <summary>Files that were skipped, with the reason.</summary>
    public IReadOnlyList<string> Warnings => warnings;

    /// <param name="certificates">the trusted CSCA certificates</param>
    /// <param name="crls">certificate revocation lists of the CSCAs, if any</param>
    public CscaTrustStore(IEnumerable<X509Certificate> certificates, IEnumerable<X509Crl>? crls = null)
    {
        this.certificates.AddRange(certificates);
        this.crls.AddRange(crls ?? []);
    }

    /// <summary>Loads the certificates from a file, or from every certificate, master list and CRL file in a folder.
    /// Files that cannot be read are skipped, see <see cref="Warnings"/>.</summary>
    /// <param name="path">a file or a folder</param>
    /// <exception cref="FileNotFoundException">if <paramref name="path"/> is neither a file nor a folder</exception>
    public static CscaTrustStore Load(string path)
    {
        var store = new CscaTrustStore([]);
        if (Directory.Exists(path))
        {
            foreach (string file in Directory.EnumerateFiles(path).OrderBy(f => f, StringComparer.Ordinal))
            {
                string extension = Path.GetExtension(file).ToLowerInvariant();
                if (extension is ".ml" or ".crl" || CertificateExtensions.Contains(extension))
                {
                    store.LoadFile(file);
                }
            }
        }
        else if (File.Exists(path))
        {
            store.LoadFile(path);
        }
        else
        {
            throw new FileNotFoundException($"No CSCA certificate file or folder at {path}", path);
        }
        return store;
    }

    private void LoadFile(string file)
    {
        try
        {
            byte[] bytes = File.ReadAllBytes(file);
            string extension = Path.GetExtension(file);
            if (extension.Equals(".crl", StringComparison.OrdinalIgnoreCase))
            {
                List<X509Crl> read = Structures(bytes, "CRL", signedData => signedData.CRLs)
                    .Select(structure => DecodeCrl(CertificateList.GetInstance(structure)))
                    .ToList();
                if (read.Count == 0)
                {
                    warnings.Add($"{file}: no certificate revocation list found");
                }
                crls.AddRange(read);
            }
            else if (extension.Equals(".ml", StringComparison.OrdinalIgnoreCase))
            {
                certificates.AddRange(ReadMasterList(bytes, out int skipped));
                if (skipped > 0)
                {
                    warnings.Add($"{file}: {skipped} certificate(s) of the master list could not be read");
                }
            }
            else
            {
                List<X509Certificate> read = Structures(bytes, "CERTIFICATE", signedData => signedData.Certificates)
                    .Select(structure => Lds.SignedDataUtil.DecodeCertificate(X509CertificateStructure.GetInstance(structure)))
                    .ToList();
                if (read.Count == 0)
                {
                    warnings.Add($"{file}: no certificate found");
                }
                certificates.AddRange(read);
            }
        }
        catch (Exception e) when (e is IOException or ArgumentException or InvalidOperationException or InvalidCastException or FormatException
            or Org.BouncyCastle.Security.Certificates.CertificateException or Org.BouncyCastle.Security.Certificates.CrlException)
        {
            // Bouncy Castle reports malformed input with unchecked exceptions of several types.
            warnings.Add($"{file}: {e.Message}");
        }
    }

    /// <summary>
    /// The certificate or CRL structures of a file: DER (one or more, one after the other) or PEM, each either the
    /// structure itself or a CMS SignedData holding several. The nesting depth of everything is checked before Bouncy
    /// Castle, which decodes ASN.1 recursively, sees it: a file is read with the same care as data from a chip.
    /// </summary>
    /// <param name="bytes">the content of the file</param>
    /// <param name="pemType">the end of the type of the PEM blocks to read, such as <c>CERTIFICATE</c></param>
    /// <param name="bundled">the structures of that kind in a SignedData</param>
    /// <exception cref="IOException">if the file is malformed, or nested too deeply</exception>
    private static List<Asn1Encodable> Structures(byte[] bytes, string pemType, Func<SignedData, Asn1Set?> bundled)
    {
        var result = new List<Asn1Encodable>();
        foreach (byte[] encoded in EncodedObjects(bytes, pemType))
        {
            if (Asn1Object.FromByteArray(encoded) is not Asn1Sequence sequence)
            {
                throw new IOException("Was expecting an ASN.1 sequence");
            }
            if (sequence.Count == 2 && CmsObjectIdentifiers.SignedData.Equals(sequence[0]))
            {
                SignedData signedData = SignedData.GetInstance(Lds.SignedDataUtil.GetObjectFromTaggedObject(sequence[1]));
                result.AddRange(bundled(signedData) ?? Enumerable.Empty<Asn1Encodable>());
            }
            else
            {
                result.Add(sequence);
            }
        }
        return result;
    }

    /// <summary>The encoded objects of a file, each with its nesting depth checked: the DER objects at its start, or
    /// else the content of its PEM blocks of the given type or PKCS7. As Bouncy Castle does, a file that does not start with
    /// a SEQUENCE is taken as PEM, and anything that is neither is ignored.</summary>
    private static List<byte[]> EncodedObjects(byte[] bytes, string pemType)
    {
        var result = new List<byte[]>();
        using var stream = new MemoryStream(bytes, writable: false);
        if (bytes.Length > 0 && bytes[0] == SequenceTag)
        {
            while (stream.Position < bytes.Length && bytes[stream.Position] == SequenceTag)
            {
                result.Add(Io.Asn1Depth.ReadObject(stream)!);
            }
            return result;
        }

        using var text = new StreamReader(stream, System.Text.Encoding.ASCII);
        var pem = new Org.BouncyCastle.Utilities.IO.Pem.PemReader(text);
        while (pem.ReadPemObject() is { } block)
        {
            if (block.Type.EndsWith(pemType, StringComparison.Ordinal) || block.Type == Pkcs7PemType)
            {
                Io.Asn1Depth.EnsureDepth(block.Content);
                result.Add(block.Content);
            }
        }
        return result;
    }

    /// <summary>
    /// Builds a CRL after checking the nesting depth of what Bouncy Castle parses later on: the value of each
    /// extension, of the CRL and of its entries, and the signature (ASN.1 for DSA and ECDSA). These are octets
    /// inside the structure, which the check of the file as a whole does not look into.
    /// </summary>
    private static X509Crl DecodeCrl(CertificateList list)
    {
        Io.Asn1Depth.EnsureDepth(list.Signature.GetOctets());
        EnsureDepth(list.TbsCertList.Extensions);
        foreach (CrlEntry entry in list.GetRevokedCertificates())
        {
            EnsureDepth(entry.Extensions);
        }
        return new X509Crl(list);
    }

    private static void EnsureDepth(X509Extensions? extensions)
    {
        if (extensions == null)
        {
            return;
        }
        foreach (DerObjectIdentifier oid in extensions.ExtensionOids)
        {
            Io.Asn1Depth.EnsureDepth(extensions.GetExtension(oid).Value.GetOctets());
        }
    }

    /// <summary>The certificates of an ICAO CSCA master list: CMS SignedData whose content
    /// (id-icao-cscaMasterList, 2.23.136.1.1.2) is a <c>CscaMasterList</c> (version, SET OF Certificate).
    /// Certificates that cannot be read are skipped and counted in <paramref name="skipped"/>.</summary>
    /// <param name="encoded">the encoded master list</param>
    /// <param name="skipped">the number of certificates that could not be read</param>
    /// <exception cref="ArgumentException">if it is not a CSCA master list</exception>
    /// <exception cref="IOException">if it is malformed, or nested too deeply</exception>
    public static List<X509Certificate> ReadMasterList(byte[] encoded, out int skipped)
    {
        skipped = 0;
        try
        {
            Io.Asn1Depth.EnsureDepth(encoded);
            if (encoded.Length == 0 || Asn1Object.FromByteArray(encoded) is not Asn1Sequence { Count: 2 } outer
                || !CmsObjectIdentifiers.SignedData.Equals(outer[0]))
            {
                throw new ArgumentException("Not a CSCA master list (not CMS signed data)");
            }
            SignedData signedData = SignedData.GetInstance(Lds.SignedDataUtil.GetObjectFromTaggedObject(outer[1]));
            ContentInfo content = signedData.EncapContentInfo;
            if (!IcaoObjectIdentifiers.IdIcaoCscaMasterList.Equals(content.ContentType))
            {
                throw new ArgumentException($"Not a CSCA master list (content type {content.ContentType})");
            }
            if (content.Content is not Asn1OctetString octets)
            {
                throw new ArgumentException("Not a CSCA master list (no content)");
            }
            byte[] masterListBytes = octets.GetOctets();
            Io.Asn1Depth.EnsureDepth(masterListBytes);
            if (masterListBytes.Length == 0 || Asn1Object.FromByteArray(masterListBytes) is not Asn1Sequence { Count: 2 } masterList)
            {
                throw new ArgumentException("Not a CSCA master list (malformed content)");
            }
            Asn1Set certificateSet = Asn1Set.GetInstance(masterList[1]);
            var result = new List<X509Certificate>();
            foreach (Asn1Encodable element in certificateSet)
            {
                try
                {
                    // Also checks the depth of what is nested inside the certificate (key, extensions, signature).
                    result.Add(Lds.SignedDataUtil.DecodeCertificate(X509CertificateStructure.GetInstance(element)));
                }
                catch (Exception)
                {
                    skipped++;
                }
            }
            return result;
        }
        catch (Exception e) when (e is InvalidOperationException or InvalidCastException)
        {
            // Bouncy Castle reports a malformed structure with unchecked exceptions.
            throw new IOException("Malformed CSCA master list", e);
        }
    }

    /// <summary>The outcome of checking a Document Signer certificate.</summary>
    /// <param name="Trusted">whether the certificate's signature verifies with a trusted CSCA's key</param>
    /// <param name="Csca">the CSCA certificate that verified it</param>
    /// <param name="Detail">why it is not trusted, or a note on the CSCA's validity</param>
    public sealed record DocumentSignerCheck(bool Trusted, X509Certificate? Csca, string Detail);

    /// <summary>
    /// Checks that <paramref name="documentSigner"/> was signed by a trusted CSCA: candidates are the CSCAs
    /// whose subject is the certificate's issuer, narrowed by the authority key identifier when both sides have
    /// one; each is tried, since a country can have several CSCA keys under the same name. Validity dates are
    /// reported, not enforced: an expired document normally has an expired Document Signer certificate.
    /// </summary>
    /// <param name="documentSigner">the Document Signer certificate, from EF.SOD</param>
    public DocumentSignerCheck CheckDocumentSigner(X509Certificate documentSigner)
    {
        X509Name issuer = documentSigner.IssuerDN;
        byte[]? authorityKeyId = AuthorityKeyIdentifier(documentSigner);
        List<X509Certificate> candidates = certificates
            .Where(csca => csca.SubjectDN.Equivalent(issuer))
            .Where(csca => authorityKeyId == null || SubjectKeyIdentifier(csca) is not { } ski || ski.AsSpan().SequenceEqual(authorityKeyId))
            .ToList();
        if (candidates.Count == 0)
        {
            return new DocumentSignerCheck(false, null, $"no trusted CSCA certificate for the issuer {issuer}");
        }

        foreach (X509Certificate csca in candidates)
        {
            try
            {
                documentSigner.Verify(csca.GetPublicKey());
                if (OtherPurpose(documentSigner) is { } purpose)
                {
                    return new DocumentSignerCheck(false, null, $"the certificate was issued by a trusted CSCA, but not to sign documents: {purpose}");
                }
                string validity = csca.IsValid(documentSigner.NotBefore)
                    ? "the CSCA certificate was valid when the Document Signer certificate was issued"
                    : "the CSCA certificate was NOT valid when the Document Signer certificate was issued";
                return new DocumentSignerCheck(true, csca, validity);
            }
            catch (Exception)
            {
                // Signed with another key of the same CSCA name (or not at all): Bouncy Castle reports that
                // with different exception types depending on the algorithm. Try the next candidate.
            }
        }

        return new DocumentSignerCheck(false, null,
            $"the signature does not verify with any of the {candidates.Count} trusted CSCA certificate(s) for {issuer}");
    }

    /// <summary>
    /// Why a certificate of a CSCA is not a Document Signer certificate, or <c>null</c>. A CSCA also issues certificates
    /// that sign master lists, deviation lists, LDS2 objects or bar codes: they cannot sign a document. ICAO Doc 9303-12
    /// (7.1 and tables 7 and 8) requires of them a critical extended key usage, which a Document Signer must not have,
    /// and of a Document Signer the key usage <c>digitalSignature</c>. More tolerant than that: a certificate without key
    /// usage, or with an extended key usage that is neither critical nor of ICAO, is accepted.
    /// </summary>
    private static string? OtherPurpose(X509Certificate certificate)
    {
        if (certificate.GetKeyUsage() is { } keyUsage && !keyUsage.Take(2).Contains(true)) // digitalSignature, nonRepudiation
        {
            return "its key usage does not include signatures";
        }
        IList<DerObjectIdentifier>? purposes = certificate.GetExtendedKeyUsage();
        if (purposes == null || purposes.Contains(KeyPurposeID.AnyExtendedKeyUsage))
        {
            return null;
        }
        bool isCritical = certificate.GetCriticalExtensionOids().Contains(X509Extensions.ExtendedKeyUsage.Id);
        return isCritical || purposes.Any(purpose => purpose.On(IcaoSecurity))
            ? $"its extended key usage is {string.Join(", ", purposes)}"
            : null;
    }

    /// <summary>id-icao-mrtd-security: the purposes of the other signers of a CSCA are under it.</summary>
    private static readonly DerObjectIdentifier IcaoSecurity = new("2.23.136.1.1");

    /// <summary>The outcome of the revocation check of a Document Signer certificate.</summary>
    /// <param name="Status">the outcome</param>
    /// <param name="Detail">the CRL used (its dates) and, when revoked, the revocation date and reason</param>
    public sealed record RevocationCheck(RevocationStatus Status, string Detail);

    /// <summary>
    /// Checks <paramref name="documentSigner"/>, issued by the trusted <paramref name="csca"/>, against the CRLs of
    /// that CSCA: CRLs whose issuer is the CSCA's name and whose signature verifies with a trusted CSCA certificate
    /// of that name (after a key rollover the current CRL is signed with the new key, and also covers certificates
    /// issued with the old one). The most recent such CRL is used. A CRL past its next update is still used, and
    /// that is reported. A delta or partial CRL can only show that the certificate is revoked.
    /// </summary>
    /// <remarks>
    /// After a CSCA name change the CRL of the new name also covers the certificates issued under the old one (ICAO
    /// Doc 9303-12, D.1.2.3 and D.3, which departs from RFC 5280 here). Doc 9303 is content with the same country in
    /// both names, but China, Hong Kong and Macao have CSCAs of their own that all have the country CN: a CRL of
    /// another name is used only if trusted link certificates lead from the old name to the new one, or if the CRL
    /// has the old name in its issuer alternative name.
    /// </remarks>
    /// <param name="documentSigner">the Document Signer certificate, from EF.SOD</param>
    /// <param name="csca">the CSCA certificate that issued it, from <see cref="CheckDocumentSigner"/></param>
    public RevocationCheck CheckRevocation(X509Certificate documentSigner, X509Certificate csca)
    {
        List<X509Name> names = NamesSince(csca.SubjectDN);
        List<X509Crl> ofIssuer = crls.Where(crl => Covers(crl, names)).ToList();
        if (ofIssuer.Count == 0)
        {
            return new RevocationCheck(RevocationStatus.NoCrl, crls.Count == 0
                ? "no CRL of the CSCA was given"
                : $"no CRL of the CSCA that issued the Document Signer certificate ({crls.Count} CRL(s) of another name given, with no proof that it is the same CSCA)");
        }

        List<X509Crl> verified = ofIssuer
            .Where(candidate => certificates.Any(key => key.SubjectDN.Equivalent(candidate.IssuerDN) && Verifies(candidate, key)))
            .OrderByDescending(candidate => candidate.ThisUpdate)
            .ToList();
        // A CRL that does not list every revoked certificate counts only if it lists this one.
        X509Crl? crl = verified.FirstOrDefault(candidate => IsComplete(candidate) || candidate.GetRevokedCertificate(documentSigner.SerialNumber) != null);
        if (crl == null && verified.Count > 0)
        {
            return new RevocationCheck(RevocationStatus.CrlInvalid,
                $"the {verified.Count} CRL(s) of the CSCA are delta or partial CRLs, or have an unknown critical extension: they do not prove that the certificate is not revoked");
        }
        if (crl == null)
        {
            return new RevocationCheck(RevocationStatus.CrlInvalid,
                $"the signature of the {ofIssuer.Count} CRL(s) of the CSCA does not verify with a trusted CSCA certificate");
        }

        string dates = crl.NextUpdate is DateTime next
            ? $"CRL of {crl.ThisUpdate:yyyy-MM-dd}, next update {next:yyyy-MM-dd}{(next < DateTime.UtcNow ? " (past: the CRL is out of date)" : "")}"
            : $"CRL of {crl.ThisUpdate:yyyy-MM-dd}";
        if (!crl.IssuerDN.Equivalent(csca.SubjectDN))
        {
            dates += ", issued by the CSCA under its new name";
        }
        X509CrlEntry? entry = crl.GetRevokedCertificate(documentSigner.SerialNumber);
        if (entry == null)
        {
            return new RevocationCheck(RevocationStatus.NotRevoked, $"not in the {dates}");
        }
        string reason = entry.GetExtensionValue(X509Extensions.ReasonCode) is { } reasonValue
            ? $", reason {ReasonName(CrlReason.GetInstance(X509ExtensionUtilities.FromExtensionValue(reasonValue)).IntValueExact)}"
            : "";
        return new RevocationCheck(RevocationStatus.Revoked, $"revoked on {entry.RevocationDate:yyyy-MM-dd}{reason}, in the {dates}");
    }

    /// <summary>Whether a CRL lists every revoked certificate of its issuer, as all those of the eMRTD PKI must (ICAO Doc
    /// 9303-12, D.1.2.3 and table 10): not a delta CRL, nor one for some certificates or reasons only, nor one with a
    /// critical extension that is not known here, which can limit it in another way (RFC 5280, 5.2).</summary>
    private static bool IsComplete(X509Crl crl)
    {
        if (crl.GetCriticalExtensionOids()?.All(KnownCrlExtensions.Contains) == false
            || crl.GetExtensionValue(X509Extensions.DeltaCrlIndicator) != null)
        {
            return false;
        }
        if (crl.GetExtensionValue(X509Extensions.IssuingDistributionPoint) is not { } value)
        {
            return true;
        }
        // Not in table 10 either, but one that only says where the CRL is published does not limit it. Bouncy Castle has
        // already decoded it when it built the CRL.
        var scope = IssuingDistributionPoint.GetInstance(X509ExtensionUtilities.FromExtensionValue(value));
        return !scope.OnlyContainsCACerts && !scope.OnlyContainsAttributeCerts && scope.OnlySomeReasons == null && !scope.IsIndirectCrl;
    }

    /// <summary>The extensions of a complete CRL in table 10 of ICAO Doc 9303-12 (none should be critical), and the one
    /// that <see cref="IsComplete"/> reads.</summary>
    private static readonly HashSet<string> KnownCrlExtensions =
    [
        X509Extensions.AuthorityKeyIdentifier.Id, X509Extensions.IssuerAlternativeName.Id, X509Extensions.CrlNumber.Id,
        X509Extensions.IssuingDistributionPoint.Id,
    ];

    /// <summary>
    /// The name of a CSCA and those it took later, following the trusted link certificates: issued under the old
    /// name to the new one, of the same country, signed with a trusted key of the old name, and with the key of a
    /// trusted CSCA certificate that the new name issued to itself. Only forwards: a CRL of an old name says nothing
    /// about later certificates. Basic constraints are not checked, as the Italian link certificate of 2016 is not
    /// marked as a CA; the self-issued certificate is what tells a CSCA from a Document Signer.
    /// </summary>
    private List<X509Name> NamesSince(X509Name name)
    {
        List<X509Name> names = [name];
        for (int i = 0; i < names.Count; i++)
        {
            X509Name old = names[i];
            foreach (X509Certificate link in certificates.Where(c => c.IssuerDN.Equivalent(old)))
            {
                if (!names.Any(known => known.Equivalent(link.SubjectDN))
                    && SameCountry(old, link.SubjectDN)
                    && certificates.Any(c => c.SubjectDN.Equivalent(link.SubjectDN) && c.IssuerDN.Equivalent(link.SubjectDN) && SameKey(c, link))
                    && certificates.Any(c => c.SubjectDN.Equivalent(old) && Verifies(link, c)))
                {
                    names.Add(link.SubjectDN);
                }
            }
        }
        return names;
    }

    /// <summary>Whether a CRL says that it is of a CSCA with one of these names: as its issuer, or as a previous name
    /// in its issuer alternative name (Doc 9303-12, 7.1.4). Its signature is a separate check.</summary>
    private static bool Covers(X509Crl crl, List<X509Name> names) =>
        names.Any(name => crl.IssuerDN.Equivalent(name)
            || (SameCountry(crl.IssuerDN, name) && IssuerAlternativeNames(crl).Any(alternative => alternative.Equivalent(name))));

    /// <summary>The distinguished names in the issuer alternative name of a CRL; none if it cannot be decoded.</summary>
    private static List<X509Name> IssuerAlternativeNames(X509Crl crl)
    {
        try
        {
            return crl.GetExtensionValue(X509Extensions.IssuerAlternativeName) is { } value
                ? GeneralNames.GetInstance(X509ExtensionUtilities.FromExtensionValue(value)).GetNames()
                    .Where(name => name.TagNo == GeneralName.DirectoryName)
                    .Select(name => X509Name.GetInstance(name.Name))
                    .ToList()
                : [];
        }
        catch (Exception e) when (e is IOException or ArgumentException or InvalidOperationException)
        {
            return [];
        }
    }

    internal static bool SameCountry(X509Name one, X509Name other) =>
        one.GetValueList(X509Name.C) is [var country, ..]
        && other.GetValueList(X509Name.C) is [var otherCountry, ..]
        && string.Equals(country, otherCountry, StringComparison.OrdinalIgnoreCase);

    private static bool SameKey(X509Certificate one, X509Certificate other) =>
        one.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded().AsSpan()
            .SequenceEqual(other.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded());

    /// <summary>The name of a CRL reason code (RFC 5280, 5.3.1).</summary>
    private static string ReasonName(int code) => code switch
    {
        0 => "unspecified",
        1 => "keyCompromise",
        2 => "cACompromise",
        3 => "affiliationChanged",
        4 => "superseded",
        5 => "cessationOfOperation",
        6 => "certificateHold",
        8 => "removeFromCRL",
        9 => "privilegeWithdrawn",
        10 => "aACompromise",
        _ => code.ToString(System.Globalization.CultureInfo.InvariantCulture),
    };

    private static bool Verifies(X509Crl crl, X509Certificate csca) => Verifies(() => crl.Verify(csca.GetPublicKey()));

    private static bool Verifies(X509Certificate certificate, X509Certificate csca) => Verifies(() => certificate.Verify(csca.GetPublicKey()));

    private static bool Verifies(Action verify)
    {
        try
        {
            verify();
            return true;
        }
        catch (Exception)
        {
            // Another key of the same CSCA name, or not signed by it: Bouncy Castle reports that with different
            // exception types depending on the algorithm.
            return false;
        }
    }

    /// <summary>The authority key identifier, or <c>null</c> without one or when it cannot be decoded.</summary>
    private static byte[]? AuthorityKeyIdentifier(X509Certificate certificate) =>
        DecodeKeyIdentifier(certificate, X509Extensions.AuthorityKeyIdentifier,
            value => Org.BouncyCastle.Asn1.X509.AuthorityKeyIdentifier.GetInstance(value).GetKeyIdentifier());

    /// <summary>The subject key identifier, or <c>null</c> without one or when it cannot be decoded.</summary>
    private static byte[]? SubjectKeyIdentifier(X509Certificate certificate) =>
        DecodeKeyIdentifier(certificate, X509Extensions.SubjectKeyIdentifier,
            value => Org.BouncyCastle.Asn1.X509.SubjectKeyIdentifier.GetInstance(value).GetKeyIdentifier());

    /// <summary>
    /// A key identifier extension, or <c>null</c> when it cannot be decoded: some certificates in real master lists
    /// (two Lithuanian CSCAs in the Italian one) have an encoding Bouncy Castle rejects, and a key identifier only
    /// narrows the candidates, so the match then relies on the name and the signature.
    /// </summary>
    private static byte[]? DecodeKeyIdentifier(X509Certificate certificate, DerObjectIdentifier extension, Func<Asn1Object, byte[]?> decode)
    {
        Asn1OctetString? value = certificate.GetExtensionValue(extension);
        if (value == null)
        {
            return null;
        }
        try
        {
            return decode(X509ExtensionUtilities.FromExtensionValue(value));
        }
        catch (Exception e) when (e is IOException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }
}

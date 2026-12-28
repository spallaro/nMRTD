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

using nMRTD.Lds;
using nMRTD.Lds.Icao;

using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

using SignedData = Org.BouncyCastle.Asn1.Cms.SignedData;

namespace nMRTD.Verification;

/// <summary>
/// Passive Authentication (ICAO Doc 9303-11, 5.1): the data groups are the ones that the issuing state signed. It
/// checks the hash of each data group, the signature of EF.SOD, the issuer of the Document Signer certificate and
/// its revocation, and that it is of the state that DG1 says issued the document.
/// </summary>
/// <remarks>Not part of JMRTD, which gives the values of EF.SOD (<see cref="SODFile"/>) and leaves the checks to the
/// application. It does not tell a copied chip from the original: see <see cref="ChipAuthentication"/> and
/// <see cref="ActiveAuthentication"/>.</remarks>
public static class PassiveAuthentication
{
    /// <summary>Checks the data groups against EF.SOD, and EF.SOD against the trusted CSCA certificates.</summary>
    /// <param name="sod">EF.SOD</param>
    /// <param name="dataGroups">the data groups by number, with their bytes as read from the chip: not those of a file
    /// that was parsed and encoded again, which can differ</param>
    /// <param name="trustStore">the trusted CSCA certificates; without them the document is never authentic, because
    /// anyone can sign an EF.SOD with a certificate of their own</param>
    /// <returns>the outcome of each check; a false document gives a result, not an exception</returns>
    public static PassiveAuthenticationResult Verify(SODFile sod, IReadOnlyDictionary<int, byte[]> dataGroups, CscaTrustStore? trustStore = null)
    {
        ArgumentNullException.ThrowIfNull(sod);
        ArgumentNullException.ThrowIfNull(dataGroups);

        var result = new PassiveAuthenticationResult();
        VerifyHashes(sod, dataGroups, result);
        VerifySignature(new SignedObject(sod.GetDigestEncryptionAlgorithm, sod.GetDocSigningCertificate, sod.GetEContent,
            sod.GetEncryptedDigest, sod.GetDigestEncryptionAlgorithmParams, sod.GetSignerInfoDigestAlgorithm), result);
        if (trustStore != null)
        {
            VerifyDocumentSigner(trustStore, result);
        }
        VerifyIssuingState(dataGroups, result);
        return result;
    }

    private static void VerifyHashes(SODFile sod, IReadOnlyDictionary<int, byte[]> dataGroups, PassiveAuthenticationResult result)
    {
        SortedDictionary<int, byte[]> expectedHashes;
        try
        {
            result.DigestAlgorithm = sod.GetDigestAlgorithm();
            expectedHashes = sod.GetDataGroupHashes();
        }
        catch (Exception)
        {
            // EF.SOD has no readable list of hashes: Bouncy Castle and the parser report that in several ways.
            result.SetHashes(dataGroups.Keys.ToDictionary(number => number, _ => DataGroupHashStatus.NotVerifiable), []);
            return;
        }

        var statuses = new Dictionary<int, DataGroupHashStatus>();
        foreach (KeyValuePair<int, byte[]> dataGroup in dataGroups)
        {
            statuses[dataGroup.Key] = expectedHashes.TryGetValue(dataGroup.Key, out byte[]? expected)
                ? CompareHash(result.DigestAlgorithm, dataGroup.Value, expected)
                : DataGroupHashStatus.NotInSod;
        }
        result.SetHashes(statuses, expectedHashes.Keys.Where(number => !dataGroups.ContainsKey(number)).ToList());
    }

    private static DataGroupHashStatus CompareHash(string? digestAlgorithm, byte[] bytes, byte[] expected)
    {
        if (digestAlgorithm == null)
        {
            return DataGroupHashStatus.NotVerifiable;
        }
        try
        {
            return DigestUtilities.CalculateDigest(digestAlgorithm, bytes).AsSpan().SequenceEqual(expected)
                ? DataGroupHashStatus.Match
                : DataGroupHashStatus.Mismatch;
        }
        catch (SecurityUtilityException)
        {
            return DataGroupHashStatus.NotVerifiable; // A digest that Bouncy Castle does not have.
        }
    }

    /// <summary>The signature, the signer and the revocation of EF.CardSecurity, which is signed as EF.SOD is. The
    /// result has no data groups, so it is never <see cref="PassiveAuthenticationResult.IsAuthentic"/>.</summary>
    /// <exception cref="IOException">if it is not CMS SignedData</exception>
    internal static PassiveAuthenticationResult VerifyCardSecurity(byte[] cardSecurity, CscaTrustStore? trustStore)
    {
        SignedData signedData = SignedDataUtil.ReadSignedData(new MemoryStream(cardSecurity, writable: false));
        var result = new PassiveAuthenticationResult();
        VerifySignature(new SignedObject(
            () => SignedDataUtil.GetDigestEncryptionAlgorithm(signedData),
            () => SignedDataUtil.GetCertificates(signedData).LastOrDefault(),
            () => SignedDataUtil.GetEContent(signedData),
            () => SignedDataUtil.GetEncryptedDigest(signedData),
            () => SignedDataUtil.GetDigestEncryptionAlgorithmParams(signedData),
            () => SignedDataUtil.GetSignerInfoDigestAlgorithm(signedData)), result);
        if (trustStore != null)
        {
            VerifyDocumentSigner(trustStore, result);
        }
        return result;
    }

    /// <summary>What the signature check needs of EF.SOD or EF.CardSecurity. Functions, because reading a malformed
    /// file throws, and that is an outcome of the check.</summary>
    private sealed record SignedObject(
        Func<string?> Algorithm,
        Func<X509Certificate?> Certificate,
        Func<byte[]> Content,
        Func<byte[]> Signature,
        Func<RsassaPssParameters?> PssParameters,
        Func<string?> DigestAlgorithm);

    private static void VerifySignature(SignedObject signedObject, PassiveAuthenticationResult result)
    {
        byte[] signedContent;
        byte[] signature;
        try
        {
            result.SignatureAlgorithm = signedObject.Algorithm();
            result.DocumentSigner = signedObject.Certificate();
            // This also compares the content with the message digest attribute (RFC 5652, 5.4).
            signedContent = signedObject.Content();
            signature = signedObject.Signature();
        }
        catch (IOException e) when (e.InnerException is SecurityUtilityException)
        {
            // The message digest cannot be computed: the digest algorithm of the signer info is not supported.
            result.SetSignature(SodSignatureStatus.NotVerifiable, e.InnerException.Message);
            return;
        }
        catch (IOException e)
        {
            // The content is not the one that was signed.
            result.SetSignature(SodSignatureStatus.Invalid, e.Message);
            return;
        }
        catch (NotSupportedException e)
        {
            result.SetSignature(SodSignatureStatus.NotVerifiable, e.Message);
            return;
        }
        catch (Exception e)
        {
            // Malformed: there is no signer, the certificate cannot be read... It has no valid signature.
            result.SetSignature(SodSignatureStatus.Invalid, e.Message);
            return;
        }

        if (result.SignatureAlgorithm == null || result.DocumentSigner == null)
        {
            result.SetSignature(SodSignatureStatus.NotVerifiable, "no signature algorithm or document signing certificate");
            return;
        }

        try
        {
            ISigner verifier = CreateVerifier(signedObject, result.SignatureAlgorithm, out string description);
            verifier.Init(forSigning: false, result.DocumentSigner.GetPublicKey());
            verifier.BlockUpdate(signedContent, 0, signedContent.Length);
            // A DSA/ECDSA signature is an ASN.1 SEQUENCE{r,s} that Bouncy Castle decodes inside VerifySignature;
            // a deeply nested one would overflow the stack (uncatchable). Bound its depth first. Harmless for an
            // RSA signature, whose bytes are not nested ASN.1 the scan would reject.
            Io.Asn1Depth.EnsureDepth(signature);
            bool isValid = verifier.VerifySignature(signature);
            result.SignatureAlgorithm = description;
            result.SetSignature(isValid ? SodSignatureStatus.Valid : SodSignatureStatus.Invalid, null);
        }
        catch (Exception e)
        {
            // An algorithm that is not supported, or a key that does not fit it: many exception types.
            result.SetSignature(SodSignatureStatus.NotVerifiable, e.Message);
        }
    }

    /// <summary>
    /// Creates the verifier for the signature. For RSASSA-PSS, <see cref="SODFile.GetDigestEncryptionAlgorithm"/>
    /// only returns the generic name "SSAwithRSA/PSS" (as JMRTD does); the hash algorithm, the MGF1 hash and the
    /// salt length come from the algorithm parameters in the signer info.
    /// </summary>
    private static ISigner CreateVerifier(SignedObject signedObject, string algorithm, out string description)
    {
        RsassaPssParameters? pssParameters = signedObject.PssParameters();
        if (pssParameters == null)
        {
            // "RSA" alone (the OID rsaEncryption) is PKCS #1 v1.5 with the digest algorithm of the signer info (RFC 3370,
            // 3.2). Bouncy Castle's "RSA" signer expects the digest itself, and found every such signature wrong.
            description = algorithm == "RSA"
                ? (signedObject.DigestAlgorithm() ?? throw new NotSupportedException("Unknown digest algorithm in the signer info")).Replace("-", "") + "withRSA"
                : algorithm;
            return SignerUtilities.GetSigner(description);
        }

        if (!PkcsObjectIdentifiers.IdMgf1.Equals(pssParameters.MaskGenAlgorithm.Algorithm))
        {
            throw new NotSupportedException($"Unsupported RSASSA-PSS mask generation function {pssParameters.MaskGenAlgorithm.Algorithm}");
        }
        if (!pssParameters.TrailerField.HasValue(1))
        {
            throw new NotSupportedException($"Unsupported RSASSA-PSS trailer field {pssParameters.TrailerField}");
        }

        IDigest contentDigest = DigestUtilities.GetDigest(pssParameters.HashAlgorithm.Algorithm);
        IDigest mgfDigest = DigestUtilities.GetDigest(AlgorithmIdentifier.GetInstance(pssParameters.MaskGenAlgorithm.Parameters).Algorithm);
        int saltLength = pssParameters.SaltLength.IntValueExact;
        description = $"RSASSA-PSS, {contentDigest.AlgorithmName}, MGF1 {mgfDigest.AlgorithmName}, salt {saltLength} bytes";
        return new PssSigner(new RsaBlindedEngine(), contentDigest, mgfDigest, saltLength, PssSigner.TrailerImplicit);
    }

    private static void VerifyDocumentSigner(CscaTrustStore trustStore, PassiveAuthenticationResult result)
    {
        X509Certificate? documentSigner = result.DocumentSigner;
        if (documentSigner == null)
        {
            result.SetDocumentSigner(DocumentSignerStatus.NoCertificate, null, "there is no Document Signer certificate");
            return;
        }

        CscaTrustStore.DocumentSignerCheck check;
        try
        {
            check = trustStore.CheckDocumentSigner(documentSigner);
        }
        catch (Exception e)
        {
            result.SetDocumentSigner(DocumentSignerStatus.NotVerifiable, null, e.Message);
            return;
        }
        result.SetDocumentSigner(check.Trusted ? DocumentSignerStatus.Trusted : DocumentSignerStatus.Untrusted, check.Csca, check.Detail);

        if (!check.Trusted || check.Csca == null || trustStore.Crls.Count == 0)
        {
            return;
        }
        try
        {
            result.SetRevocation(trustStore.CheckRevocation(documentSigner, check.Csca));
        }
        catch (Exception e)
        {
            result.SetRevocation(new CscaTrustStore.RevocationCheck(RevocationStatus.CrlInvalid, e.Message));
        }
    }

    /// <summary>Compares the issuing state in DG1 with the country of the CSCA (Doc 9303-12: the countryName of the
    /// certificates is the one of the issuing state). Some certificates have it in lower case.</summary>
    private static void VerifyIssuingState(IReadOnlyDictionary<int, byte[]> dataGroups, PassiveAuthenticationResult result)
    {
        if (!dataGroups.TryGetValue(1, out byte[]? dg1))
        {
            return;
        }

        string? country = null;
        try
        {
            result.IssuingState = new DG1File(new MemoryStream(dg1)).GetMRZInfo().GetIssuingState();
            country = IcaoCountry.GetInstance(result.IssuingState).Alpha2Code;
        }
        catch (Exception)
        {
            // DG1 is malformed, or the code is not a known one: there is no country to compare.
        }

        if (result.DocumentSignerStatus != DocumentSignerStatus.Trusted)
        {
            return;
        }

        IList<string> cscaCountries = result.Csca!.SubjectDN.GetValueList(X509Name.C);
        if (country is null or "XX" || cscaCountries.Count == 0) // "XX": IcaoCountry has no two-letter code for it.
        {
            result.IssuingStateStatus = IssuingStateStatus.NotVerifiable;
            return;
        }
        result.IssuingStateStatus = cscaCountries.All(c => string.Equals(c.Trim(), country, StringComparison.OrdinalIgnoreCase))
            ? IssuingStateStatus.Match
            : IssuingStateStatus.Mismatch;
    }
}

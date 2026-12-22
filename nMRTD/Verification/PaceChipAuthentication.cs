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

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.X509;

using nMRTD.Lds;
using nMRTD.Protocol;
using nMRTD.SmartCards;

using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace nMRTD.Verification;

/// <summary>The outcome of <see cref="PaceChipAuthentication.Verify"/>.</summary>
public sealed class PaceChipAuthenticationResult
{
    private readonly PassiveAuthenticationResult signedObject;

    internal PaceChipAuthenticationResult(ChipProofStatus status, PassiveAuthenticationResult? signedObject = null,
        ChipAuthenticationPublicKeyInfo? publicKeyInfo = null, Exception? error = null)
    {
        Status = status;
        PublicKeyInfo = publicKeyInfo;
        Error = error;
        this.signedObject = signedObject ?? new PassiveAuthenticationResult();
    }

    /// <summary>Whether the chip has the private key of a public key in EF.CardSecurity;
    /// <see cref="ChipProofStatus.NotAvailable"/> if PACE was not with Chip Authentication Mapping.</summary>
    /// <remarks>Alone it proves nothing: anyone can write an EF.CardSecurity with a key of their own. See
    /// <see cref="IsChipOf"/>.</remarks>
    public ChipProofStatus Status { get; }

    /// <summary>The public key of the chip, from EF.CardSecurity, if the proof succeeded.</summary>
    public ChipAuthenticationPublicKeyInfo? PublicKeyInfo { get; }

    /// <summary>Why it failed.</summary>
    public Exception? Error { get; }

    /// <summary>The check of the signature of EF.CardSecurity.</summary>
    public SodSignatureStatus Signature => signedObject.Signature;

    /// <summary>Why the signature is not valid, when there is more to say than that it does not verify.</summary>
    public string? SignatureDetail => signedObject.SignatureDetail;

    /// <summary>The Document Signer certificate in EF.CardSecurity.</summary>
    public X509Certificate? DocumentSigner => signedObject.DocumentSigner;

    /// <summary>The check of the Document Signer certificate against the trusted CSCA certificates.</summary>
    public DocumentSignerStatus DocumentSignerStatus => signedObject.DocumentSignerStatus;

    /// <summary>Why the Document Signer certificate is not trusted, or a note on the validity of the CSCA certificate.</summary>
    public string? DocumentSignerDetail => signedObject.DocumentSignerDetail;

    /// <summary>The trusted CSCA certificate that issued the Document Signer certificate, if any.</summary>
    public X509Certificate? Csca => signedObject.Csca;

    /// <summary>The revocation check of the Document Signer certificate.</summary>
    public RevocationStatus Revocation => signedObject.Revocation;

    /// <summary>The CRL used and, if revoked, the date and the reason.</summary>
    public string? RevocationDetail => signedObject.RevocationDetail;

    /// <summary>
    /// Whether this chip is the original one of an authentic document: the document is authentic, the chip has the
    /// private key, and EF.CardSecurity has a valid signature by a Document Signer that is trusted, not known to be
    /// revoked, and of the same country as the one of the document.
    /// </summary>
    /// <remarks>The country is the one of the CSCA certificates, so places with different CSCAs and the same country code
    /// (China, Hong Kong and Macao) are not told apart.</remarks>
    /// <param name="document">the outcome of Passive Authentication on the data groups read from the same chip, in the
    /// secure messaging session that this PACE started</param>
    public bool IsChipOf(PassiveAuthenticationResult document)
    {
        ArgumentNullException.ThrowIfNull(document);
        return document.IsAuthentic
            && Status == ChipProofStatus.Succeeded
            && Signature == SodSignatureStatus.Valid
            && DocumentSignerStatus == DocumentSignerStatus.Trusted
            && Revocation != RevocationStatus.Revoked
            && CompareCountry(document) == IssuingStateStatus.Match;
    }

    /// <summary>Whether the CSCAs that issued the Document Signer certificates of EF.CardSecurity and of EF.SOD are of the
    /// same country.</summary>
    /// <param name="document">the outcome of Passive Authentication</param>
    /// <returns><see cref="IssuingStateStatus.NotChecked"/> if one of the two certificates is not trusted,
    /// <see cref="IssuingStateStatus.NotVerifiable"/> if a CSCA certificate has no country</returns>
    public IssuingStateStatus CompareCountry(PassiveAuthenticationResult document)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (Csca == null || document.Csca == null)
        {
            return IssuingStateStatus.NotChecked;
        }
        if (Csca.SubjectDN.GetValueList(X509Name.C).Count == 0 || document.Csca.SubjectDN.GetValueList(X509Name.C).Count == 0)
        {
            return IssuingStateStatus.NotVerifiable;
        }
        return CscaTrustStore.SameCountry(Csca.SubjectDN, document.Csca.SubjectDN) ? IssuingStateStatus.Match : IssuingStateStatus.Mismatch;
    }
}

/// <summary>
/// The proof that the chip is the original one in PACE with Chip Authentication Mapping, PACE-CAM (ICAO Doc 9303-11,
/// 4.4.3.5.2): the chip shows that it has the private key of a public key in EF.CardSecurity while it runs PACE, so
/// that Chip Authentication is not needed afterwards.
/// </summary>
/// <remarks>
/// Not part of JMRTD, which decrypts the Chip Authentication data (<see cref="PACECAMResult"/>) and leaves the check to
/// the application. Read EF.CardSecurity with <see cref="PassportService.ReadMasterFileBytes"/> after PACE and before
/// <see cref="PassportService.SendSelectApplet"/>: in the eMRTD application its identifier is the one of EF.SOD.
/// </remarks>
public static class PaceChipAuthentication
{
    /// <summary>Checks the Chip Authentication data that the chip sent during PACE.</summary>
    /// <param name="pace">the result of <see cref="PassportService.DoPace"/></param>
    /// <param name="cardSecurity">EF.CardSecurity, as read from the chip; <c>null</c> if the chip does not give it, which
    /// is a failure, because a chip with PACE-CAM must have it</param>
    /// <param name="trustStore">the trusted CSCA certificates, to check who signed EF.CardSecurity</param>
    /// <returns>the outcome; a false chip gives a result, not an exception</returns>
    public static PaceChipAuthenticationResult Verify(PACEResult pace, byte[]? cardSecurity, CscaTrustStore? trustStore = null)
    {
        ArgumentNullException.ThrowIfNull(pace);

        if (pace is not PACECAMResult cam)
        {
            return new PaceChipAuthenticationResult(ChipProofStatus.NotAvailable);
        }
        if (cardSecurity == null)
        {
            return Failed("The chip did not give EF.CardSecurity, which PACE-CAM needs");
        }

        CardSecurityFile file;
        PassiveAuthenticationResult signedObject;
        try
        {
            file = new CardSecurityFile(new MemoryStream(cardSecurity, writable: false));
            signedObject = PassiveAuthentication.VerifyCardSecurity(cardSecurity, trustStore);
        }
        catch (NotSupportedException e)
        {
            return new PaceChipAuthenticationResult(ChipProofStatus.NotVerifiable, error: e);
        }
        catch (Exception e)
        {
            // Malformed: Bouncy Castle and the parser report that in several ways.
            return Failed("EF.CardSecurity is malformed", cause: e);
        }

        if (cam.GetChipAuthenticationData() is not { Length: > 0 } data)
        {
            return Failed("The chip did not send usable Chip Authentication data", signedObject);
        }
        if (cam.MappingResult is not PACEGMMappingResult { StaticParameters: ECDomainParameters domain, PiccMappingPublicKey: ECPublicKeyParameters mappingKey })
        {
            return Failed("PACE-CAM without an elliptic curve mapping key", signedObject);
        }

        // Normally there is one key for the domain parameters of PACE. If there are more, any of them is a proof.
        foreach (ChipAuthenticationPublicKeyInfo info in file.GetChipAuthenticationPublicKeyInfos())
        {
            if (info.GetSubjectPublicKey() is ECPublicKeyParameters chipKey && HasPrivateKey(domain, mappingKey, data, chipKey))
            {
                return new PaceChipAuthenticationResult(ChipProofStatus.Succeeded, signedObject, info);
            }
        }
        return Failed("The Chip Authentication data does not match a public key in EF.CardSecurity", signedObject);
    }

    private static PaceChipAuthenticationResult Failed(string message, PassiveAuthenticationResult? signedObject = null, Exception? cause = null) =>
        new(ChipProofStatus.Failed, signedObject, error: new CardServiceException(cause == null ? message : $"{message}: {cause.Message}"));

    /// <summary>PK_Map,IC = KA(CA_IC, PK_IC, D_IC). The chip computed CA_IC = SK_IC^-1 * SK_Map,IC, and completing PACE
    /// shows that it knows SK_Map,IC, so it knows SK_IC too.</summary>
    /// <remarks>That holds only if PACE used the domain parameters of the signed key, the generator included. They come
    /// from EF.CardAccess, which is not signed: with PK_IC as the generator, any chip could choose SK_Map,IC and send it
    /// as CA_IC.</remarks>
    private static bool HasPrivateKey(ECDomainParameters domain, ECPublicKeyParameters mappingKey, byte[] chipAuthenticationData, ECPublicKeyParameters chipKey)
    {
        if (!SameDomain(domain, chipKey.Parameters) || !SameDomain(domain, mappingKey.Parameters)
            || chipKey.Q.IsInfinity || mappingKey.Q.IsInfinity)
        {
            return false;
        }
        var scalar = new BigInteger(1, chipAuthenticationData);
        if (scalar.SignValue == 0 || scalar.CompareTo(domain.N) >= 0)
        {
            return false;
        }
        ECPoint expected = domain.Curve.ImportPoint(chipKey.Q).Multiply(scalar).Normalize();
        return expected.Equals(domain.Curve.ImportPoint(mappingKey.Q).Normalize());
    }

    private static bool SameDomain(ECDomainParameters a, ECDomainParameters b) =>
        a.Curve.Equals(b.Curve) && a.N.Equals(b.N) && a.G.Normalize().Equals(a.Curve.ImportPoint(b.G).Normalize());
}

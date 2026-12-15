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

using Org.BouncyCastle.X509;

namespace nMRTD.Verification;

/// <summary>How a data group compares with EF.SOD.</summary>
public enum DataGroupHashStatus
{
    /// <summary>It cannot be checked: EF.SOD is malformed, or uses a digest algorithm that is not supported.</summary>
    NotVerifiable,

    /// <summary>It has the hash in EF.SOD.</summary>
    Match,

    /// <summary>It does not have the hash in EF.SOD: it was changed.</summary>
    Mismatch,

    /// <summary>EF.SOD has no hash for it: nobody signed it.</summary>
    NotInSod,
}

/// <summary>The outcome of the check of the EF.SOD signature.</summary>
public enum SodSignatureStatus
{
    /// <summary>It cannot be checked: there is no certificate, or the algorithm is not supported.</summary>
    NotVerifiable,

    /// <summary>The signature is the one of the Document Signer certificate in EF.SOD.</summary>
    Valid,

    /// <summary>The signature does not verify, the content is not the one that was signed, or EF.SOD is
    /// malformed.</summary>
    Invalid,
}

/// <summary>The outcome of the check of the Document Signer certificate.</summary>
public enum DocumentSignerStatus
{
    /// <summary>Not checked: no trusted CSCA certificates were given.</summary>
    NotChecked,

    /// <summary>Issued by a trusted CSCA.</summary>
    Trusted,

    /// <summary>Not issued by a trusted CSCA.</summary>
    Untrusted,

    /// <summary>EF.SOD has no Document Signer certificate.</summary>
    NoCertificate,

    /// <summary>The check failed with an error.</summary>
    NotVerifiable,
}

/// <summary>The outcome of the revocation check of the Document Signer certificate.</summary>
public enum RevocationStatus
{
    /// <summary>Not checked: no CRL was given, or the certificate is not trusted.</summary>
    NotChecked,

    /// <summary>It is not in the CRL of its CSCA.</summary>
    NotRevoked,

    /// <summary>It is in the CRL of its CSCA.</summary>
    Revoked,

    /// <summary>None of the CRLs given is of its CSCA.</summary>
    NoCrl,

    /// <summary>The CRLs of its CSCA do not verify with a trusted CSCA certificate.</summary>
    CrlInvalid,
}

/// <summary>Whether the state that the document says issued it (DG1) is the country of the CSCA.</summary>
public enum IssuingStateStatus
{
    /// <summary>Not checked: DG1 was not given, or the Document Signer certificate is not trusted.</summary>
    NotChecked,

    /// <summary>It is the same country.</summary>
    Match,

    /// <summary>It is another country: a trusted state signed a document that says to be of another one.</summary>
    Mismatch,

    /// <summary>It cannot be checked: DG1 cannot be read, the code of the state has no known country, or the CSCA
    /// certificate names none.</summary>
    NotVerifiable,
}

/// <summary>The outcome of <see cref="PassiveAuthentication.Verify"/>.</summary>
public sealed class PassiveAuthenticationResult
{
    internal PassiveAuthenticationResult()
    {
    }

    /// <summary>
    /// Whether the data groups given are authentic: there is at least one, each has the hash in EF.SOD, the signature of
    /// EF.SOD is valid, the Document Signer certificate was issued by a trusted CSCA and is not known to be revoked, and
    /// the CSCA is of the state that DG1 says issued the document.
    /// </summary>
    /// <remarks>
    /// Always <c>false</c> without trusted CSCA certificates. Not included, because they do not make a document false:
    /// a missing, invalid or out of date CRL (<see cref="Revocation"/>), an expired certificate, and the data groups in
    /// <see cref="DataGroupsNotGiven"/>. Without DG1 the issuing state is not checked.
    /// </remarks>
    public bool IsAuthentic =>
        DataGroups.Count > 0
        && DataGroups.Values.All(status => status == DataGroupHashStatus.Match)
        && Signature == SodSignatureStatus.Valid
        && DocumentSignerStatus == DocumentSignerStatus.Trusted
        && Revocation != RevocationStatus.Revoked
        && (IssuingStateStatus is IssuingStateStatus.Match or IssuingStateStatus.NotChecked);

    /// <summary>How each of the data groups given compares with EF.SOD, by number.</summary>
    public IReadOnlyDictionary<int, DataGroupHashStatus> DataGroups { get; private set; } = new Dictionary<int, DataGroupHashStatus>();

    /// <summary>
    /// The numbers of the data groups that have a hash in EF.SOD and were not given. DG3 and DG4 are normally here,
    /// because reading them needs Terminal Authentication. If DG14 or DG15 is here, the chip may be a copy that hides
    /// them to avoid Chip or Active Authentication.
    /// </summary>
    public IReadOnlyList<int> DataGroupsNotGiven { get; private set; } = [];

    /// <summary>The digest algorithm of the data group hashes, or <c>null</c> if it is not known.</summary>
    public string? DigestAlgorithm { get; internal set; }

    /// <summary>The check of the EF.SOD signature.</summary>
    public SodSignatureStatus Signature { get; private set; }

    /// <summary>The algorithm of the EF.SOD signature, or <c>null</c> if it is not known.</summary>
    public string? SignatureAlgorithm { get; internal set; }

    /// <summary>Why the signature is not valid, when there is more to say than that it does not verify.</summary>
    public string? SignatureDetail { get; private set; }

    /// <summary>The Document Signer certificate in EF.SOD. It proves nothing until it is
    /// <see cref="DocumentSignerStatus.Trusted"/>.</summary>
    public X509Certificate? DocumentSigner { get; internal set; }

    /// <summary>The check of the Document Signer certificate against the trusted CSCA certificates.</summary>
    public DocumentSignerStatus DocumentSignerStatus { get; private set; }

    /// <summary>Why the Document Signer certificate is not trusted, or a note on the validity of the CSCA certificate.</summary>
    public string? DocumentSignerDetail { get; private set; }

    /// <summary>The trusted CSCA certificate that issued the Document Signer certificate, if any.</summary>
    public X509Certificate? Csca { get; private set; }

    /// <summary>The revocation check of the Document Signer certificate.</summary>
    public RevocationStatus Revocation { get; private set; }

    /// <summary>The CRL used and, if revoked, the date and the reason.</summary>
    public string? RevocationDetail { get; private set; }

    /// <summary>The state that issued the document according to DG1, as in the MRZ (<c>ITA</c>, <c>D&lt;&lt;</c>), or
    /// <c>null</c> if DG1 was not given or cannot be read.</summary>
    public string? IssuingState { get; internal set; }

    /// <summary>Whether <see cref="IssuingState"/> is the country of <see cref="Csca"/>. Without this check any trusted
    /// state could sign documents of the others.</summary>
    public IssuingStateStatus IssuingStateStatus { get; internal set; }

    /// <summary>
    /// Whether a data group is covered by a valid signature of EF.SOD. Chip Authentication says something about the
    /// document only if this is true for DG14, and Active Authentication only if it is for DG15: otherwise the key could
    /// be anyone's. Who signed is a separate matter, see <see cref="IsAuthentic"/>.
    /// </summary>
    /// <param name="number">the data group number</param>
    public bool IsDataGroupSigned(int number) =>
        Signature == SodSignatureStatus.Valid
        && DataGroups.TryGetValue(number, out DataGroupHashStatus status)
        && status == DataGroupHashStatus.Match;

    internal void SetHashes(IReadOnlyDictionary<int, DataGroupHashStatus> dataGroups, IReadOnlyList<int> notGiven)
    {
        DataGroups = dataGroups;
        DataGroupsNotGiven = notGiven;
    }

    internal void SetSignature(SodSignatureStatus status, string? detail)
    {
        Signature = status;
        SignatureDetail = detail;
    }

    internal void SetDocumentSigner(DocumentSignerStatus status, X509Certificate? csca, string detail)
    {
        DocumentSignerStatus = status;
        Csca = csca;
        DocumentSignerDetail = detail;
    }

    internal void SetRevocation(CscaTrustStore.RevocationCheck check)
    {
        Revocation = check.Status;
        RevocationDetail = check.Detail;
    }
}

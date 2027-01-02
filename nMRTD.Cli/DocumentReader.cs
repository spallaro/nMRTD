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

using System.Globalization;
using nMRTD.Lds;
using nMRTD.Lds.Icao;
using nMRTD.Protocol;
using nMRTD.SmartCards;
using nMRTD.Verification;

using Org.BouncyCastle.Crypto;

namespace nMRTD.Cli;

/// <summary>Which access control protocol to use.</summary>
public enum AccessMode
{
    /// <summary>PACE when the document offers it, otherwise BAC (with the MRZ access key).</summary>
    Auto,

    /// <summary>PACE only (<c>--pace</c>).</summary>
    Pace,

    /// <summary>BAC only (<c>--bac</c>).</summary>
    Bac,
}

/// <summary>Which kind of access key was given.</summary>
public enum AccessKeyMode
{
    /// <summary>MRZ details (document number, date of birth, date of expiry): usable for PACE and BAC.</summary>
    Mrz,

    /// <summary>Card Access Number: usable for PACE only.</summary>
    Can,
}

/// <summary>The access key, together with which kind it is. Exactly one of <see cref="BacKey"/>/<see cref="Can"/>
/// is non-null, matching <see cref="Mode"/>.</summary>
public sealed record AccessCredentials(AccessKeyMode Mode, IBacKeySpec? BacKey, string? Can);

/// <summary>
/// Reads a document end to end through a <see cref="PassportService"/>: access control (PACE or BAC), every
/// standard data group except DG3/DG4, Passive Authentication against EF.SOD (optionally with trusted CSCAs),
/// Chip Authentication and Active Authentication. Fills a <see cref="ReadReport"/>; the progress is written to a
/// log (<c>--verbose</c>).
/// </summary>
public sealed class DocumentReader
{
    private readonly PassportService passportService;
    private readonly TextWriter _out;
    private readonly ReadReport report = new();
    private PaceChipAuthenticationResult? paceChipAuthentication;

    /// <param name="passportService">the opened passport service</param>
    /// <param name="log">where the progress is written (<see cref="TextWriter.Null"/> without <c>--verbose</c>)</param>
    public DocumentReader(PassportService passportService, TextWriter log)
    {
        this.passportService = passportService;
        _out = log;
    }

    public ReadReport Report => report;

    /// <summary>Trusted CSCA certificates (<c>--csca</c>); without them the Document Signer certificate is not
    /// checked against a trust anchor.</summary>
    public CscaTrustStore? TrustStore { get; init; }

    /// <summary>Reads a file completely, or <see langword="null"/> to read it from the passport service.</summary>
    public Func<short, byte[]>? FileReader { get; init; }

    /// <summary>
    /// Authenticates, reads the data groups, checks Passive Authentication (unless
    /// <paramref name="skipPassiveAuthentication"/>) and performs Chip and Active Authentication.
    /// </summary>
    /// <exception cref="ReadFailure">when access control fails or the card cannot be read; its exit code says why</exception>
    public void Read(AccessCredentials credentials, AccessMode mode, bool skipPassiveAuthentication)
    {
        byte[]? atr = null;
        try
        {
            atr = passportService.GetAtr();
            report.Atr = Convert.ToHexString(atr);
        }
        catch (CardServiceException e)
        {
            _out.WriteLine($"Could not read the ATR: {e.Message}");
        }
        DescribeCard(atr);

        Authenticate(credentials, mode);

        Dictionary<int, byte[]> dataGroupBytes = ReadDataGroups();

        if (skipPassiveAuthentication)
        {
            report.PassiveAuthentication.Signature = "skipped";
            report.PassiveAuthentication.Csca = "skipped";
            _out.WriteLine("Passive Authentication skipped (--skip-passive-authentication).");
        }
        else
        {
            byte[] sodBytes;
            try
            {
                sodBytes = ReadFileBytes(PassportService.EF_SOD);
            }
            catch (CardServiceException e)
            {
                throw new ReadFailure(ExitCodes.CommunicationError, $"EF.SOD could not be read: {Describe(e)}", e);
            }
            SODFile? sodFile = null;
            try
            {
                sodFile = new SODFile(new MemoryStream(sodBytes));
            }
            catch (IOException e)
            {
                // A malformed EF.SOD proves nothing about the document: Passive Authentication fails.
                report.PassiveAuthentication.Signature = "invalid";
                report.PassiveAuthentication.Error = $"EF.SOD is malformed: {e.Message}";
                _out.WriteLine($"EF.SOD is malformed: {e.Message}");
            }
            if (sodFile != null)
            {
                VerifyPassiveAuthentication(sodFile, dataGroupBytes);
            }
        }

        // The chip can prove that it holds the private key for the DG14 or DG15 public key; that only says something
        // about the document if the key itself is the one the issuer signed in EF.SOD.
        report.ChipAuthentication.KeyAuthenticated = IsAuthenticatedBySod(14);
        report.ActiveAuthentication.KeyAuthenticated = IsAuthenticatedBySod(15);

        try
        {
            PerformChipAuthentication(passportService, dataGroupBytes.GetValueOrDefault(14));
        }
        catch (Exception e) when (e is not (CardServiceException or ReadFailure))
        {
            // A malformed DG14: report it and go on.
            report.ChipAuthentication.Status = "error";
            report.ChipAuthentication.Error = e.Message;
            _out.WriteLine($"Chip Authentication could not be attempted: {e.Message}");
        }

        // Chip Authentication reads EF.COM as its proof; without it, EF.COM is read here for the LDS version.
        // Not after a failed Chip Authentication: the secure channel is then lost.
        if (report.ChipAuthentication.Status is "not-available" or "error")
        {
            ReadCom();
        }

        // Last: under secure messaging a chip ends the session on an error status, so a failing Active
        // Authentication must not come before anything else.
        try
        {
            PerformActiveAuthentication(dataGroupBytes.GetValueOrDefault(15), dataGroupBytes.GetValueOrDefault(14));
        }
        catch (Exception e) when (e is not (CardServiceException or ReadFailure))
        {
            report.ActiveAuthentication.Status = "error";
            report.ActiveAuthentication.Error = e.Message;
            _out.WriteLine($"Active Authentication could not be attempted: {e.Message}");
        }
    }

    /// <summary>Whether the data group's hash matches EF.SOD and the EF.SOD signature is valid.</summary>
    private bool IsAuthenticatedBySod(int dataGroup) =>
        report.PassiveAuthentication.Signature == "valid"
        && report.DataGroups.Any(d => d.Number == dataGroup && d.Hash == "match");

    /// <summary>PACE or BAC, as <paramref name="mode"/> and the document allow.</summary>
    private void Authenticate(AccessCredentials credentials, AccessMode mode)
    {
        if (mode == AccessMode.Bac)
        {
            PerformBac(credentials);
            return;
        }

        IAccessKeySpec paceKey = credentials.Mode == AccessKeyMode.Can
            ? PaceKeySpec.CreateCanKey(credentials.Can!)
            : PaceKeySpec.CreateMrzKey(credentials.BacKey!);
        if (TryPerformPace(paceKey))
        {
            return;
        }

        if (mode == AccessMode.Pace)
        {
            throw new ReadFailure(ExitCodes.PaceNotAvailable, "PACE was requested (--pace) but the document does not offer it.");
        }
        if (credentials.Mode == AccessKeyMode.Can)
        {
            // A CAN is only valid for PACE (BSI TR-03110): it cannot derive a BAC key.
            throw new ReadFailure(ExitCodes.PaceNotAvailable,
                "The document does not offer PACE, and a Card Access Number can only be used for PACE: use the MRZ access key.");
        }
        _out.WriteLine("PACE not available on this document: falling back to BAC.");
        PerformBac(credentials);
    }

    private void PerformBac(AccessCredentials credentials)
    {
        _out.WriteLine("Performing BAC...");
        try
        {
            passportService.SendSelectApplet(false);
            passportService.DoBAC(credentials.BacKey!);
        }
        catch (CardServiceException e)
        {
            throw AccessFailure("BAC", ExitCodes.BacFailed, $"BAC failed (check the MRZ access key): {e.Message}", e);
        }
        report.AccessProtocol = "BAC";
        _out.WriteLine("BAC completed.");
    }

    /// <summary>Reads EF.CardAccess (if present) looking for a PACEInfo, and performs PACE if found.</summary>
    /// <param name="paceKey">the PACE access key to use (MRZ- or CAN-derived; see <see cref="PaceKeySpec"/>)</param>
    /// <returns><see langword="true"/> if PACE was performed, <see langword="false"/> if the document does not offer it.</returns>
    /// <exception cref="ReadFailure">if PACE was attempted and failed</exception>
    private bool TryPerformPace(IAccessKeySpec paceKey)
    {
        byte[] cardAccessBytes;
        try
        {
            cardAccessBytes = ReadFileBytes(PassportService.EF_CARD_ACCESS);
        }
        catch (CardServiceException e) when (IsErrorStatusWord(e))
        {
            return false;
        }
        catch (CardServiceException e)
        {
            // No usable answer, for example because another program reset the card: whether it offers PACE is not known.
            throw new ReadFailure(ExitCodes.CommunicationError, $"EF.CardAccess could not be read: {Describe(e)}", e);
        }

        CardAccessFile cardAccessFile;
        try
        {
            cardAccessFile = new CardAccessFile(new MemoryStream(cardAccessBytes));
        }
        catch (IOException e)
        {
            // A malformed EF.CardAccess offers no usable PACE.
            _out.WriteLine($"EF.CardAccess is malformed ({e.Message}).");
            return false;
        }
        // A chip with Chip Authentication Mapping must also offer another mapping (Doc 9303-11, 4.4), in any order. Only
        // the first proves that the chip is the original one. The others are for parameters that cannot be used.
        PACEInfo? paceInfo = null;
        object? staticParameters = null;
        ArgumentException? refused = null;
        foreach (PACEInfo candidate in cardAccessFile.GetSecurityInfos().OfType<PACEInfo>()
            .OrderByDescending(info => PACEInfo.ToMappingType(info.GetObjectIdentifier()) == PACEInfo.MappingType.CAM))
        {
            try
            {
                staticParameters = PaceParameters.Resolve(candidate, cardAccessFile.GetSecurityInfos());
                paceInfo = candidate;
                break;
            }
            catch (ArgumentException e)
            {
                _out.WriteLine($"PACE is advertised but its domain parameters cannot be used ({e.Message}).");
                refused = HasExplicitParameters(candidate) ? e : refused;
            }
        }
        if (refused != null && paceInfo == null)
        {
            // Not a reason to use BAC by itself: a copied chip can write parameters of its choice.
            throw new ReadFailure(ExitCodes.PaceFailed,
                $"The document offers PACE with explicit domain parameters that cannot be used ({refused.Message}). Use --bac with the MRZ access key to read it without PACE.", refused);
        }
        if (paceInfo == null || staticParameters == null)
        {
            return false;
        }

        // Standardized domain parameters (parameter id 0-31) or explicit ones from a PACEDomainParameterInfo
        // in EF.CardAccess (parameter id 32 and up, or no parameter id).
        Org.BouncyCastle.Math.BigInteger? parameterId = paceInfo.GetParameterId();
        if (HasExplicitParameters(paceInfo))
        {
            report.ExplicitPaceParameters = true;
            _out.WriteLine("Using explicit PACE domain parameters from EF.CardAccess.");
        }

        _out.WriteLine($"Performing PACE (protocol {paceInfo.GetObjectIdentifier()})...");
        PACEResult pace;
        try
        {
            pace = passportService.DoPace(paceKey, paceInfo.GetObjectIdentifier(), staticParameters, parameterId);
        }
        catch (CardServiceException e)
        {
            throw AccessFailure("PACE", ExitCodes.PaceFailed, DescribePaceFailure(e), e);
        }
        if (pace is PACECAMResult)
        {
            VerifyPaceChipAuthentication(pace);
        }
        try
        {
            passportService.SendSelectApplet(true);
        }
        catch (CardServiceException e)
        {
            throw AccessFailure("PACE", ExitCodes.PaceFailed, DescribePaceFailure(e), e);
        }
        report.AccessProtocol = "PACE";
        report.PaceProtocol = paceInfo.GetObjectIdentifier();
        report.PaceProtocolName = paceInfo.GetProtocolOIDString();
        report.PaceParameterId = parameterId?.IntValue;
        _out.WriteLine("PACE completed; secure messaging established.");
        return true;
    }

    private static bool HasExplicitParameters(PACEInfo info) =>
        info.GetParameterId() is not { } id || id.IntValue > PaceParameters.MaxStandardizedParameterId;

    /// <summary>The proof that the chip is the original one in PACE with Chip Authentication Mapping
    /// (<see cref="Verification.PaceChipAuthentication"/>). EF.CardSecurity is in the master file: this comes before the
    /// selection of the eMRTD application.</summary>
    private void VerifyPaceChipAuthentication(PACEResult pace)
    {
        byte[]? cardSecurity;
        try
        {
            cardSecurity = passportService.ReadMasterFileBytes(PassportService.EF_CARD_SECURITY);
        }
        catch (CardServiceException e) when (!passportService.IsConnectionLost(e))
        {
            // The chip must give it: with an error it cannot avoid the check.
            _out.WriteLine($"EF.CardSecurity could not be read: {Describe(e)}");
            cardSecurity = null;
        }
        catch (CardServiceException e)
        {
            throw new ReadFailure(ExitCodes.CommunicationError, $"EF.CardSecurity could not be read: {e.Message}", e);
        }

        PaceChipAuthenticationResult result = Verification.PaceChipAuthentication.Verify(pace, cardSecurity, TrustStore);
        paceChipAuthentication = result;
        PaceChipAuthenticationReport output = report.PaceChipAuthentication;
        output.Status = result.Status switch
        {
            ChipProofStatus.Succeeded => "succeeded",
            ChipProofStatus.Failed => "failed",
            _ => "error",
        };
        output.PublicKey = result.PublicKeyInfo == null ? null : KeyDescription.Of(result.PublicKeyInfo.GetSubjectPublicKey());
        output.Error = result.Error?.Message ?? result.SignatureDetail;
        output.Signature = result.Signature switch
        {
            SodSignatureStatus.Valid => "valid",
            SodSignatureStatus.Invalid => "invalid",
            _ => "error",
        };
        output.Signer = result.DocumentSigner?.SubjectDN.ToString();
        if (TrustStore != null)
        {
            output.Csca = result.DocumentSigner == null ? "no-certificate" : CscaStatus(result.DocumentSignerStatus);
            output.CscaSubject = result.Csca?.SubjectDN.ToString();
            output.CscaDetail = result.DocumentSignerDetail;
            output.Revocation = RevocationName(result.Revocation);
            output.RevocationDetail = result.RevocationDetail;
        }
        _out.WriteLine($"PACE Chip Authentication: {output.Status}{(output.Error == null ? "" : $" ({output.Error})")}; "
            + $"EF.CardSecurity signature: {output.Signature}, CSCA: {output.Csca}, revocation: {output.Revocation}.");
    }

    private static string CscaStatus(DocumentSignerStatus status) => status switch
    {
        DocumentSignerStatus.Trusted => "trusted",
        DocumentSignerStatus.Untrusted => "untrusted",
        _ => "error",
    };

    private static string RevocationName(RevocationStatus status) => status switch
    {
        RevocationStatus.NotChecked => "not-checked",
        RevocationStatus.Revoked => "revoked",
        RevocationStatus.NotRevoked => "not-revoked",
        RevocationStatus.NoCrl => "no-crl",
        _ => "crl-invalid",
    };

    /// <summary>The failure of PACE or BAC. Without an answer from the card it says nothing about the access key.</summary>
    private ReadFailure AccessFailure(string protocol, int exitCode, string message, CardServiceException e) =>
        passportService.IsConnectionLost(e)
            ? new ReadFailure(ExitCodes.CommunicationError, $"{protocol} was interrupted, the card does not answer: {Describe(e)}", e)
            : new ReadFailure(exitCode, message, e);

    /// <summary>The failure of Chip or Active Authentication when the card does not answer any more: it says nothing about
    /// the chip, so it is not a failed check.</summary>
    private ReadFailure ProofInterrupted(string protocol, ProtocolResult result, Exception e)
    {
        result.Status = "interrupted";
        result.Error = Describe(e);
        string message = $"{protocol} was interrupted, the card does not answer: {result.Error}";
        _out.WriteLine(message);
        return new ReadFailure(ExitCodes.CommunicationError, message, e);
    }

    /// <summary>Why PACE failed, from the step and the status word of the chip: a refused MSE:Set AT usually means
    /// that the document does not take this kind of access key (for instance a CAN), a refused or wrong token in the
    /// last step that the access key is wrong.</summary>
    public static string DescribePaceFailure(CardServiceException e)
    {
        int sw = e.Sw & 0xFFFF;
        string status = e.Sw == CardServiceException.SwNotSet || sw == 0 ? "" : $", status word {sw:X4}";
        int? step = (e as CardServiceProtocolException)?.Step;
        return step switch
        {
            0 => $"PACE failed: the document refused MSE:Set AT{status} (it may not accept this kind of access key, for instance a CAN, or these PACE parameters): {e.Message}",
            4 => $"PACE failed: the document and the terminal did not authenticate each other{status} (check the access key): {e.Message}",
            _ => $"PACE failed{status} (check the access key): {Describe(e)}",
        };
    }

    /// <summary>Whether the chip answered with an error status word (61xx-6Fxx), as opposed to no usable answer.</summary>
    private static bool IsErrorStatusWord(CardServiceException e)
    {
        int sw = e.Sw & 0xFFFF;
        return e.Sw != CardServiceException.SwNotSet && sw >= 0x6200 && sw < 0x7000;
    }

    /// <summary>The message of an exception and of its causes.</summary>
    private static string Describe(Exception e)
    {
        var parts = new List<string>();
        for (Exception? current = e; current != null; current = current.InnerException)
        {
            parts.Add(current.Message);
        }
        return string.Join(": ", parts.Distinct());
    }

    /// <exception cref="CardServiceException">if the file cannot be read; without a status word if the read fails after
    /// the start of the file, because the file is then not absent</exception>
    private byte[] ReadFileBytes(short fid)
    {
        try
        {
            return FileReader is null ? ReadFromService(fid) : FileReader(fid);
        }
        catch (IOException e)
        {
            throw new CardServiceException(e.Message, e);
        }
    }

    private byte[] ReadFromService(short fid)
    {
        using Stream stream = passportService.GetInputStream(fid, PassportService.DefaultMaxBlocksize);
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }

    /// <summary>
    /// The standard data groups, by number and file identifier. DG3 (fingerprints) and DG4 (iris) are left out:
    /// both need Terminal Authentication with an inspection system certificate, which this tool does not have.
    /// </summary>
    private static readonly (int Number, short Fid)[] StandardDataGroups =
    [
        (1, PassportService.EF_DG1),
        (2, PassportService.EF_DG2),
        (5, PassportService.EF_DG5),
        (6, PassportService.EF_DG6),
        (7, PassportService.EF_DG7),
        (8, PassportService.EF_DG8),
        (9, PassportService.EF_DG9),
        (10, PassportService.EF_DG10),
        (11, PassportService.EF_DG11),
        (12, PassportService.EF_DG12),
        (13, PassportService.EF_DG13),
        (14, PassportService.EF_DG14),
        (15, PassportService.EF_DG15),
        (16, PassportService.EF_DG16),
    ];

    /// <summary>Reads every standard data group the document has, and parses it where the library can. Returns
    /// the bytes of each data group read, by number, for the Passive Authentication hash check.</summary>
    private Dictionary<int, byte[]> ReadDataGroups()
    {
        var dataGroupBytes = new Dictionary<int, byte[]>();
        foreach ((int number, short fid) in StandardDataGroups)
        {
            var result = new DataGroupResult(number);
            report.DataGroups.Add(result);
            byte[] bytes;
            try
            {
                bytes = ReadFileBytes(fid);
            }
            catch (CardServiceException e) when (IsErrorStatusWord(e))
            {
                // The chip answered with an error status word (6A82 file not found, typically).
                result.Present = false;
                _out.WriteLine($"DG{number}: not present ({e.Message}).");
                continue;
            }
            catch (Exception e) when (e is CardServiceException or IOException)
            {
                // No answer, a wrong MAC, the card removed, also in the middle of the file: the data group is not
                // known to be absent (result.Present stays null), so reading stops (it used to be reported as not
                // present, and the document as valid).
                throw new ReadFailure(ExitCodes.CommunicationError, $"DG{number} could not be read: {Describe(e)}", e);
            }

            dataGroupBytes[number] = bytes;
            result.Present = true;
            result.Length = bytes.Length;
            result.Content = bytes;
            _out.WriteLine($"DG{number}: read ({bytes.Length} bytes).");
            try
            {
                result.Information = DataGroupFields.For(number, bytes);
                if (number == 1 && result.Information != null)
                {
                    report.Document.DocumentCode = (string?)result.Information["documentCode"];
                    report.Document.IssuingState = (string?)result.Information["issuingState"];
                }
            }
            catch (Exception e)
            {
                result.InformationError = e.Message;
                _out.WriteLine($"DG{number}: could not be parsed ({e.Message}).");
            }
        }
        return dataGroupBytes;
    }

    private void VerifyPassiveAuthentication(SODFile sodFile, IReadOnlyDictionary<int, byte[]> dataGroupBytes)
    {
        _out.WriteLine();
        _out.WriteLine("=== Passive Authentication ===");

        PassiveAuthenticationResult result = Verification.PassiveAuthentication.Verify(sodFile, dataGroupBytes, TrustStore);
        report.PassiveAuthentication.DigestAlgorithm = result.DigestAlgorithm;
        string digest = result.DigestAlgorithm ?? "unknown";
        string notVerifiable = result.DigestAlgorithm == null ? "digest algorithm unknown" : $"digest algorithm {digest} not supported";

        foreach ((int number, DataGroupHashStatus status) in result.DataGroups)
        {
            report.DataGroups.First(d => d.Number == number).Hash = status switch
            {
                DataGroupHashStatus.Match => "match",
                DataGroupHashStatus.Mismatch => "mismatch",
                DataGroupHashStatus.NotVerifiable => "not-verifiable",
                _ => "not-in-sod",
            };
            _out.WriteLine(status switch
            {
                DataGroupHashStatus.Match => $"DG{number}: hash matches EF.SOD ({digest}).",
                DataGroupHashStatus.Mismatch => $"DG{number}: HASH MISMATCH -- this data group does not match what is certified in EF.SOD!",
                DataGroupHashStatus.NotVerifiable => $"DG{number}: the hash in EF.SOD CANNOT BE CHECKED ({notVerifiable}).",
                _ => $"DG{number}: NOT SIGNED -- EF.SOD has no hash for it, so anyone can have written it!",
            });
        }

        // Without a readable list of hashes nothing is known about the data groups that were not read.
        if (HasReadableHashes(sodFile))
        {
            DescribeDataGroupsNotRead(result.DataGroupsNotGiven);
        }

        report.PassiveAuthentication.Signature = result.Signature switch
        {
            SodSignatureStatus.Valid => "valid",
            SodSignatureStatus.Invalid => "invalid",
            _ => "error",
        };
        report.PassiveAuthentication.SignatureAlgorithm = result.SignatureAlgorithm;
        report.PassiveAuthentication.Error = result.SignatureDetail;
        report.PassiveAuthentication.Signer = result.DocumentSigner?.SubjectDN.ToString();
        report.PassiveAuthentication.SignerCertificateValidNow = result.DocumentSigner?.IsValidNow;
        _out.WriteLine(result.Signature switch
        {
            SodSignatureStatus.Valid => $"EF.SOD signature is VALID ({result.SignatureAlgorithm}, signed by: {result.DocumentSigner!.SubjectDN}).",
            SodSignatureStatus.Invalid when result.SignatureDetail != null => $"EF.SOD signature is INVALID: {result.SignatureDetail}",
            SodSignatureStatus.Invalid => "EF.SOD signature is INVALID -- the security object may have been tampered with!",
            _ when result.SignatureAlgorithm == null || result.DocumentSigner == null =>
                "Could not determine the signature algorithm or document signing certificate; cannot verify the EF.SOD signature.",
            _ => $"Could not verify the EF.SOD signature (algorithm '{result.SignatureAlgorithm}' not supported by this CLI): {result.SignatureDetail}",
        });

        DescribeDocumentSigner(result);
        if (paceChipAuthentication != null)
        {
            report.PaceChipAuthentication.CountryCheck = CountryCheck(paceChipAuthentication.CompareCountry(result));
        }
    }

    private static string CountryCheck(IssuingStateStatus status) => status switch
    {
        IssuingStateStatus.NotChecked => "not-checked",
        IssuingStateStatus.Match => "match",
        IssuingStateStatus.Mismatch => "mismatch",
        _ => "not-verifiable",
    };

    private static bool HasReadableHashes(SODFile sodFile)
    {
        try
        {
            sodFile.GetDataGroupHashes();
            return true;
        }
        catch (Exception)
        {
            return false; // Bouncy Castle and the parser report that in several ways, as in PassiveAuthentication.
        }
    }

    /// <summary>Whether the trusted CSCA is of the state that issued the document according to DG1.</summary>
    private void DescribeIssuingState(PassiveAuthenticationResult result)
    {
        if (result.IssuingStateStatus == IssuingStateStatus.NotChecked)
        {
            return;
        }
        report.PassiveAuthentication.IssuingStateCheck = CountryCheck(result.IssuingStateStatus);
        string state = result.IssuingState ?? "unknown";
        _out.WriteLine(result.IssuingStateStatus switch
        {
            IssuingStateStatus.Match => $"The issuing state of the document ({state}) is the country of the CSCA.",
            IssuingStateStatus.Mismatch => $"The document says it was issued by {state}, but the CSCA is of ANOTHER country: {result.Csca!.SubjectDN}!",
            _ => $"The issuing state of the document ({state}) cannot be compared with the country of the CSCA.",
        });
    }

    /// <summary>The data groups that EF.SOD lists and the chip did not give.</summary>
    private void DescribeDataGroupsNotRead(IReadOnlyList<int> numbers)
    {
        static string Names(IEnumerable<int> dataGroups) => string.Join(" ", dataGroups.Select(number => $"DG{number}"));

        report.PassiveAuthentication.SignedNotRead = numbers.Count == 0 ? "none" : Names(numbers);
        _out.WriteLine($"Data groups with a hash in EF.SOD that were not read: {report.PassiveAuthentication.SignedNotRead}.");

        List<int> missing = numbers.Where(number => number is not (3 or 4)).ToList();
        if (missing.Count > 0)
        {
            report.PassiveAuthentication.Missing = Names(missing);
            _out.WriteLine($"WARNING: EF.SOD lists {report.PassiveAuthentication.Missing}, but the chip did not give "
                + "it -- a copied chip can hide DG14 or DG15 to avoid Chip or Active Authentication!");
        }
    }

    /// <summary>The check of the Document Signer certificate against the trusted CSCAs, and its revocation.</summary>
    private void DescribeDocumentSigner(PassiveAuthenticationResult result)
    {
        if (result.DocumentSigner is not { } documentSigner)
        {
            if (TrustStore != null)
            {
                report.PassiveAuthentication.Csca = "no-certificate";
            }
            return;
        }
        if (TrustStore == null)
        {
            _out.WriteLine(
                "NOTE: this only proves EF.SOD and the data groups above are internally consistent and unmodified. "
                + "The document signing certificate itself was NOT validated against a trusted CSCA root (use --csca "
                + "to give trusted CSCA certificates), so this does NOT prove the document was issued by a legitimate authority.");
            return;
        }

        report.PassiveAuthentication.Csca = CscaStatus(result.DocumentSignerStatus);
        report.PassiveAuthentication.CscaSubject = result.Csca?.SubjectDN.ToString();
        report.PassiveAuthentication.CscaDetail = result.DocumentSignerDetail;
        _out.WriteLine(result.DocumentSignerStatus switch
        {
            DocumentSignerStatus.Trusted => $"Document Signer certificate is issued by the trusted CSCA {result.Csca!.SubjectDN} ({result.DocumentSignerDetail}).",
            DocumentSignerStatus.Untrusted => $"Document Signer certificate is NOT issued by a trusted CSCA: {result.DocumentSignerDetail}.",
            _ => $"Could not check the Document Signer certificate against the trusted CSCAs: {result.DocumentSignerDetail}",
        });
        if (result.DocumentSignerStatus == DocumentSignerStatus.NotVerifiable)
        {
            return;
        }
        _out.WriteLine(documentSigner.IsValidNow
            ? $"Document Signer certificate valid until {documentSigner.NotAfter:yyyy-MM-dd}."
            : $"Document Signer certificate expired on {documentSigner.NotAfter:yyyy-MM-dd} (normal for an expired document).");

        DescribeIssuingState(result);

        if (result.Revocation == RevocationStatus.NotChecked)
        {
            _out.WriteLine(result.DocumentSignerStatus == DocumentSignerStatus.Trusted
                ? "NOTE: revocation is not checked: no certificate revocation list (.crl) in the --csca path."
                : "Revocation is not checked: the Document Signer certificate is not trusted.");
            return;
        }
        if (result.Revocation == RevocationStatus.NoCrl)
        {
            _out.WriteLine($"No CRL of {result.Csca!.SubjectDN}; CRLs given: "
                + string.Join("; ", TrustStore.Crls.Select(crl => crl.IssuerDN.ToString()).Distinct()) + ".");
        }
        report.PassiveAuthentication.Revocation = RevocationName(result.Revocation);
        report.PassiveAuthentication.RevocationDetail = result.RevocationDetail;
        _out.WriteLine(result.Revocation == RevocationStatus.Revoked
            ? $"Document Signer certificate is REVOKED: {result.RevocationDetail}."
            : $"Revocation: {report.PassiveAuthentication.Revocation} ({result.RevocationDetail}).");
    }

    /// <summary>
    /// Fills in what the ATR and the reader say about the card: whether it is contactless, its ISO/IEC 14443 type
    /// and UID (the reader answers PC/SC GET DATA; nothing reaches the chip), and the data objects of the historical
    /// bytes, such as the card capabilities. Nothing here stops reading.
    /// </summary>
    private void DescribeCard(byte[]? atrBytes)
    {
        CardInfo card = report.Card;
        try
        {
            card.Contactless = Atr.Parse(atrBytes)?.IsPseudoAtr();
        }
        catch (IOException e)
        {
            _out.WriteLine($"The ATR is not well-formed: {e.Message}");
        }

        try
        {
            card.ContactlessType = passportService.GetIso14443Type()?.ToString();
            byte[]? uid = passportService.GetUid();
            card.Uid = uid == null ? null : Convert.ToHexString(uid);
            byte[]? historicalBytes = passportService.GetHistoricalBytes();
            if (historicalBytes is { Length: > 0 })
            {
                card.HistoricalBytes = Convert.ToHexString(historicalBytes);
                AtrInfo info = AtrInfo.FromHistoricalBytes(historicalBytes);
                int[] tags = info.GetTags();
                card.DataObjects = tags.Length == 0 ? null : string.Join(" ", tags.Select(tag => tag.ToString("X2", CultureInfo.InvariantCulture)));
                if (info.GetCardCapabilities() is { } capabilities)
                {
                    card.CardCapabilities = new CardCapabilitiesInfo
                    {
                        CommandChaining = capabilities.IsCommandChainingSupported(),
                        ExtendedLength = capabilities.IsExtendedLengthSupported(),
                        ExtendedLengthInfo = capabilities.IsExtendedLengthInfoInEfAtrInfo(),
                        LogicalChannels = capabilities.GetMaxLogicalChannels(),
                    };
                }
            }
        }
        catch (CardServiceException e)
        {
            _out.WriteLine($"Could not read the card information: {e.Message}");
        }
    }

    /// <summary>
    /// Performs Chip Authentication with the chip's key from DG14 (<see cref="Verification.ChipAuthentication"/>). DG14's
    /// own integrity is covered by Passive Authentication, which runs first.
    /// </summary>
    private void PerformChipAuthentication(PassportService passportService, byte[]? dg14Bytes)
    {
        _out.WriteLine();
        _out.WriteLine("=== Chip Authentication ===");

        if (dg14Bytes == null)
        {
            _out.WriteLine("DG14 not present; Chip Authentication is not available on this document.");
            return;
        }

        var dg14 = new DG14File(new MemoryStream(dg14Bytes));
        ChipAuthenticationPublicKeyInfo? publicKeyInfo = Verification.ChipAuthentication.SelectKey(dg14, out ChipAuthenticationInfo? protocolInfo);
        if (publicKeyInfo == null && dg14.GetSecurityInfos().OfType<ChipAuthenticationInfo>().Any())
        {
            // The document offers the protocol: without the key it must not look like one that does not.
            report.ChipAuthentication.Status = "error";
            report.ChipAuthentication.Error = "DG14 offers Chip Authentication but has no readable public key";
            _out.WriteLine($"Chip Authentication could not be attempted: {report.ChipAuthentication.Error}.");
            return;
        }
        if (publicKeyInfo == null)
        {
            _out.WriteLine("DG14 has no ChipAuthenticationPublicKeyInfo; Chip Authentication is not available on this document.");
            return;
        }

        report.ChipAuthentication.Protocol = protocolInfo?.GetObjectIdentifier() ?? publicKeyInfo.GetObjectIdentifier();
        report.ChipAuthentication.ProtocolName = protocolInfo?.GetProtocolOIDString() ?? publicKeyInfo.GetProtocolOIDString();
        report.ChipAuthentication.PublicKey = KeyDescription.Of(publicKeyInfo.GetSubjectPublicKey());
        _out.WriteLine(
            $"Performing Chip Authentication (protocol {protocolInfo?.GetProtocolOIDString() ?? "inferred from the public key"}, "
            + $"chip key {report.ChipAuthentication.PublicKey}"
            + $"{(publicKeyInfo.GetKeyId() is { } keyId ? $", key ID {keyId}" : "")})...");

        Exception? error;
        try
        {
            ChipAuthenticationResult result = Verification.ChipAuthentication.Perform(passportService, dg14);
            error = result.Error;
            if (result.Status == ChipProofStatus.Succeeded)
            {
                report.ChipAuthentication.Status = "succeeded";
                _out.WriteLine(
                    "Chip Authentication succeeded: the start of EF.COM was read with the new "
                    + "session keys, so the chip holds the private key for the DG14 public key.");
                ReadCom();
                return;
            }
        }
        catch (Exception e) when (passportService.IsConnectionLost(e))
        {
            throw ProofInterrupted("Chip Authentication", report.ChipAuthentication, e);
        }

        report.ChipAuthentication.Status = "failed";
        report.ChipAuthentication.Error = error?.Message;
        _out.WriteLine($"Chip Authentication FAILED: {error?.GetType().Name}: {error?.Message}");
        for (Exception? inner = error?.InnerException; inner != null; inner = inner.InnerException)
        {
            _out.WriteLine($"  caused by {inner.GetType().Name}: {inner.Message}");
        }
    }

    /// <summary>
    /// Performs Active Authentication with the DG15 key (<see cref="Verification.ActiveAuthentication"/>). DG15's
    /// integrity is covered by Passive Authentication.
    /// </summary>
    private void PerformActiveAuthentication(byte[]? dg15Bytes, byte[]? dg14Bytes)
    {
        _out.WriteLine();
        _out.WriteLine("=== Active Authentication ===");

        if (dg15Bytes == null)
        {
            _out.WriteLine("DG15 not present; Active Authentication is not available on this document.");
            return;
        }
        var dg15 = new DG15File(new MemoryStream(dg15Bytes));
        AsymmetricKeyParameter? publicKey = dg15.GetPublicKey();
        if (publicKey == null)
        {
            // The document offers the protocol: without the key it must not look like one that does not.
            report.ActiveAuthentication.Status = "error";
            report.ActiveAuthentication.Error = "the DG15 public key could not be decoded";
            _out.WriteLine($"Active Authentication could not be attempted: {report.ActiveAuthentication.Error}.");
            return;
        }

        DG14File? dg14 = dg14Bytes == null ? null : new DG14File(new MemoryStream(dg14Bytes));
        report.ActiveAuthentication.PublicKey = KeyDescription.Of(publicKey);
        _out.WriteLine($"Performing Active Authentication (key {report.ActiveAuthentication.PublicKey})...");

        ActiveAuthenticationResult result;
        try
        {
            result = Verification.ActiveAuthentication.Perform(passportService, dg15, dg14);
        }
        catch (Exception e) when (passportService.IsConnectionLost(e))
        {
            throw ProofInterrupted("Active Authentication", report.ActiveAuthentication, e);
        }
        if (result.Error != null)
        {
            // Not a wrong signature: the challenge got no usable answer (for example the secure channel was
            // already lost), which does not show that the chip is a copy.
            report.ActiveAuthentication.Status = "error";
            report.ActiveAuthentication.Error = result.Error.Message;
            _out.WriteLine($"Active Authentication could not be completed: the chip did not answer the challenge ({result.Error.Message}).");
            return;
        }

        report.ActiveAuthentication.Protocol = result.Algorithm;
        switch (result.Status)
        {
            case ChipProofStatus.Succeeded:
                report.ActiveAuthentication.Status = "succeeded";
                _out.WriteLine($"Active Authentication succeeded ({result.Algorithm}): the chip signed the challenge with the private key for the DG15 public key.");
                break;
            case ChipProofStatus.Failed:
                report.ActiveAuthentication.Status = "failed";
                report.ActiveAuthentication.Error = "signature does not verify";
                _out.WriteLine($"Active Authentication FAILED ({result.Algorithm}): the signature does not verify with the DG15 public key -- the chip may be a copy!");
                break;
            default:
                report.ActiveAuthentication.Status = "unverifiable";
                _out.WriteLine($"Active Authentication response received but cannot be verified: {result.Algorithm}.");
                break;
        }
    }

    /// <summary>Reads EF.COM for the LDS version. A failure is only logged: no check depends on it.</summary>
    private void ReadCom()
    {
        try
        {
            DescribeCom(ReadFileBytes(PassportService.EF_COM));
        }
        catch (CardServiceException e)
        {
            _out.WriteLine($"EF.COM could not be read ({Describe(e)}).");
        }
    }

    /// <summary>The LDS and Unicode versions from EF.COM; a malformed EF.COM is only logged.</summary>
    private void DescribeCom(byte[] comBytes)
    {
        try
        {
            var com = new COMFile(new MemoryStream(comBytes));
            report.Document.LdsVersion = com.GetLDSVersion();
            report.Document.UnicodeVersion = com.GetUnicodeVersion();
            _out.WriteLine($"EF.COM: LDS {report.Document.LdsVersion}, Unicode {report.Document.UnicodeVersion}.");
        }
        catch (Exception e)
        {
            _out.WriteLine($"EF.COM could not be parsed ({e.Message}).");
        }
    }
}

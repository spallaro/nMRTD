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
using nMRTD.Protocol;
using nMRTD.SmartCards;

namespace nMRTD.Verification;

/// <summary>Whether the chip proved that it is the original, with Chip or Active Authentication.</summary>
/// <remarks>The proof is about the key in DG14 or DG15: it counts only if that data group is authentic, see
/// <see cref="PassiveAuthenticationResult.IsDataGroupSigned"/>.</remarks>
public enum ChipProofStatus
{
    /// <summary>The document does not offer the protocol.</summary>
    NotAvailable,

    /// <summary>The chip has the private key.</summary>
    Succeeded,

    /// <summary>The chip did not prove that it has the private key: it may be a copy.</summary>
    Failed,

    /// <summary>The answer of the chip cannot be checked, which says nothing about the chip.</summary>
    NotVerifiable,
}

/// <summary>The outcome of <see cref="ChipAuthentication.Perform"/>.</summary>
/// <param name="Status">whether the chip has the private key</param>
/// <param name="PublicKeyInfo">the chip's public key that was used, from DG14</param>
/// <param name="ProtocolInfo">the protocol, from DG14; <c>null</c> if DG14 does not say it, and then it was inferred from
/// the type of the key</param>
/// <param name="Error">why it failed, or could not be verified</param>
/// <param name="Agreement">the result of the protocol, which Terminal Authentication needs
/// (<c>PassportService.DoEACTA</c>); <c>null</c> if it was not completed</param>
public sealed record ChipAuthenticationResult(
    ChipProofStatus Status,
    ChipAuthenticationPublicKeyInfo? PublicKeyInfo = null,
    ChipAuthenticationInfo? ProtocolInfo = null,
    Exception? Error = null,
    EACCAResult? Agreement = null);

/// <summary>
/// Chip Authentication (BSI TR-03110, ICAO Doc 9303-11, 6.2) with the key of DG14, and the proof that it worked.
/// </summary>
/// <remarks>Not part of JMRTD, which runs the protocol (<see cref="PassportService.DoEACCA"/>) and leaves to the
/// application the choice of the key and the proof.</remarks>
public static class ChipAuthentication
{
    private const int ProofLength = 8;

    /// <summary>
    /// Runs Chip Authentication with the first key of DG14, then reads the start of EF.COM from the chip with the new
    /// session keys: only a chip that has the private key of DG14 can answer.
    /// </summary>
    /// <param name="service">the service, after PACE or BAC</param>
    /// <param name="dg14">DG14, or <c>null</c> if the document does not have it</param>
    /// <returns>the outcome. After <see cref="ChipProofStatus.Failed"/> the secure channel is lost: nothing more can be
    /// read. <see cref="ChipAuthenticationResult.Error"/> says why it failed: a bad contact with the reader can be the
    /// cause too, so try again before concluding that the chip is a copy.</returns>
    /// <remarks>A service created without the check of the MACs cannot tell who answers: the outcome is then never
    /// <see cref="ChipProofStatus.Succeeded"/>, but <see cref="ChipProofStatus.NotVerifiable"/>.</remarks>
    /// <exception cref="CardServiceException">if the connection with the chip was lost</exception>
    public static ChipAuthenticationResult Perform(PassportService service, DG14File? dg14)
    {
        ArgumentNullException.ThrowIfNull(service);

        ChipAuthenticationPublicKeyInfo? publicKeyInfo = SelectKey(dg14, out ChipAuthenticationInfo? protocolInfo);
        if (publicKeyInfo == null)
        {
            return new ChipAuthenticationResult(ChipProofStatus.NotAvailable);
        }

        EACCAResult? agreement = null;
        try
        {
            agreement = service.DoEACCA(publicKeyInfo.GetKeyId(), protocolInfo?.GetObjectIdentifier(),
                publicKeyInfo.GetObjectIdentifier(), publicKeyInfo.GetSubjectPublicKey());
            ProveNewSessionKeys(service);
            return service.ShouldCheckMac()
                ? new ChipAuthenticationResult(ChipProofStatus.Succeeded, publicKeyInfo, protocolInfo, Agreement: agreement)
                : new ChipAuthenticationResult(ChipProofStatus.NotVerifiable, publicKeyInfo, protocolInfo,
                    new InvalidOperationException("The service does not check the MACs of the chip's answers"), agreement);
        }
        catch (Exception e) when (!service.IsConnectionLost(e))
        {
            return new ChipAuthenticationResult(ChipProofStatus.Failed, publicKeyInfo, protocolInfo, e, agreement);
        }
    }

    /// <summary>The key and the protocol that <see cref="Perform"/> uses.</summary>
    /// <param name="dg14">DG14, or <c>null</c> if the document does not have it</param>
    /// <param name="protocolInfo">the protocol, or <c>null</c> if DG14 does not say it</param>
    /// <returns>the first public key of DG14, or <c>null</c> if Chip Authentication is not available</returns>
    public static ChipAuthenticationPublicKeyInfo? SelectKey(DG14File? dg14, out ChipAuthenticationInfo? protocolInfo)
    {
        protocolInfo = null;
        IReadOnlyCollection<SecurityInfo> securityInfos = dg14?.GetSecurityInfos() ?? [];
        ChipAuthenticationPublicKeyInfo? publicKeyInfo = securityInfos.OfType<ChipAuthenticationPublicKeyInfo>().FirstOrDefault();
        if (publicKeyInfo == null)
        {
            return null;
        }

        // The ChipAuthenticationInfo of the same key ID. With a single one and no key IDs, that one applies; without
        // any, the protocol is inferred from the OID of the public key (as JMRTD does).
        List<ChipAuthenticationInfo> protocolInfos = securityInfos.OfType<ChipAuthenticationInfo>().ToList();
        protocolInfo = protocolInfos.FirstOrDefault(info => Equals(info.GetKeyId(), publicKeyInfo.GetKeyId()))
            ?? (protocolInfos.Count == 1 ? protocolInfos[0] : null);
        return publicKeyInfo;
    }

    /// <summary>
    /// Gets an answer from the chip under the new session keys. Chip Authentication itself does not show that the chip
    /// computed the same keys.
    /// </summary>
    /// <remarks>
    /// Reading EF.COM with <see cref="PassportService.GetInputStream(short, int)"/> is not enough: the service keeps the
    /// files already read, so if EF.COM was one of them no command would reach the chip, and a copy would pass. The
    /// command is therefore sent here. EF.COM is selected through the service before, so that the file the service
    /// takes as selected is also the one that this command leaves selected in the chip. What proves the keys is the MAC
    /// of the answer; that the content is the one of EF.COM is only a further check.
    /// </remarks>
    private static void ProveNewSessionKeys(PassportService service)
    {
        byte[] expected = new byte[ProofLength];
        int length = 0;
        using (CardFileInputStream com = service.GetInputStream(PassportService.EF_COM, PassportService.DefaultMaxBlocksize))
        {
            int read;
            while (length < ProofLength && (read = com.Read(expected, length, ProofLength - length)) > 0)
            {
                length += read;
            }
        }

        var sender = new ReadBinaryAPDUSender(service.GetSecureMessagingAPDUSender());
        SecureMessagingWrapper? wrapper = service.GetWrapper();
        sender.SendSelectFile(wrapper, PassportService.EF_COM);
        byte[]? answer = sender.SendReadBinary(wrapper, 0, 0, length, isSfiEnabled: false, isTlvEncodedOffsetNeeded: false);
        if (length == 0 || answer == null || !answer.AsSpan().SequenceEqual(expected.AsSpan(0, length)))
        {
            throw new CardServiceException("The chip did not answer with the session keys of Chip Authentication");
        }
    }
}

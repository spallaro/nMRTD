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

using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;

using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace nMRTD.Lds;

/// <summary>
/// Finds the static domain parameters to pass to <see cref="PassportService.DoPace"/> for a
/// <see cref="PACEInfo"/> read from EF.CardAccess. Not part of JMRTD, where the caller does this.
/// </summary>
/// <remarks>
/// As Doc 9303-11 (8th ed.) (PACEInfo, PACEDomainParameterInfo) and BSI TR-03110-3 describe it:
/// <list type="bullet">
/// <item>a parameter id from 0 to 31 names standardized domain parameters (<see cref="PACEInfo.ToParameterSpec(BigInteger)"/>);</item>
/// <item>any other parameter id (32 and up) names the <see cref="PACEDomainParameterInfo"/> with the same
/// parameter id, which carries explicit domain parameters;</item>
/// <item>without a parameter id, the document has one set of explicit domain parameters, the only
/// <see cref="PACEDomainParameterInfo"/> for the protocol.</item>
/// </list>
/// A <see cref="PACEDomainParameterInfo"/> belongs to a PACEInfo when its protocol identifier (for example
/// <c>id-PACE-ECDH-GM</c>) is the prefix of the PACEInfo's (for example <c>id-PACE-ECDH-GM-AES-CBC-CMAC-128</c>).
/// <para>EF.CardAccess is not signed and is read before PACE, so anyone can write explicit domain parameters. In a weak
/// group a false chip could find the access key from one attempt. They are therefore accepted only if they are those of
/// a published group: an elliptic curve that Bouncy Castle knows by name, over a prime field and with an order of at
/// least 192 bits, or a Diffie-Hellman group of RFC 5114 (the standardized ones), RFC 3526 or RFC 7919 with a prime of
/// at least 2048 bits. <see cref="PACEDomainParameterInfo.GetParameters"/> returns them without this check.</para>
/// </remarks>
public static class PaceParameters
{
    /// <summary>The largest parameter id of the standardized domain parameters (BSI TR-03110-3, table 4).</summary>
    public const int MaxStandardizedParameterId = 31;

    /// <summary>The smallest order among the standardized curves (P-192).</summary>
    private const int MinCurveOrderBits = 192;

    /// <summary>Returns the static domain parameters for <paramref name="paceInfo"/>:
    /// <see cref="Org.BouncyCastle.Crypto.Parameters.DHParameters"/> or
    /// <see cref="Org.BouncyCastle.Crypto.Parameters.ECDomainParameters"/>.</summary>
    /// <param name="paceInfo">the PACEInfo to use</param>
    /// <param name="securityInfos">all the security infos of EF.CardAccess, which hold the
    /// <see cref="PACEDomainParameterInfo"/>s for explicit domain parameters</param>
    /// <exception cref="ArgumentException">if the parameters cannot be found: an unknown standardized
    /// parameter id, or no single matching <see cref="PACEDomainParameterInfo"/>; or if explicit parameters are not
    /// those of a published group</exception>
    public static object Resolve(PACEInfo paceInfo, IEnumerable<SecurityInfo> securityInfos)
    {
        ArgumentNullException.ThrowIfNull(paceInfo);
        ArgumentNullException.ThrowIfNull(securityInfos);

        BigInteger? parameterId = paceInfo.GetParameterId();
        if (parameterId != null && parameterId.SignValue >= 0 && parameterId.CompareTo(BigInteger.ValueOf(MaxStandardizedParameterId)) <= 0)
        {
            try
            {
                return PACEInfo.ToParameterSpec(parameterId);
            }
            catch (FormatException e)
            {
                throw new ArgumentException($"Unknown standardized PACE domain parameters {parameterId}", nameof(paceInfo), e);
            }
        }

        string protocol = paceInfo.GetObjectIdentifier();
        List<PACEDomainParameterInfo> candidates = securityInfos
            .OfType<PACEDomainParameterInfo>()
            .Where(info => protocol.StartsWith(info.GetObjectIdentifier() + ".", StringComparison.Ordinal))
            .Where(info => parameterId == null || parameterId.Equals(info.GetParameterId()))
            .ToList();
        if (candidates.Count != 1)
        {
            string wanted = parameterId == null ? "without a parameter id" : $"with parameter id {parameterId}";
            throw new ArgumentException(
                $"Expected one PACEDomainParameterInfo {wanted} for {protocol}, found {candidates.Count}", nameof(securityInfos));
        }

        object parameters;
        try
        {
            parameters = candidates[0].GetParameters();
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException)
        {
            throw new ArgumentException($"Unusable PACEDomainParameterInfo for {protocol}: {e.Message}", nameof(securityInfos), e);
        }
        return PublishedGroup(parameters)
            ?? throw new ArgumentException($"The explicit domain parameters for {protocol} are not those of a published group", nameof(securityInfos));
    }

    /// <summary>The published group with these parameters, or <c>null</c>. A curve is the published one, with its cofactor,
    /// which the explicit parameters can leave out.</summary>
    private static object? PublishedGroup(object parameters) => parameters switch
    {
        ECDomainParameters curve when curve.N.BitLength >= MinCurveOrderBits => ECNamedCurveTable.Names
            .Select(ECNamedCurveTable.GetByName)
            .Where(known => known != null && IsSame(curve, known))
            .Select(known => new ECDomainParameters(known))
            .FirstOrDefault(),
        DHParameters group when PublishedDhGroups().Any(known => IsSame(group, known)) => group,
        _ => null,
    };

    private static bool IsSame(ECDomainParameters curve, X9ECParameters known) =>
        ECAlgorithms.IsFpCurve(known.Curve) && ECAlgorithms.IsFpCurve(curve.Curve)
        && curve.N.Equals(known.N)
        && (curve.H == null || curve.H.Equals(known.H))
        && curve.Curve.Field.Characteristic.Equals(known.Curve.Field.Characteristic)
        && curve.Curve.A.ToBigInteger().Equals(known.Curve.A.ToBigInteger())
        && curve.Curve.B.ToBigInteger().Equals(known.Curve.B.ToBigInteger())
        && curve.G.GetEncoded(false).AsSpan().SequenceEqual(known.G.GetEncoded(false));

    /// <summary>The subgroup order must be there and be the true one: the check of the chip's public key depends on it.</summary>
    private static bool IsSame(DHParameters group, DHParameters known) =>
        group.P.Equals(known.P) && group.G.Equals(known.G)
        && (known.Q ?? known.P.ShiftRight(1)).Equals(group.Q); // without q: p = 2q + 1

    private static IEnumerable<DHParameters> PublishedDhGroups() =>
    [
        .. Enumerable.Range(0, 3).Select(id => (DHParameters)PACEInfo.ToParameterSpec(id)),
        DHStandardGroups.rfc3526_2048, DHStandardGroups.rfc3526_3072, DHStandardGroups.rfc3526_4096,
        DHStandardGroups.rfc3526_6144, DHStandardGroups.rfc3526_8192,
        DHStandardGroups.rfc7919_ffdhe2048, DHStandardGroups.rfc7919_ffdhe3072, DHStandardGroups.rfc7919_ffdhe4096,
        DHStandardGroups.rfc7919_ffdhe6144, DHStandardGroups.rfc7919_ffdhe8192,
    ];
}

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

using System.Security.Cryptography;
using nMRTD.Lds;
using nMRTD.Lds.Icao;
using nMRTD.SmartCards;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace nMRTD.Verification;

/// <summary>The outcome of Active Authentication.</summary>
/// <param name="Status">whether the chip has the private key</param>
/// <param name="Algorithm">the signature algorithm, or why the signature cannot be verified; <c>null</c> if the document
/// does not offer Active Authentication or the chip did not sign</param>
/// <param name="Error">why the chip did not sign the challenge, if it failed for that</param>
public sealed record ActiveAuthenticationResult(ChipProofStatus Status, string? Algorithm = null, Exception? Error = null);

/// <summary>
/// Active Authentication (ICAO Doc 9303-11, 6.1): the chip signs a random challenge with the private key of DG15.
/// </summary>
/// <remarks>Not part of JMRTD, which exchanges the challenge and the response
/// (<see cref="PassportService.DoAA"/>) and leaves the verification to the application.</remarks>
public static class ActiveAuthentication
{
    private const int ChallengeLength = 8;

    /// <summary>Sends a random challenge to the chip and verifies its signature.</summary>
    /// <param name="service">the service, after PACE or BAC. Run it last: under secure messaging a chip ends the session
    /// when it answers with an error</param>
    /// <param name="dg15">DG15, or <c>null</c> if the document does not have it</param>
    /// <param name="dg14">DG14, or <c>null</c> if the document does not have it: it names the hash of ECDSA keys</param>
    /// <returns>the outcome. A chip that refuses to sign has <see cref="ChipProofStatus.Failed"/>, with the reason in
    /// <see cref="ActiveAuthenticationResult.Error"/>: a copy can do that, but so does a chip whose session was already
    /// lost, for example after a failed Chip Authentication.</returns>
    /// <exception cref="CardServiceException">if the connection with the chip was lost</exception>
    public static ActiveAuthenticationResult Perform(PassportService service, DG15File? dg15, DG14File? dg14 = null)
    {
        ArgumentNullException.ThrowIfNull(service);
        if (dg15 == null)
        {
            return new ActiveAuthenticationResult(ChipProofStatus.NotAvailable);
        }
        AsymmetricKeyParameter? publicKey = dg15.GetPublicKey();
        if (publicKey == null)
        {
            return new ActiveAuthenticationResult(ChipProofStatus.NotVerifiable, "the public key of DG15 could not be decoded");
        }

        string? signatureAlgorithmOid = dg14?.GetSecurityInfos().OfType<ActiveAuthenticationInfo>().FirstOrDefault()?.GetSignatureAlgorithmOID();
        byte[] challenge = new byte[ChallengeLength];
        RandomNumberGenerator.Fill(challenge);
        byte[] response;
        try
        {
            response = service.DoAA(publicKey, null, signatureAlgorithmOid ?? "", challenge).GetResponse() ?? [];
        }
        catch (Exception e) when (!service.IsConnectionLost(e))
        {
            return new ActiveAuthenticationResult(ChipProofStatus.Failed, Error: e);
        }
        return Verify(publicKey, signatureAlgorithmOid, challenge, response);
    }

    /// <summary>Verifies the response of a chip to a challenge.</summary>
    /// <param name="publicKey">the public key of DG15</param>
    /// <param name="signatureAlgorithmOid">the ECDSA signature algorithm from the <see cref="ActiveAuthenticationInfo"/>
    /// in DG14, or <c>null</c> if DG14 has none (it is only needed for ECDSA keys)</param>
    /// <param name="challenge">the challenge sent to the chip</param>
    /// <param name="response">the chip's response</param>
    /// <returns>the outcome; <see cref="ChipProofStatus.NotVerifiable"/> for an ECDSA key without a known signature
    /// algorithm and for a key of another type</returns>
    public static ActiveAuthenticationResult Verify(AsymmetricKeyParameter publicKey, string? signatureAlgorithmOid, byte[] challenge, byte[] response)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(challenge);
        ArgumentNullException.ThrowIfNull(response);

        switch (publicKey)
        {
            case RsaKeyParameters rsa:
                return VerifyRsa(rsa, challenge, response);
            case ECPublicKeyParameters ec:
                if (signatureAlgorithmOid == null)
                {
                    return new ActiveAuthenticationResult(ChipProofStatus.NotVerifiable, "ECDSA (DG14 has no ActiveAuthenticationInfo naming the hash)");
                }
                string mnemonic;
                try
                {
                    mnemonic = ActiveAuthenticationInfo.LookupMnemonicByOID(signatureAlgorithmOid);
                }
                catch (Exception e) when (e is ArgumentException or FormatException or NotSupportedException)
                {
                    return new ActiveAuthenticationResult(ChipProofStatus.NotVerifiable, $"ECDSA (unknown signature algorithm {signatureAlgorithmOid})");
                }
                return new ActiveAuthenticationResult(
                    VerifyEcdsa(ec, mnemonic, challenge, response) ? ChipProofStatus.Succeeded : ChipProofStatus.Failed, mnemonic);
            default:
                return new ActiveAuthenticationResult(ChipProofStatus.NotVerifiable, publicKey.GetType().Name);
        }
    }

    /// <summary>ISO/IEC 9796-2 digital signature scheme 1, with the challenge as the non-recoverable part. The
    /// hash is implicit SHA-1 (trailer 0xBC) or named in an explicit trailer (0x..CC); each is tried.</summary>
    private static ActiveAuthenticationResult VerifyRsa(RsaKeyParameters key, byte[] challenge, byte[] response)
    {
        (Func<IDigest> Digest, bool Implicit, string Name)[] candidates =
        [
            (() => new Sha1Digest(), true, "SHA-1"),
            (() => new Sha1Digest(), false, "SHA-1"),
            (() => new Sha224Digest(), false, "SHA-224"),
            (() => new Sha256Digest(), false, "SHA-256"),
            (() => new Sha384Digest(), false, "SHA-384"),
            (() => new Sha512Digest(), false, "SHA-512"),
        ];
        if (response.Length == 0)
        {
            return new ActiveAuthenticationResult(ChipProofStatus.Failed, "RSA ISO/IEC 9796-2");
        }

        foreach ((Func<IDigest> digest, bool isImplicit, string name) in candidates)
        {
            try
            {
                var verifier = new Iso9796d2Signer(new RsaEngine(), digest(), isImplicit);
                verifier.Init(false, key);
                verifier.UpdateWithRecoveredMessage(response);
                verifier.BlockUpdate(challenge, 0, challenge.Length);
                if (verifier.VerifySignature(response))
                {
                    return new ActiveAuthenticationResult(ChipProofStatus.Succeeded, $"RSA ISO/IEC 9796-2, {name}");
                }
            }
            catch (Exception e) when (e is CryptoException or InvalidOperationException or ArgumentException)
            {
                // The response does not use this hash or trailer (Bouncy Castle throws InvalidOperationException for a
                // trailer naming another hash), or it is not a signature with this key at all, such as one longer than
                // the modulus (DataLengthException): try the next one.
            }
        }

        return new ActiveAuthenticationResult(ChipProofStatus.Failed, "RSA ISO/IEC 9796-2");
    }

    /// <summary>ECDSA with a plain signature, r || s (BSI TR-03111).</summary>
    private static bool VerifyEcdsa(ECPublicKeyParameters key, string mnemonic, byte[] challenge, byte[] response)
    {
        if (response.Length == 0 || response.Length % 2 != 0)
        {
            return false;
        }

        byte[] hash = DigestUtilities.CalculateDigest(Util.InferDigestAlgorithmFromSignatureAlgorithm(mnemonic)!, challenge);
        var verifier = new ECDsaSigner();
        verifier.Init(false, key);
        int half = response.Length / 2;
        return verifier.VerifySignature(hash, new BigInteger(1, response, 0, half), new BigInteger(1, response, half, half));
    }
}

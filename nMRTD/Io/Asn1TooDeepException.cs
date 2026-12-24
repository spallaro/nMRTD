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

namespace nMRTD.Io;

/// <summary>
/// Thrown when ASN.1 from the chip is nested beyond <see cref="Asn1Depth.MaxDepth"/>. It is an
/// <see cref="IOException"/> so that the existing handlers for malformed files catch it as well.
/// </summary>
public sealed class Asn1TooDeepException : IOException
{
    /// <summary>Creates the exception for a given depth limit.</summary>
    /// <param name="maxDepth">the limit that was exceeded</param>
    public Asn1TooDeepException(int maxDepth)
        : base($"ASN.1 nested beyond the limit of {maxDepth}")
    {
    }
}

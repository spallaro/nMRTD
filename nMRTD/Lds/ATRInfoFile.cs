/*
 * nMRTD - A .Net API for accessing Machine Readable Travel Documents.
 *
 * Copyright (C) Sebastiano Pallaro.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 *
 * This is a porting from jMRTD, Copyright (C) The jMRTD Team (https://jmrtd.org/).
 *
 * Distributed under the terms of GNU LGPL v3.
 * See LICENSE for more information.
 */

using nMRTD.SmartCards;

namespace nMRTD.Lds;

/// <summary>
/// Port of <c>org.jmrtd.lds.ATRInfoFile</c> (JMRTD 0.8.11, 7a8e5dff): EF.ATR/INFO (<c>2F01</c>, in the master file),
/// ISO/IEC 7816-4 interindustry data objects that complement the ATR or ATS, such as card capabilities (<c>47</c>) and
/// extended length information (<c>7F66</c>). Doc 9303-10 (8th ed.), 3.11.1 and Doc 9303-11 (8th ed.),
/// 9.3.1.
/// </summary>
/// <remarks>
/// Unlike the LDS files, the file has no outer tag: it is a sequence of data objects. Unknown data objects are kept,
/// in their order; padding (<c>00</c> or <c>FF</c> before, between and after the data objects) is not, and
/// <see cref="GetEncoded"/> encodes lengths in their shortest form. The file only provides information: what a reader
/// does with it (for instance the READ BINARY block size, or whether to use extended length) is up to the reader.
/// </remarks>
public sealed class ATRInfoFile : IEquatable<ATRInfoFile>
{
    /// <summary>More than any EF.ATR/INFO needs, against large allocations on malformed input.</summary>
    private const int MaxLength = 32767;

    private readonly AtrInfo _atrInfo;

    /// <summary>The data objects, as <see cref="AtrInfo.ToBerTlv"/>.</summary>
    private readonly byte[] _encoded;

    /// <summary>Constructs a file from data objects, for instance from <see cref="AtrInfo.CreateBuilder"/>.</summary>
    /// <exception cref="ArgumentException">if <paramref name="atrInfo"/> is <see langword="null"/></exception>
    public ATRInfoFile(AtrInfo atrInfo)
    {
        _atrInfo = atrInfo ?? throw new ArgumentException("Null atrInfo", nameof(atrInfo));
        _encoded = atrInfo.ToBerTlv();
    }

    /// <summary>Constructs a file from its content.</summary>
    /// <exception cref="ArgumentException">if <paramref name="inputStream"/> is <see langword="null"/></exception>
    /// <exception cref="IOException">if the content can't be read, is malformed, or is longer than 32767 bytes</exception>
    public ATRInfoFile(Stream inputStream)
        : this(AtrInfo.FromBerTlv(ReadFully(inputStream)))
    {
    }

    /// <summary>Returns the data objects.</summary>
    public AtrInfo GetATRInfo() => _atrInfo;

    /// <summary>Returns the card capabilities (<c>47</c>), or <see langword="null"/> if absent or malformed.</summary>
    public CardCapabilities? GetCardCapabilities() => _atrInfo.GetCardCapabilities();

    /// <summary>Returns the extended length information (<c>7F66</c>), or <see langword="null"/> if absent or malformed.</summary>
    public ExtendedLengthInfo? GetExtendedLengthInfo() => _atrInfo.GetExtendedLengthInfo();

    /// <summary>Returns the maximum length of a command APDU (header, Lc field, data field and Le field), from the
    /// extended length information, or <c>-1</c> if there is no (well-formed) extended length information.</summary>
    public int GetMaxCommandAPDULength() => GetExtendedLengthInfo()?.GetMaxCommandApduLength() ?? -1;

    /// <summary>Returns the maximum length of a response APDU (data field and status word), from the extended length
    /// information, or <c>-1</c> if there is no (well-formed) extended length information.</summary>
    public int GetMaxResponseAPDULength() => GetExtendedLengthInfo()?.GetMaxResponseApduLength() ?? -1;

    /// <summary>Returns the encoded file: the data objects, without padding, with lengths in their shortest form.</summary>
    public byte[] GetEncoded() => (byte[])_encoded.Clone();

    /// <inheritdoc/>
    public bool Equals(ATRInfoFile? other) => other is not null && other._encoded.AsSpan().SequenceEqual(_encoded);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as ATRInfoFile);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        hashCode.AddBytes(_encoded);
        return hashCode.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString() => $"ATRInfoFile [{_atrInfo}]";

    private static byte[] ReadFully(Stream inputStream)
    {
        if (inputStream == null)
        {
            throw new ArgumentException("Null inputStream", nameof(inputStream));
        }
        using var result = new MemoryStream();
        byte[] buffer = new byte[256];
        int count;
        while ((count = inputStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (result.Length + count > MaxLength)
            {
                throw new IOException($"EF.ATR/INFO longer than {MaxLength} bytes");
            }
            result.Write(buffer, 0, count);
        }
        return result.ToArray();
    }
}

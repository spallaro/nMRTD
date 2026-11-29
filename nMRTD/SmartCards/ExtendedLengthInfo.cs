/*
 * nMRTD - A .Net API for accessing Machine Readable Travel Documents.
 *
 * Copyright (C) Sebastiano Pallaro.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 *
 * This is a porting from SCUBA, Copyright (C) The SCUBA team (https://scuba.sourceforge.net/).
 *
 * Distributed under the terms of GNU LGPL v3.
 * See LICENSE for more information.
 */

namespace nMRTD.SmartCards;

/// <summary>
/// Port of <c>net.sf.scuba.smartcards.ExtendedLengthInfo</c> (SCUBA 0.1.1, 6929330): the extended length information
/// data object (<c>7F66</c>, ISO/IEC 7816-4), the maximum number of bytes in a command APDU and in a response APDU that
/// the card handles. Found in EF.ATR/INFO, or in the FMD of an application (where it applies to that application); it
/// has no compact form, so it never occurs in the historical bytes.
/// </summary>
/// <remarks>
/// The limits are for <em>whole</em> APDUs: a command APDU including header, Lc and Le fields, a response APDU
/// including the status word. They are not limits on the data fields. Encoded as
/// <c>7F66 L 02 l1 &lt;max command&gt; 02 l2 &lt;max response&gt;</c>. When parsing, the values are read as unsigned
/// integers of 1 to 4 bytes (so <c>02 02 FF FF</c> is 65535); when encoding, as positive DER integers
/// (<c>02 03 00 FF FF</c>). Further data objects in the template are ignored. Instances are immutable.
/// </remarks>
public sealed class ExtendedLengthInfo : IEquatable<ExtendedLengthInfo>
{
    private const int TagInteger = 0x02;

    private readonly int _maxCommandApduLength;
    private readonly int _maxResponseApduLength;

    private ExtendedLengthInfo(int maxCommandApduLength, int maxResponseApduLength)
    {
        _maxCommandApduLength = maxCommandApduLength;
        _maxResponseApduLength = maxResponseApduLength;
    }

    /// <summary>Creates extended length information.</summary>
    /// <param name="maxCommandApduLength">the maximum number of bytes in a command APDU</param>
    /// <param name="maxResponseApduLength">the maximum number of bytes in a response APDU</param>
    /// <returns>the extended length information</returns>
    /// <exception cref="ArgumentException">if a value is not positive</exception>
    public static ExtendedLengthInfo Of(int maxCommandApduLength, int maxResponseApduLength)
    {
        if (maxCommandApduLength <= 0 || maxResponseApduLength <= 0)
        {
            throw new ArgumentException($"Lengths must be positive, got {maxCommandApduLength} and {maxResponseApduLength}");
        }
        return new ExtendedLengthInfo(maxCommandApduLength, maxResponseApduLength);
    }

    /// <summary>Parses an extended length information data object.</summary>
    /// <param name="encoded">the whole data object: tag <c>7F66</c>, length, value</param>
    /// <returns>the extended length information</returns>
    /// <exception cref="IOException">if <paramref name="encoded"/> is not a well-formed extended length information data
    /// object: another tag, fewer than two <c>02</c> data objects, or a value that is zero, empty or longer than 4
    /// bytes, or doesn't fit in an <see cref="int"/></exception>
    public static ExtendedLengthInfo Parse(byte[] encoded) => ParseValue(DataObjects.Unwrap(Iso7816.TagExtendedLengthInfo, encoded));

    /// <summary>Returns the extended length information for a data object value, or null if the value is malformed. Used by <see cref="AtrInfo"/>.</summary>
    internal static ExtendedLengthInfo? FromValue(byte[] value)
    {
        try
        {
            return ParseValue(value);
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static ExtendedLengthInfo ParseValue(byte[] value)
    {
        int[] lengths = new int[2];
        int count = 0;
        foreach (DataObjects.DataObject dataObject in DataObjects.ParseSequence(value))
        {
            if (dataObject.Tag != TagInteger)
            {
                continue;
            }
            lengths[count++] = ToLength(dataObject.Value);
            if (count == 2)
            {
                return new ExtendedLengthInfo(lengths[0], lengths[1]);
            }
        }
        throw new IOException($"Extended length information needs two 02 data objects, found {count}");
    }

    private static int ToLength(byte[] value)
    {
        if (value.Length == 0 || value.Length > 4)
        {
            throw new IOException($"Length of {value.Length} bytes, expected 1 to 4");
        }
        long result = 0;
        foreach (byte b in value)
        {
            result = (result << 8) | b;
        }
        if (result == 0 || result > int.MaxValue)
        {
            throw new IOException($"Length out of range: {result}");
        }
        return (int)result;
    }

    /// <summary>Returns the maximum number of bytes in a command APDU: header, Lc field, data field and Le field.</summary>
    public int GetMaxCommandApduLength() => _maxCommandApduLength;

    /// <summary>
    /// Returns the maximum number of bytes in a response APDU: data field and status word. ISO/IEC 7816-4: for a command
    /// for which the card doesn't support response chaining, Ne is set so that the response doesn't exceed it.
    /// </summary>
    public int GetMaxResponseApduLength() => _maxResponseApduLength;

    /// <summary>Returns the encoded data object.</summary>
    /// <returns>tag <c>7F66</c>, length, two <c>02</c> data objects with the lengths as positive DER integers</returns>
    public byte[] GetEncoded()
    {
        byte[] command = TlvUtil.WrapDO(TagInteger, ToDerInteger(_maxCommandApduLength));
        byte[] response = TlvUtil.WrapDO(TagInteger, ToDerInteger(_maxResponseApduLength));
        return TlvUtil.WrapDO(Iso7816.TagExtendedLengthInfo, [.. command, .. response]);
    }

    /// <summary>The minimal two's complement encoding of a positive int, with a leading 00 if the high bit would be set.</summary>
    private static byte[] ToDerInteger(int n)
    {
        byte[] bytes = [(byte)(n >> 24), (byte)(n >> 16), (byte)(n >> 8), (byte)n];
        int offset = 0;
        while (offset < 3 && bytes[offset] == 0 && (bytes[offset + 1] & 0x80) == 0)
        {
            offset++;
        }
        return bytes.AsSpan(offset).ToArray();
    }

    /// <inheritdoc/>
    public bool Equals(ExtendedLengthInfo? other) =>
        other is not null && other._maxCommandApduLength == _maxCommandApduLength && other._maxResponseApduLength == _maxResponseApduLength;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as ExtendedLengthInfo);

    /// <inheritdoc/>
    public override int GetHashCode() => (31 * _maxCommandApduLength) + _maxResponseApduLength;

    /// <inheritdoc/>
    public override string ToString() =>
        $"ExtendedLengthInfo [maxCommandAPDULength={_maxCommandApduLength}, maxResponseAPDULength={_maxResponseApduLength}]";
}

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

namespace nMRTD.SmartCards;

/// <summary>
/// Port of <c>net.sf.scuba.tlv.TLVUtil</c>: BER-TLV tag/length encoding helpers.
/// </summary>
public static class TlvUtil
{
    /// <summary>Tag class universal (ISO/IEC 8825-1, 8.1.2; SCUBA's <c>ASN1Constants.UNIVERSAL_CLASS</c>).</summary>
    public const int UniversalClass = 0;

    /// <summary>Tag class application.</summary>
    public const int ApplicationClass = 1;

    /// <summary>Tag class context-specific.</summary>
    public const int ContextSpecificClass = 2;

    /// <summary>Tag class private.</summary>
    public const int PrivateClass = 3;

    /// <summary>
    /// Returns the tag with the given class, form and tag number (ISO/IEC 8825-1, 8.1.2), as the tag bytes in an
    /// <see cref="int"/>, the representation that <see cref="TlvInputStream.ReadTag"/> returns and <see cref="WrapDO"/>
    /// takes. For example the context-specific constructed tag number 1 is <c>0xA1</c>, number 31 is <c>0xBF1F</c>, and
    /// number 128 is <c>0xBF8100</c> (SCUBA 0.1.2, 4e1409c).
    /// </summary>
    /// <param name="tagClass">the tag class, <see cref="UniversalClass"/> to <see cref="PrivateClass"/></param>
    /// <param name="isConstructed">whether the data object is constructed (contains data objects)</param>
    /// <param name="tagNumber">the tag number, 0 to 2097151 (at most three subsequent bytes, so that the tag fits in an
    /// <see cref="int"/>)</param>
    /// <returns>the tag</returns>
    /// <exception cref="ArgumentException">if the class or the tag number is out of range, or for the universal
    /// primitive tag number 0, which is not a tag</exception>
    public static int GetTag(int tagClass, bool isConstructed, int tagNumber)
    {
        if (tagClass < UniversalClass || tagClass > PrivateClass)
        {
            throw new ArgumentException($"Invalid tag class {tagClass}", nameof(tagClass));
        }
        if (tagNumber < 0 || tagNumber >= (1 << 21))
        {
            throw new ArgumentException($"Tag number {tagNumber} out of range", nameof(tagNumber));
        }
        int firstByte = (tagClass << 6) | (isConstructed ? 0x20 : 0x00);
        if (tagNumber < 0x1F)
        {
            int shortTag = firstByte | tagNumber;
            if (shortTag == 0)
            {
                throw new ArgumentException("Invalid tag 0", nameof(tagNumber));
            }
            return shortTag;
        }
        int subsequentByteCount = tagNumber < (1 << 7) ? 1 : (tagNumber < (1 << 14) ? 2 : 3);
        int tag = firstByte | 0x1F;
        for (int i = subsequentByteCount - 1; i >= 0; i--)
        {
            int sevenBits = (tagNumber >> (7 * i)) & 0x7F;
            tag = (tag << 8) | (i > 0 ? 0x80 : 0x00) | sevenBits;
        }
        return tag;
    }

    /// <summary>Returns the tag number of a tag (ISO/IEC 8825-1, 8.1.2): the inverse of <see cref="GetTag"/> (SCUBA 0.1.2, 4e1409c).</summary>
    /// <param name="tag">the tag, as the tag bytes in an <see cref="int"/></param>
    /// <returns>the tag number</returns>
    /// <exception cref="ArgumentException">if the tag is 0, or not a well-formed tag (subsequent bytes without the
    /// leading form, or a missing last subsequent byte)</exception>
    public static int GetTagNumber(int tag)
    {
        if (tag == 0)
        {
            throw new ArgumentException("Invalid tag 0", nameof(tag));
        }
        byte[] tagBytes = TagToBytes(tag);
        int firstNumber = tagBytes[0] & 0x1F;
        if (tagBytes.Length == 1)
        {
            if (firstNumber == 0x1F)
            {
                throw new ArgumentException($"Tag {tag:x} lacks subsequent bytes", nameof(tag));
            }
            return firstNumber;
        }
        if (firstNumber != 0x1F)
        {
            throw new ArgumentException($"Tag {tag:x} has subsequent bytes after a short form", nameof(tag));
        }
        int number = 0;
        for (int i = 1; i < tagBytes.Length; i++)
        {
            bool isLast = i == tagBytes.Length - 1;
            if (((tagBytes[i] & 0x80) == 0) != isLast)
            {
                throw new ArgumentException($"Tag {tag:x} has a malformed subsequent byte", nameof(tag));
            }
            number = (number << 7) | (tagBytes[i] & 0x7F);
        }
        return number;
    }

    /// <summary>Returns the class of a tag, from the two high bits of its first byte (SCUBA 0.1.2 makes it public).</summary>
    /// <returns><see cref="UniversalClass"/>, <see cref="ApplicationClass"/>, <see cref="ContextSpecificClass"/> or
    /// <see cref="PrivateClass"/></returns>
    public static int GetTagClass(int tag) => TagToBytes(tag)[0] >> 6;

    /// <summary>Whether a tag is primitive: bit 6 of its first byte is clear (SCUBA's <c>TLVUtil.isPrimitive</c>).</summary>
    public static bool IsPrimitive(int tag) => (TagToBytes(tag)[0] & 0x20) == 0;

    /// <summary>How many bytes the given BER-TLV tag value occupies when encoded.</summary>
    public static int GetTagLength(int tag)
    {
        // Unsigned: a 4 byte tag whose first byte has its high bit set (context specific or private class, such
        // as 9F818101 or DFFFFF7F) is a negative int (SCUBA 0.1.0, 6d2c9f2).
        uint unsignedTag = (uint)tag;
        if (unsignedTag <= 0xFF)
        {
            return 1;
        }
        if (unsignedTag <= 0xFFFF)
        {
            return 2;
        }
        if (unsignedTag <= 0xFFFFFF)
        {
            return 3;
        }
        return 4;
    }

    /// <summary>How many bytes <see cref="GetLengthAsBytes"/> would produce for the given length.</summary>
    public static int GetLengthLength(int length)
    {
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length));
        }
        if (length < 0x80)
        {
            return 1;
        }
        if (length < 0x100)
        {
            return 2;
        }
        if (length < 0x10000)
        {
            return 3;
        }
        if (length < 0x1000000)
        {
            return 4;
        }
        return 5;
    }

    /// <summary>BER-TLV length-octet encoding of <paramref name="length"/> (short or long form).</summary>
    public static byte[] GetLengthAsBytes(int length)
    {
        int lengthLength = GetLengthLength(length);
        byte[] result = new byte[lengthLength];
        if (lengthLength == 1)
        {
            result[0] = (byte)length;
            return result;
        }

        result[0] = (byte)(0x80 | (lengthLength - 1));
        for (int i = lengthLength - 1, shift = 0; i >= 1; i--, shift += 8)
        {
            result[i] = (byte)((length >> shift) & 0xFF);
        }
        return result;
    }

    /// <summary>One-shot encode: tag || length || value.</summary>
    public static byte[] TlvEncode(int tag, byte[] value)
    {
        ArgumentNullException.ThrowIfNull(value);
        byte[] tagBytes = TagToBytes(tag);
        byte[] lengthBytes = GetLengthAsBytes(value.Length);
        byte[] result = new byte[tagBytes.Length + lengthBytes.Length + value.Length];
        Buffer.BlockCopy(tagBytes, 0, result, 0, tagBytes.Length);
        Buffer.BlockCopy(lengthBytes, 0, result, tagBytes.Length, lengthBytes.Length);
        Buffer.BlockCopy(value, 0, result, tagBytes.Length + lengthBytes.Length, value.Length);
        return result;
    }

    /// <summary>
    /// Same semantics as <see cref="TlvEncode"/> (spec: "treat as identical semantics to tlvEncode
    /// unless a discrepancy is found during porting" -- none was found; kept as a distinct method only
    /// for call-site parity with JMRTD's EAC/PACE "Data Object" wrapping call sites).
    /// </summary>
    public static byte[] WrapDO(int tag, byte[] value) => TlvEncode(tag, value);

    /// <summary>Strips the outer tag+length, asserting the tag matches <paramref name="expectedTag"/>.</summary>
    public static byte[] UnwrapDO(int expectedTag, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        using var stream = new MemoryStream(data, writable: false);
        using var tlvIn = new TlvInputStream(stream);
        int tag = tlvIn.ReadTag();
        if (tag != expectedTag)
        {
            throw new ArgumentException($"Expected tag 0x{expectedTag:X}, found 0x{tag:X}.", nameof(data));
        }
        tlvIn.ReadLength();
        return tlvIn.ReadValue();
    }

    private static byte[] TagToBytes(int tag)
    {
        int tagLength = GetTagLength(tag);
        byte[] result = new byte[tagLength];
        for (int i = tagLength - 1, shift = 0; i >= 0; i--, shift += 8)
        {
            result[i] = (byte)((tag >> shift) & 0xFF);
        }
        return result;
    }
}

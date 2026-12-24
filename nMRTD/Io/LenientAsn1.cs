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

using Org.BouncyCastle.Asn1;

namespace nMRTD.Io;

/// <summary>
/// Reads ASN.1 whose integers have superfluous leading bytes, as some documents write the prime and the order in the
/// explicit domain parameters of a P-521 key. DER and BER do not allow it, and Bouncy Castle rejects the whole structure.
/// </summary>
/// <remarks>
/// ADAPTATION: JMRTD (9ca4ddb1) decodes again with Bouncy Castle's <c>org.bouncycastle.asn1.allow_unsafe_integer</c> set on
/// the current thread only (<c>Util.decodeWithLenientIntegerRetry</c>). Bouncy Castle for .NET has that setting only as an
/// environment variable, for the whole process. Here the integers are rewritten in their minimal form instead, and
/// only if the strict decoding failed.
/// </remarks>
internal static class LenientAsn1
{
    private const int IntegerTag = 0x02;
    private const int ConstructedFlag = 0x20;

    /// <summary>Nesting beyond this is not looked into: the data comes from the chip, and the search is recursive.</summary>
    private const int MaxDepth = 32;

    /// <summary>
    /// Runs a decoding step and, if it fails and the data has integers that are not minimally encoded, runs it once more
    /// with those integers in their minimal form.
    /// </summary>
    /// <param name="encoded">the BER or DER encoded data</param>
    /// <param name="decoder">the decoding step</param>
    /// <returns>the decoded object</returns>
    /// <exception cref="Exception">the exception of the first attempt, if the second is not made or fails too</exception>
    public static T Decode<T>(byte[] encoded, Func<byte[], T> decoder)
    {
        Asn1Depth.EnsureDepth(encoded);
        try
        {
            return decoder(encoded);
        }
        catch (Exception)
        {
            byte[] minimal = WithMinimalIntegers(encoded);
            if (!ReferenceEquals(minimal, encoded))
            {
                try
                {
                    return decoder(minimal);
                }
                catch (Exception)
                {
                    // The integers were not the only problem: report the first failure.
                }
            }
            throw;
        }
    }

    /// <summary>Reads the first object in the data, see <see cref="Decode"/>.</summary>
    /// <returns>the object, or <c>null</c> if there is no data</returns>
    public static Asn1Object? ReadObject(byte[] encoded) => Decode(encoded, bytes =>
    {
        using var stream = new MemoryStream(bytes, writable: false);
        return new Asn1InputStream(stream).ReadObject();
    });

    /// <summary>
    /// Rewrites the integers that are not minimally encoded, and the lengths of the objects around them. The contents
    /// of primitive objects, such as octet strings and bit strings, are not looked into.
    /// </summary>
    /// <param name="encoded">the encoded data, one or more objects with definite lengths</param>
    /// <returns>the rewritten data, or <paramref name="encoded"/> itself if there is nothing to rewrite or the data
    /// cannot be followed</returns>
    public static byte[] WithMinimalIntegers(byte[] encoded) =>
        Rewrite(encoded, 0, encoded.Length, 0) ?? encoded;

    /// <summary>Rewrites the objects in a part of the data.</summary>
    /// <returns>the rewritten part, or <c>null</c> if it stays as it is</returns>
    private static byte[]? Rewrite(byte[] data, int start, int end, int depth)
    {
        if (depth > MaxDepth)
        {
            return null;
        }

        MemoryStream? output = null;
        int copiedUntil = start;
        int position = start;
        while (position < end)
        {
            int objectStart = position;
            if (!TryReadHeader(data, ref position, end, out int length))
            {
                return null;
            }
            int lengthStart = objectStart + GetTagSize(data, objectStart);
            int valueStart = position;
            position += length;

            byte[]? value = null;
            if (data[objectStart] == IntegerTag)
            {
                int padding = CountSuperfluousBytes(data, valueStart, length);
                if (padding > 0)
                {
                    value = data.AsSpan(valueStart + padding, length - padding).ToArray();
                }
            }
            else if ((data[objectStart] & ConstructedFlag) != 0)
            {
                value = Rewrite(data, valueStart, position, depth + 1);
            }

            if (value != null)
            {
                output ??= new MemoryStream(end - start);
                output.Write(data, copiedUntil, lengthStart - copiedUntil);
                WriteLength(output, value.Length);
                output.Write(value, 0, value.Length);
                copiedUntil = position;
            }
        }

        if (output == null)
        {
            return null;
        }
        output.Write(data, copiedUntil, end - copiedUntil);
        return output.ToArray();
    }

    /// <summary>Counts the leading bytes that only repeat the sign of a two's complement integer.</summary>
    private static int CountSuperfluousBytes(byte[] data, int start, int length)
    {
        int count = 0;
        while (count < length - 1
            && ((data[start + count] == 0x00 && data[start + count + 1] < 0x80)
                || (data[start + count] == 0xFF && data[start + count + 1] >= 0x80)))
        {
            count++;
        }
        return count;
    }

    private static int GetTagSize(byte[] data, int position)
    {
        int size = 1;
        if ((data[position] & 0x1F) == 0x1F)
        {
            while ((data[position + size] & 0x80) != 0)
            {
                size++;
            }
            size++;
        }
        return size;
    }

    /// <summary>Reads a tag and a definite length, and moves to the value, which has to end within the data.</summary>
    private static bool TryReadHeader(byte[] data, ref int position, int end, out int length)
    {
        length = 0;
        if ((data[position++] & 0x1F) == 0x1F)
        {
            do
            {
                if (position >= end)
                {
                    return false;
                }
            }
            while ((data[position++] & 0x80) != 0);
        }
        if (position >= end)
        {
            return false;
        }

        int first = data[position++];
        if (first < 0x80)
        {
            length = first;
        }
        else
        {
            int count = first & 0x7F;
            if (count is 0 or > 4 || count > end - position)
            {
                return false; // Indefinite, or more than an int.
            }
            long value = 0;
            for (int i = 0; i < count; i++)
            {
                value = (value << 8) | data[position++];
            }
            if (value > end - position)
            {
                return false;
            }
            length = (int)value;
        }
        return length <= end - position;
    }

    private static void WriteLength(MemoryStream output, int length)
    {
        if (length < 0x80)
        {
            output.WriteByte((byte)length);
            return;
        }
        int count = length <= 0xFF ? 1 : length <= 0xFFFF ? 2 : length <= 0xFFFFFF ? 3 : 4;
        output.WriteByte((byte)(0x80 | count));
        for (int shift = 8 * (count - 1); shift >= 0; shift -= 8)
        {
            output.WriteByte((byte)(length >> shift));
        }
    }
}

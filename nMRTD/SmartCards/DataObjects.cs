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
/// Port of <c>net.sf.scuba.smartcards.DataObjects</c> (SCUBA 0.1.1, 6929330; 0.1.2, 4e1409c): BER-TLV helpers for the
/// ISO/IEC 7816-4 interindustry data object classes (<see cref="AtrInfo"/>, <see cref="CardServiceData"/>,
/// <see cref="CardCapabilities"/>, <see cref="ExtendedLengthInfo"/>, <see cref="ApplicationTemplate"/>,
/// <see cref="ApplicationDirectory"/>).
/// </summary>
internal static class DataObjects
{
    /// <summary>A data object: a tag and its value, as read.</summary>
    internal sealed class DataObject(int tag, byte[] value)
    {
        public int Tag { get; } = tag;

        public byte[] Value { get; } = value;
    }

    /// <summary>
    /// Parses a sequence of BER-TLV data objects, without outer template, as in EF.ATR/INFO. Bytes <c>00</c> and
    /// <c>FF</c> before, between and after the data objects are padding. Null or empty input gives an empty list.
    /// </summary>
    /// <exception cref="IOException">if a data object is malformed, for instance a length beyond the end</exception>
    internal static List<DataObject> ParseSequence(byte[]? encoded)
    {
        var result = new List<DataObject>();
        if (encoded == null)
        {
            return result;
        }
        int offset = 0;
        while (true)
        {
            while (offset < encoded.Length && IsPadding(encoded[offset]))
            {
                offset++;
            }
            if (offset >= encoded.Length)
            {
                return result;
            }
            using var stream = new MemoryStream(encoded, offset, encoded.Length - offset, writable: false);
            using var tlvIn = new TlvInputStream(stream, leaveOpen: true);
            int tag = tlvIn.ReadTag();
            int length = tlvIn.ReadLength();
            long remaining = stream.Length - stream.Position;
            if (length > remaining)
            {
                throw new IOException($"Data object {tag:x} has length {length}, but only {remaining} bytes remain");
            }
            result.Add(new DataObject(tag, tlvIn.ReadValue()));
            offset += (int)stream.Position;
        }
    }

    /// <summary>Parses exactly one BER-TLV data object with the expected tag and returns its value.</summary>
    /// <exception cref="IOException">if there is no data object, another tag, a length beyond the end, or bytes after it</exception>
    internal static byte[] Unwrap(int expectedTag, byte[]? encoded)
    {
        if (encoded == null || encoded.Length == 0)
        {
            throw new IOException("No data object");
        }
        using var stream = new MemoryStream(encoded, writable: false);
        using var tlvIn = new TlvInputStream(stream, leaveOpen: true);
        int tag = tlvIn.ReadTag();
        if (tag != expectedTag)
        {
            throw new IOException($"Expected tag {expectedTag:x}, found {tag:x}");
        }
        int length = tlvIn.ReadLength();
        long remaining = stream.Length - stream.Position;
        if (length > remaining)
        {
            throw new IOException($"Data object {tag:x} has length {length}, but only {remaining} bytes remain");
        }
        byte[] value = tlvIn.ReadValue();
        remaining = stream.Length - stream.Position;
        if (remaining != 0)
        {
            throw new IOException($"{remaining} bytes after the data object");
        }
        return value;
    }

    /// <summary>Encodes data objects, in order, without padding.</summary>
    internal static byte[] Encode(IEnumerable<DataObject> dataObjects)
    {
        using var output = new MemoryStream();
        foreach (DataObject dataObject in dataObjects)
        {
            byte[] encoded = TlvUtil.WrapDO(dataObject.Tag, dataObject.Value);
            output.Write(encoded, 0, encoded.Length);
        }
        return output.ToArray();
    }

    /// <summary>Returns the value (not a copy) of the first data object with the tag, or null.</summary>
    internal static byte[]? Find(IEnumerable<DataObject> dataObjects, int tag) =>
        dataObjects.FirstOrDefault(dataObject => dataObject.Tag == tag)?.Value;

    /// <summary>Returns copies of the values of all data objects with the tag, in order.</summary>
    internal static List<byte[]> FindAll(IEnumerable<DataObject> dataObjects, int tag) =>
        [.. dataObjects.Where(dataObject => dataObject.Tag == tag).Select(dataObject => (byte[])dataObject.Value.Clone())];

    /// <summary>Returns the tags, each once, in the order of their first occurrence.</summary>
    internal static int[] GetTags(IEnumerable<DataObject> dataObjects)
    {
        var tags = new List<int>();
        foreach (DataObject dataObject in dataObjects)
        {
            if (!tags.Contains(dataObject.Tag))
            {
                tags.Add(dataObject.Tag);
            }
        }
        return [.. tags];
    }

    private static bool IsPadding(byte b) => b is 0x00 or 0xFF;
}

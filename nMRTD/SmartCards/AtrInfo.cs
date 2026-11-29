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
/// Port of <c>net.sf.scuba.smartcards.ATRInfo</c> (SCUBA 0.1.1, 6929330): the ISO/IEC 7816-4 interindustry data
/// objects that a card announces about itself, the content of EF.ATR/INFO (BER-TLV, file <c>2F01</c> in the MF), or
/// of the historical bytes of the ATR or ATS (compact-TLV).
/// </summary>
/// <remarks>
/// Both forms carry mostly the same data objects: compact header <c>nY</c> is BER-TLV tag <c>4n</c> with length Y.
/// Data objects without a compact form, such as extended length information <c>7F66</c>, only occur in EF.ATR/INFO. The
/// data objects are kept in the order read, including unknown ones; typed getters cover the common ones. This class
/// reports what one source says. It doesn't combine EF.ATR/INFO with the historical bytes, and it doesn't check whether
/// the data objects are consistent with each other: that is up to the reader. Instances are immutable.
/// </remarks>
public sealed class AtrInfo : IEquatable<AtrInfo>
{
    /* Category indicators of the historical bytes (ISO/IEC 7816-4). */
    private const int CategoryStatusIndicatorLast = 0x00;
    private const int CategoryCompactTlv = 0x80;

    private const int MaxHistoricalBytesLength = 15;
    private const int StatusIndicatorLength = 3;

    /// <summary>The status indicator "not reported": LCS 00, SW1 SW2 00 00.</summary>
    private static readonly byte[] StatusIndicatorNotReported = new byte[StatusIndicatorLength];

    private readonly IReadOnlyList<DataObjects.DataObject> _dataObjects;
    private readonly int _categoryIndicator;
    private readonly byte[]? _historicalBytes;
    private readonly byte[]? _statusIndicator;

    private AtrInfo(IReadOnlyList<DataObjects.DataObject> dataObjects, int categoryIndicator, byte[]? historicalBytes, byte[]? statusIndicator)
    {
        _dataObjects = dataObjects;
        _categoryIndicator = categoryIndicator;
        _historicalBytes = historicalBytes;
        _statusIndicator = statusIndicator;
    }

    /// <summary>
    /// Parses the content of EF.ATR/INFO: a sequence of BER-TLV data objects, without outer template. Bytes <c>00</c>
    /// and <c>FF</c> before, between and after the data objects are padding.
    /// </summary>
    /// <param name="encoded">the content of the file</param>
    /// <returns>the data objects, none if <paramref name="encoded"/> is <see langword="null"/>, empty or only padding</returns>
    /// <exception cref="IOException">if the content is malformed, for instance a length beyond the end</exception>
    public static AtrInfo FromBerTlv(byte[]? encoded) => new(DataObjects.ParseSequence(encoded).AsReadOnly(), -1, null, null);

    /// <summary>
    /// Interprets the historical bytes of an ATR or ATS. With category indicator <c>80</c> they are compact-TLV data
    /// objects; with <c>00</c> compact-TLV data objects followed by a three byte status indicator. Other categories
    /// (including the former <c>10</c>) are proprietary or RFU, and give no data objects. If the compact-TLV data is
    /// malformed, the data objects before the error are kept.
    /// </summary>
    /// <remarks>
    /// The historical bytes of a Type B pseudo-ATR are ATQB fields, not data objects, even if they happen to start with
    /// <c>00</c> or <c>80</c>; see <see cref="CardService.GetHistoricalBytes"/>.
    /// </remarks>
    /// <param name="historicalBytes">the historical bytes</param>
    /// <returns>the data objects found, none if <paramref name="historicalBytes"/> is <see langword="null"/> or empty</returns>
    public static AtrInfo FromHistoricalBytes(byte[]? historicalBytes)
    {
        if (historicalBytes == null)
        {
            return new AtrInfo([], -1, null, null);
        }
        byte[] bytes = (byte[])historicalBytes.Clone();
        if (bytes.Length == 0)
        {
            return new AtrInfo([], -1, bytes, null);
        }
        int category = bytes[0];
        var result = new List<DataObjects.DataObject>();
        byte[]? statusIndicator = null;
        if (category == CategoryCompactTlv)
        {
            ParseCompactTlv(bytes, 1, bytes.Length, result);
        }
        else if (category == CategoryStatusIndicatorLast && bytes.Length >= 1 + StatusIndicatorLength)
        {
            int end = bytes.Length - StatusIndicatorLength;
            ParseCompactTlv(bytes, 1, end, result);
            statusIndicator = bytes.AsSpan(end).ToArray();
        }
        return new AtrInfo(result.AsReadOnly(), category, bytes, statusIndicator);
    }

    private static void ParseCompactTlv(byte[] bytes, int from, int to, List<DataObjects.DataObject> result)
    {
        int offset = from;
        while (offset < to)
        {
            int header = bytes[offset];
            int length = header & 0x0F;
            if (offset + 1 + length > to)
            {
                return;
            }
            result.Add(new DataObjects.DataObject(0x40 | (header >> 4), bytes.AsSpan(offset + 1, length).ToArray()));
            offset += 1 + length;
        }
    }

    /// <summary>Returns a builder, for instance to make the content of EF.ATR/INFO or historical bytes for a test card.</summary>
    public static Builder CreateBuilder() => new();

    /// <summary>Returns the category indicator, the first of the historical bytes.</summary>
    /// <returns>the category indicator, 0 to 255, or <c>-1</c> if not parsed from historical bytes or there were none</returns>
    public int GetCategoryIndicator() => _categoryIndicator;

    /// <summary>Returns the historical bytes this was parsed from, also if they are proprietary.</summary>
    /// <returns>a copy of the historical bytes, or <see langword="null"/> if not parsed from historical bytes</returns>
    public byte[]? GetHistoricalBytes() => (byte[]?)_historicalBytes?.Clone();

    /// <summary>Returns the card service data (<c>43</c>).</summary>
    /// <returns>the first card service data, or <see langword="null"/> if absent or malformed (see <see cref="GetDataObject"/>)</returns>
    public CardServiceData? GetCardServiceData() => CardServiceData.FromValue(Find(Iso7816.TagCardServiceData));

    /// <summary>Returns the card capabilities (<c>47</c>).</summary>
    /// <returns>the first card capabilities, or <see langword="null"/> if absent or malformed (see <see cref="GetDataObject"/>)</returns>
    public CardCapabilities? GetCardCapabilities() => CardCapabilities.FromValue(Find(Iso7816.TagCardCapabilities));

    /// <summary>Returns the extended length information (<c>7F66</c>).</summary>
    /// <returns>the first extended length information, or <see langword="null"/> if absent or malformed (see <see cref="GetDataObject"/>)</returns>
    public ExtendedLengthInfo? GetExtendedLengthInfo()
    {
        byte[]? value = Find(Iso7816.TagExtendedLengthInfo);
        return value == null ? null : ExtendedLengthInfo.FromValue(value);
    }

    /// <summary>
    /// Returns the application identifier (<c>4F</c>). In the historical bytes this is the application that is
    /// selected implicitly.
    /// </summary>
    /// <returns>a copy of the first application identifier, or <see langword="null"/> if absent</returns>
    public byte[]? GetApplicationIdentifier() => GetDataObject(Iso7816.TagApplicationIdentifier);

    /// <summary>
    /// Returns the tags of the data objects, each once, in the order of their first occurrence. Data objects from the
    /// historical bytes have their BER-TLV tags (<c>4n</c> for compact header <c>nY</c>).
    /// </summary>
    public int[] GetTags()
    {
        var tags = new List<int>();
        foreach (DataObjects.DataObject dataObject in _dataObjects)
        {
            if (!tags.Contains(dataObject.Tag))
            {
                tags.Add(dataObject.Tag);
            }
        }
        return [.. tags];
    }

    /// <summary>Returns the value of the first data object with the given tag.</summary>
    /// <param name="tag">a BER-TLV tag, for example <c>0x47</c> or <c>0x7F66</c></param>
    /// <returns>a copy of the value, or <see langword="null"/> if there is no such data object</returns>
    public byte[]? GetDataObject(int tag) => (byte[]?)Find(tag)?.Clone();

    /// <summary>Returns the values of all data objects with the given tag.</summary>
    /// <param name="tag">a BER-TLV tag</param>
    /// <returns>copies of the values, in order, empty if there is no such data object</returns>
    public List<byte[]> GetDataObjects(int tag) =>
        [.. _dataObjects.Where(dataObject => dataObject.Tag == tag).Select(dataObject => (byte[])dataObject.Value.Clone())];

    /// <summary>Encodes the data objects as the content of EF.ATR/INFO, in order, without padding.</summary>
    /// <returns>the BER-TLV encoding</returns>
    public byte[] ToBerTlv()
    {
        using var output = new MemoryStream();
        foreach (DataObjects.DataObject dataObject in _dataObjects)
        {
            byte[] encoded = TlvUtil.WrapDO(dataObject.Tag, dataObject.Value);
            output.Write(encoded, 0, encoded.Length);
        }
        return output.ToArray();
    }

    /// <summary>
    /// Encodes the data objects as historical bytes, in compact-TLV. With category indicator <c>00</c> the status
    /// indicator follows the data objects: the one parsed, or <c>00 00 00</c> ("not reported").
    /// </summary>
    /// <param name="categoryIndicator"><c>0x00</c> or <c>0x80</c></param>
    /// <returns>the historical bytes</returns>
    /// <exception cref="ArgumentException">if the category indicator is not <c>00</c> or <c>80</c></exception>
    /// <exception cref="InvalidOperationException">if a data object has no compact form (a tag other than <c>41</c> to
    /// <c>4F</c>) or a value longer than 15 bytes, or if the result is longer than 15 bytes</exception>
    public byte[] ToHistoricalBytes(byte categoryIndicator)
    {
        int category = categoryIndicator;
        if (category != CategoryStatusIndicatorLast && category != CategoryCompactTlv)
        {
            throw new ArgumentException($"Category indicator must be 00 or 80, got {category:X2}", nameof(categoryIndicator));
        }
        var output = new List<byte> { categoryIndicator };
        foreach (DataObjects.DataObject dataObject in _dataObjects)
        {
            if (dataObject.Tag < 0x41 || dataObject.Tag > 0x4F)
            {
                throw new InvalidOperationException($"Data object {dataObject.Tag:x} has no compact-TLV form");
            }
            if (dataObject.Value.Length > 15)
            {
                throw new InvalidOperationException($"Data object {dataObject.Tag:x} is {dataObject.Value.Length} bytes, at most 15 fit in compact-TLV");
            }
            output.Add((byte)(((dataObject.Tag & 0x0F) << 4) | dataObject.Value.Length));
            output.AddRange(dataObject.Value);
        }
        if (category == CategoryStatusIndicatorLast)
        {
            output.AddRange(_statusIndicator ?? StatusIndicatorNotReported);
        }
        if (output.Count > MaxHistoricalBytesLength)
        {
            throw new InvalidOperationException($"Historical bytes would be {output.Count} bytes, at most {MaxHistoricalBytesLength} allowed");
        }
        return [.. output];
    }

    /// <inheritdoc/>
    public bool Equals(AtrInfo? other) =>
        other is not null
        && other._categoryIndicator == _categoryIndicator
        && ((other._historicalBytes == null && _historicalBytes == null)
            || (other._historicalBytes != null && _historicalBytes != null && other._historicalBytes.AsSpan().SequenceEqual(_historicalBytes)))
        && other.ToBerTlv().AsSpan().SequenceEqual(ToBerTlv());

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as AtrInfo);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        hashCode.AddBytes(ToBerTlv());
        if (_historicalBytes != null)
        {
            hashCode.AddBytes(_historicalBytes);
        }
        return hashCode.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString()
    {
        string historical = _historicalBytes == null ? "" : $"historical bytes {Hex.BytesToHexString(_historicalBytes)}, ";
        return $"ATRInfo [{historical}data objects {Hex.BytesToHexString(ToBerTlv())}]";
    }

    private byte[]? Find(int tag) => _dataObjects.FirstOrDefault(dataObject => dataObject.Tag == tag)?.Value;

    /// <summary>Builds an <see cref="AtrInfo"/> from data objects, in the order added.</summary>
    public sealed class Builder
    {
        private readonly List<DataObjects.DataObject> _dataObjects = [];

        internal Builder()
        {
        }

        /// <summary>Adds a data object.</summary>
        /// <param name="tag">the BER-TLV tag, for example <c>0x46</c></param>
        /// <param name="value">the value</param>
        /// <returns>this builder</returns>
        /// <exception cref="ArgumentException">if the tag is not positive or the value is <see langword="null"/></exception>
        public Builder Add(int tag, byte[] value)
        {
            if (tag <= 0)
            {
                throw new ArgumentException($"Invalid tag {tag}", nameof(tag));
            }
            if (value == null)
            {
                throw new ArgumentException("Value must not be null", nameof(value));
            }
            _dataObjects.Add(new DataObjects.DataObject(tag, (byte[])value.Clone()));
            return this;
        }

        /// <summary>Adds card service data.</summary>
        public Builder Add(CardServiceData cardServiceData) => AddEncoded(Iso7816.TagCardServiceData, cardServiceData.GetEncoded());

        /// <summary>Adds card capabilities.</summary>
        public Builder Add(CardCapabilities cardCapabilities) => AddEncoded(Iso7816.TagCardCapabilities, cardCapabilities.GetEncoded());

        /// <summary>
        /// Adds extended length information. It has no compact form, so the result can only be encoded with
        /// <see cref="ToBerTlv"/>.
        /// </summary>
        public Builder Add(ExtendedLengthInfo extendedLengthInfo) => AddEncoded(Iso7816.TagExtendedLengthInfo, extendedLengthInfo.GetEncoded());

        /// <summary>Builds the <see cref="AtrInfo"/>.</summary>
        /// <returns>the data objects added so far</returns>
        public AtrInfo Build() => new(new List<DataObjects.DataObject>(_dataObjects).AsReadOnly(), -1, null, null);

        /// <summary>Adds the value of one of our own encodings, which is well-formed.</summary>
        private Builder AddEncoded(int tag, byte[] encoded)
        {
            _dataObjects.Add(new DataObjects.DataObject(tag, DataObjects.Unwrap(tag, encoded)));
            return this;
        }
    }
}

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
/// Port of <c>net.sf.scuba.smartcards.CardCapabilities</c> (SCUBA 0.1.1, 6929330): the card capabilities data object
/// (<c>47</c>, ISO/IEC 7816-4), one to three software function tables. Found in EF.ATR/INFO, or with compact header
/// <c>71</c> to <c>73</c> in the historical bytes.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>First table: the DF selection methods and the EF referencing methods.</item>
/// <item>Second table: the data coding byte.</item>
/// <item>Third table: command chaining, extended Lc and Le fields, and logical channels.</item>
/// </list>
/// A table that is absent is "not indicated": its getters return <see langword="false"/>. Without the third table the
/// card handles only short length fields and only the basic logical channel (ISO/IEC 7816-4, the defaults); whether a
/// reader relies on that is up to the reader. Bytes after the third table are kept, but not interpreted. Instances are
/// immutable.
/// </remarks>
public sealed class CardCapabilities : IEquatable<CardCapabilities>
{
    private readonly byte[] _value;

    private CardCapabilities(byte[] value)
    {
        _value = value;
    }

    /// <summary>Creates card capabilities from the software function tables.</summary>
    /// <param name="value">the value of the data object: one to three bytes (more are kept, but not interpreted)</param>
    /// <returns>the card capabilities</returns>
    /// <exception cref="ArgumentException">if <paramref name="value"/> is <see langword="null"/> or empty</exception>
    public static CardCapabilities Of(byte[] value)
    {
        if (value == null || value.Length == 0)
        {
            throw new ArgumentException("Card capabilities need at least one byte", nameof(value));
        }
        return new CardCapabilities((byte[])value.Clone());
    }

    /// <summary>Parses a card capabilities data object.</summary>
    /// <param name="encoded">the whole data object: tag <c>47</c>, length, value</param>
    /// <returns>the card capabilities</returns>
    /// <exception cref="IOException">if <paramref name="encoded"/> is not a card capabilities data object with at least one byte</exception>
    public static CardCapabilities Parse(byte[] encoded) =>
        FromValue(DataObjects.Unwrap(Iso7816.TagCardCapabilities, encoded))
        ?? throw new IOException("Card capabilities without software function table");

    /// <summary>Returns the card capabilities for a data object value, or null if the value is empty. Used by <see cref="AtrInfo"/>.</summary>
    internal static CardCapabilities? FromValue(byte[]? value) =>
        value == null || value.Length == 0 ? null : new CardCapabilities((byte[])value.Clone());

    /// <summary>Returns the encoded data object.</summary>
    /// <returns>tag <c>47</c>, length, value</returns>
    public byte[] GetEncoded() => TlvUtil.WrapDO(Iso7816.TagCardCapabilities, _value);

    /* First software function table: DF selection, EF referencing. */

    /// <summary>Returns whether DF selection by full DF name is supported (first table, bit 8).</summary>
    public bool IsDfSelectionByFullDfName() => IsSet(0, 0x80);

    /// <summary>Returns whether DF selection by partial DF name is supported (first table, bit 7).</summary>
    public bool IsDfSelectionByPartialDfName() => IsSet(0, 0x40);

    /// <summary>Returns whether DF selection by path is supported (first table, bit 6).</summary>
    public bool IsDfSelectionByPath() => IsSet(0, 0x20);

    /// <summary>Returns whether DF selection by file identifier is supported (first table, bit 5).</summary>
    public bool IsDfSelectionByFileIdentifier() => IsSet(0, 0x10);

    /// <summary>Returns whether implicit DF selection is supported (first table, bit 4).</summary>
    public bool IsImplicitDfSelection() => IsSet(0, 0x08);

    /// <summary>Returns whether short EF identifiers are supported (first table, bit 3).</summary>
    public bool IsShortEfIdentifierSupported() => IsSet(0, 0x04);

    /// <summary>Returns whether record numbers are supported (first table, bit 2).</summary>
    public bool IsRecordNumberSupported() => IsSet(0, 0x02);

    /// <summary>Returns whether record identifiers are supported (first table, bit 1).</summary>
    public bool IsRecordIdentifierSupported() => IsSet(0, 0x01);

    /* Second software function table: data coding byte. */

    /// <summary>Returns the data coding byte (second table), the same byte as in the FCP of a file.</summary>
    /// <returns>the data coding byte, 0 to 255, or <c>-1</c> if the second table is absent</returns>
    public int GetDataCodingByte() => _value.Length > 1 ? _value[1] : -1;

    /* Third software function table: chaining, length fields, logical channels. */

    /// <summary>Returns whether command chaining is supported (third table, bit 8); <see langword="false"/> if the third table is absent.</summary>
    public bool IsCommandChainingSupported() => IsSet(2, 0x80);

    /// <summary>Returns whether extended Lc and Le fields are supported (third table, bit 7); <see langword="false"/> if the third table is absent.</summary>
    public bool IsExtendedLengthSupported() => IsSet(2, 0x40);

    /// <summary>Returns whether extended length information (<c>7F66</c>) is in EF.ATR/INFO (third table, bit 6); <see langword="false"/> if the third table is absent.</summary>
    public bool IsExtendedLengthInfoInEfAtrInfo() => IsSet(2, 0x20);

    /// <summary>Returns whether the card assigns logical channel numbers (third table, bit 5); <see langword="false"/> if the third table is absent.</summary>
    public bool IsLogicalChannelAssignmentByCard() => IsSet(2, 0x10);

    /// <summary>Returns whether the interface device assigns logical channel numbers (third table, bit 4); <see langword="false"/> if the third table is absent.</summary>
    public bool IsLogicalChannelAssignmentByInterfaceDevice() => IsSet(2, 0x08);

    /// <summary>
    /// Returns the maximum number of logical channels (third table, bits 3 to 1). If neither the card nor the interface
    /// device assigns logical channel numbers, or the third table is absent, only the basic logical channel is available.
    /// </summary>
    /// <returns>1 to 7, or 8 for "eight or more"</returns>
    public int GetMaxLogicalChannels()
    {
        if (!IsLogicalChannelAssignmentByCard() && !IsLogicalChannelAssignmentByInterfaceDevice())
        {
            return 1;
        }
        return (_value[2] & 0x07) + 1;
    }

    /// <inheritdoc/>
    public bool Equals(CardCapabilities? other) => other is not null && other._value.AsSpan().SequenceEqual(_value);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as CardCapabilities);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        hashCode.AddBytes(_value);
        return hashCode.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString() => $"CardCapabilities [{Hex.BytesToHexString(_value)}]";

    private bool IsSet(int table, int mask) => _value.Length > table && (_value[table] & mask) != 0;
}

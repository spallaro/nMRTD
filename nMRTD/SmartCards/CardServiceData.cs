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
/// Port of <c>net.sf.scuba.smartcards.CardServiceData</c> (SCUBA 0.1.1, 6929330): the card service data data object
/// (<c>43</c>, ISO/IEC 7816-4), one byte that says how applications can be selected and how EF.DIR and EF.ATR/INFO can
/// be read. Found in EF.ATR/INFO, or with compact header <c>31</c> in the historical bytes. Instances are immutable.
/// </summary>
public sealed class CardServiceData : IEquatable<CardServiceData>
{
    /// <summary>How EF.DIR and EF.ATR/INFO are accessed (bits 4 to 2).</summary>
    public enum AccessService
    {
        /// <summary>READ BINARY, the files are transparent (bits <c>100</c>).</summary>
        ReadBinary,

        /// <summary>READ RECORD(S), the files have record structure (bits <c>000</c>).</summary>
        ReadRecord,

        /// <summary>GET DATA, the files have BER-TLV structure (bits <c>010</c>).</summary>
        GetData,

        /// <summary>Any other value.</summary>
        Rfu,
    }

    private readonly byte _value;

    private CardServiceData(byte value)
    {
        _value = value;
    }

    /// <summary>Creates card service data from its value.</summary>
    /// <param name="value">the card service data byte</param>
    /// <returns>the card service data</returns>
    public static CardServiceData Of(byte value) => new(value);

    /// <summary>Parses a card service data data object.</summary>
    /// <param name="encoded">the whole data object: tag <c>43</c>, length <c>01</c>, value</param>
    /// <returns>the card service data</returns>
    /// <exception cref="IOException">if <paramref name="encoded"/> is not a card service data data object</exception>
    public static CardServiceData Parse(byte[] encoded)
    {
        byte[] value = DataObjects.Unwrap(Iso7816.TagCardServiceData, encoded);
        return FromValue(value) ?? throw new IOException($"Card service data must have a 1 byte value, found {value.Length}");
    }

    /// <summary>Returns the card service data for a data object value, or null if the value is malformed. Used by <see cref="AtrInfo"/>.</summary>
    internal static CardServiceData? FromValue(byte[]? value) =>
        value == null || value.Length != 1 ? null : new CardServiceData(value[0]);

    /// <summary>Returns the encoded data object.</summary>
    /// <returns>tag <c>43</c>, length <c>01</c>, value</returns>
    public byte[] GetEncoded() => [(byte)Iso7816.TagCardServiceData, 0x01, _value];

    /// <summary>Returns whether applications can be selected by full DF name (bit 8).</summary>
    public bool IsApplicationSelectionByFullDfName() => (_value & 0x80) != 0;

    /// <summary>Returns whether applications can be selected by partial DF name (bit 7).</summary>
    public bool IsApplicationSelectionByPartialDfName() => (_value & 0x40) != 0;

    /// <summary>Returns whether data objects are available in EF.DIR (bit 6).</summary>
    public bool IsDosInEfDir() => (_value & 0x20) != 0;

    /// <summary>Returns whether data objects are available in EF.ATR/INFO (bit 5).</summary>
    public bool IsDosInEfAtrInfo() => (_value & 0x10) != 0;

    /// <summary>Returns how EF.DIR and EF.ATR/INFO are accessed (bits 4 to 2).</summary>
    public AccessService GetAccessService() => ((_value >> 1) & 0x07) switch
    {
        0x04 => AccessService.ReadBinary,
        0x00 => AccessService.ReadRecord,
        0x02 => AccessService.GetData,
        _ => AccessService.Rfu,
    };

    /// <summary>Returns whether the card has an MF (bit 1 is <c>0</c>).</summary>
    public bool HasMf() => (_value & 0x01) == 0;

    /// <inheritdoc/>
    public bool Equals(CardServiceData? other) => other is not null && other._value == _value;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as CardServiceData);

    /// <inheritdoc/>
    public override int GetHashCode() => _value;

    /// <inheritdoc/>
    public override string ToString() => $"CardServiceData [{_value:X2}]";
}

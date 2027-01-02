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

namespace nMRTD.Lds.Icao;

/// <summary>
/// Port of <c>org.jmrtd.lds.icao.DG13File</c> (JMRTD 0.8.11, be9b4459): the EF_DG13 file, optional details
/// (Doc 9303-10 (8th ed.), 4.7.13, Table 75). Its content is defined by the issuer, so it is kept as raw bytes: the value of the <c>6D</c> data
/// object.
/// </summary>
public class DG13File : DataGroup
{
    private byte[] _value = [];

    /// <summary>Constructs a new file.</summary>
    /// <param name="value">the value of the <c>6D</c> data object, the issuer-defined content</param>
    /// <exception cref="ArgumentException">if <paramref name="value"/> is <see langword="null"/></exception>
    public DG13File(byte[] value)
        : base(LDSFileTags.EF_DG13_TAG)
    {
        _value = (byte[])(value ?? throw new ArgumentException("Null value", nameof(value))).Clone();
    }

    /// <summary>Constructs a new file from binary representation.</summary>
    /// <exception cref="IOException">on error reading from the input stream</exception>
    public DG13File(Stream inputStream)
        : base(LDSFileTags.EF_DG13_TAG, inputStream)
    {
    }

    /// <inheritdoc/>
    protected override void ReadContent(Stream inputStream) => _value = Io.InputStreams.ReadFully(inputStream, GetLength());

    /// <inheritdoc/>
    protected override void WriteContent(Stream outputStream) => outputStream.Write(_value, 0, _value.Length);

    /// <summary>Returns the issuer-defined content: the value of the <c>6D</c> data object, without tag and length.</summary>
    public byte[] GetValue() => (byte[])_value.Clone();

    /// <inheritdoc/>
    public override string ToString() => $"DG13File [{_value.Length} bytes]";

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        hashCode.AddBytes(_value);
        return hashCode.ToHashCode();
    }

    /// <inheritdoc/>
    public override bool Equals(object? obj) =>
        obj is not null && (ReferenceEquals(this, obj) || (obj.GetType() == GetType() && _value.AsSpan().SequenceEqual(((DG13File)obj)._value)));
}

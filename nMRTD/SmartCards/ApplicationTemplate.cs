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
/// Port of <c>net.sf.scuba.smartcards.ApplicationTemplate</c> (SCUBA 0.1.2, 4e1409c): an application template
/// (<c>61</c>, ISO/IEC 7816-4, 12.2.4, Table 122), as found in EF.DIR.
/// </summary>
/// <remarks>
/// Typed getters cover the application identifier, label, file reference, command APDU and URL. All data objects are
/// kept in the order read, including those of other schemes (EMV <c>87</c>, <c>9F12</c>, <c>9F2A</c>, and <c>9D</c>
/// in a template without application identifier). Instances are immutable.
/// </remarks>
public sealed class ApplicationTemplate : IEquatable<ApplicationTemplate>
{
    private readonly IReadOnlyList<DataObjects.DataObject> _dataObjects;

    private ApplicationTemplate(IReadOnlyList<DataObjects.DataObject> dataObjects)
    {
        _dataObjects = dataObjects;
    }

    /// <summary>Parses an application template, tag <c>61</c> included.</summary>
    /// <param name="encoded">the encoded template, exactly one data object with tag <c>61</c></param>
    /// <returns>the application template</returns>
    /// <exception cref="IOException">if the encoding is malformed, has another tag, or has bytes after the template</exception>
    public static ApplicationTemplate FromBerTlv(byte[] encoded) => FromValue(DataObjects.Unwrap(Iso7816.TagApplicationTemplate, encoded));

    /// <summary>
    /// Parses the value of an application template: its data objects, without tag <c>61</c> and length. Bytes <c>00</c>
    /// and <c>FF</c> before, between and after the data objects are padding.
    /// </summary>
    /// <param name="value">the value of the template</param>
    /// <returns>the application template, without data objects if <paramref name="value"/> is <see langword="null"/>,
    /// empty or only padding</returns>
    /// <exception cref="IOException">if a data object is malformed, for instance a length beyond the end</exception>
    public static ApplicationTemplate FromValue(byte[]? value) => new(DataObjects.ParseSequence(value).AsReadOnly());

    /// <summary>Returns a builder, for instance to make test data.</summary>
    public static Builder CreateBuilder() => new();

    /// <summary>Returns the application identifier (<c>4F</c>), or <see langword="null"/> if absent.</summary>
    public byte[]? GetApplicationIdentifier() => GetDataObject(Iso7816.TagApplicationIdentifier);

    /// <summary>Returns the application label (<c>50</c>), or <see langword="null"/> if absent.</summary>
    public byte[]? GetApplicationLabel() => GetDataObject(Iso7816.TagApplicationLabel);

    /// <summary>Returns the file reference (<c>51</c>), a file identifier or a path of the application's DF, or
    /// <see langword="null"/> if absent.</summary>
    public byte[]? GetFileReference() => GetDataObject(Iso7816.TagFileReference);

    /// <summary>Returns the command APDU (<c>52</c>) to send to select the application, or <see langword="null"/> if absent.</summary>
    public byte[]? GetCommandApdu() => GetDataObject(Iso7816.TagCommandApdu);

    /// <summary>Returns the uniform resource locator (<c>5F50</c>), or <see langword="null"/> if absent.</summary>
    public byte[]? GetUniformResourceLocator() => GetDataObject(Iso7816.TagUniformResourceLocator);

    /// <summary>Returns the tags of the data objects, each once, in the order of their first occurrence.</summary>
    public int[] GetTags() => DataObjects.GetTags(_dataObjects);

    /// <summary>Returns a copy of the value of the first data object with the given tag, or <see langword="null"/>.</summary>
    /// <param name="tag">a BER-TLV tag, for example <c>0x50</c> or <c>0x9F12</c></param>
    public byte[]? GetDataObject(int tag) => (byte[]?)DataObjects.Find(_dataObjects, tag)?.Clone();

    /// <summary>
    /// Returns copies of the values of all data objects with the given tag, in order. A nested application template can
    /// be parsed with <see cref="FromValue"/>.
    /// </summary>
    public List<byte[]> GetDataObjects(int tag) => DataObjects.FindAll(_dataObjects, tag);

    /// <summary>Encodes the data objects, in order, without padding, and without tag <c>61</c> and length.</summary>
    public byte[] GetValue() => DataObjects.Encode(_dataObjects);

    /// <summary>Encodes the template, tag <c>61</c> included. Padding read inside the template is left out.</summary>
    public byte[] ToBerTlv() => TlvUtil.WrapDO(Iso7816.TagApplicationTemplate, GetValue());

    /// <inheritdoc/>
    public bool Equals(ApplicationTemplate? other) => other is not null && other.GetValue().AsSpan().SequenceEqual(GetValue());

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as ApplicationTemplate);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        hashCode.AddBytes(GetValue());
        return hashCode.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString() => $"ApplicationTemplate [{Hex.BytesToHexString(GetValue())}]";

    /// <summary>Builds an <see cref="ApplicationTemplate"/> from data objects, in the order added.</summary>
    public sealed class Builder
    {
        private readonly List<DataObjects.DataObject> _dataObjects = [];

        internal Builder()
        {
        }

        /// <summary>Adds a data object, for instance <c>Add(Iso7816.TagApplicationIdentifier, aid)</c>.</summary>
        /// <exception cref="ArgumentException">if the tag is 0 or the value is <see langword="null"/></exception>
        public Builder Add(int tag, byte[] value)
        {
            if (tag == 0)
            {
                throw new ArgumentException("Invalid tag 0", nameof(tag));
            }
            if (value == null)
            {
                throw new ArgumentException("Value must not be null", nameof(value));
            }
            _dataObjects.Add(new DataObjects.DataObject(tag, (byte[])value.Clone()));
            return this;
        }

        /// <summary>Builds the <see cref="ApplicationTemplate"/> with the data objects added so far.</summary>
        public ApplicationTemplate Build() => new(new List<DataObjects.DataObject>(_dataObjects).AsReadOnly());
    }
}

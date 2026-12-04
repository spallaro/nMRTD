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
/// Port of <c>net.sf.scuba.smartcards.ApplicationDirectory</c> (SCUBA 0.1.2, 4e1409c): a directory of applications, the
/// content of EF.DIR (<c>2F00</c>, ISO/IEC 7816-4, 12.2.1), or of a directory with the same kind of content, such as
/// the EMV payment system directory.
/// </summary>
/// <remarks>
/// EF.DIR contains application templates (<c>61</c>, see <see cref="ApplicationTemplate"/>) and/or application
/// identifiers (<c>4F</c>) outside a template, in any order, possibly with other data objects. Depending on the card,
/// the content is a byte string (a transparent EF, read with READ BINARY, or the response to GET DATA), see
/// <see cref="FromBerTlv"/>, or a sequence of records (READ RECORD), see <see cref="FromRecords"/>. The card service
/// data says which (<see cref="CardServiceData.GetAccessService"/>). The entries of the EMV proximity payment system
/// environment (the value of <c>BF0C</c> in a select response) are parsed by <see cref="FromBerTlv"/> as well. The
/// data objects are kept in the order read, including unknown ones. Templates are parsed when the directory is
/// parsed, so a malformed template makes the directory malformed. Instances are immutable.
/// </remarks>
public sealed class ApplicationDirectory : IEquatable<ApplicationDirectory>
{
    /// <summary>
    /// A record that is one data object with this tag holds the directory entries in its value: the EMV payment system
    /// directory record (EMV 4.1 Book 1, 12.2.3, Table 46). ISO/IEC 7816-4 assigns 70 to an interindustry template.
    /// </summary>
    private const int RecordTemplateTag = 0x70;

    private readonly IReadOnlyList<DataObjects.DataObject> _dataObjects;
    private readonly System.Collections.ObjectModel.ReadOnlyCollection<ApplicationTemplate> _applicationTemplates;

    /// <exception cref="IOException">if an application template is malformed</exception>
    private ApplicationDirectory(List<DataObjects.DataObject> dataObjects)
    {
        _dataObjects = dataObjects.AsReadOnly();
        _applicationTemplates = dataObjects
            .Where(dataObject => dataObject.Tag == Iso7816.TagApplicationTemplate)
            .Select(dataObject => ApplicationTemplate.FromValue(dataObject.Value))
            .ToList()
            .AsReadOnly();
    }

    /// <summary>
    /// Parses the content of a transparent EF.DIR, or the response to GET DATA for EF.DIR: a sequence of BER-TLV data
    /// objects, without outer template. Bytes <c>00</c> and <c>FF</c> before, between and after the data objects are
    /// padding.
    /// </summary>
    /// <param name="encoded">the content</param>
    /// <returns>the directory, empty if <paramref name="encoded"/> is <see langword="null"/>, empty or only padding</returns>
    /// <exception cref="IOException">if the content or an application template in it is malformed</exception>
    public static ApplicationDirectory FromBerTlv(byte[]? encoded) => new(DataObjects.ParseSequence(encoded));

    /// <summary>
    /// Parses the records of a record-structured EF.DIR, or of another directory such as the EMV payment system
    /// directory, in record order. Each record is a sequence of BER-TLV data objects, with padding as in
    /// <see cref="FromBerTlv"/>. A record that is a single data object with tag <c>70</c> (the EMV directory record) is
    /// replaced by the data objects in it. The record boundaries are not kept.
    /// </summary>
    /// <param name="records">the records</param>
    /// <returns>the directory</returns>
    /// <exception cref="IOException">if a record or an application template in it is malformed</exception>
    /// <exception cref="ArgumentException">if <paramref name="records"/> or one of the records is <see langword="null"/></exception>
    public static ApplicationDirectory FromRecords(IEnumerable<byte[]> records)
    {
        if (records == null)
        {
            throw new ArgumentException("Records must not be null", nameof(records));
        }
        var result = new List<DataObjects.DataObject>();
        foreach (byte[] record in records)
        {
            if (record == null)
            {
                throw new ArgumentException("Record must not be null", nameof(records));
            }
            List<DataObjects.DataObject> dataObjects = DataObjects.ParseSequence(record);
            if (dataObjects.Count == 1 && dataObjects[0].Tag == RecordTemplateTag)
            {
                dataObjects = DataObjects.ParseSequence(dataObjects[0].Value);
            }
            result.AddRange(dataObjects);
        }
        return new ApplicationDirectory(result);
    }

    /// <summary>Returns a builder, for instance to make the content of EF.DIR for a test card.</summary>
    public static Builder CreateBuilder() => new();

    /// <summary>Returns the application templates, in order. Templates nested in other data objects are not included.</summary>
    public IReadOnlyList<ApplicationTemplate> GetApplicationTemplates() => _applicationTemplates;

    /// <summary>
    /// Returns copies of the application identifiers, in order: those of the application templates and those outside a
    /// template. A template without an application identifier, such as an EMV DDF entry, contributes none.
    /// </summary>
    public List<byte[]> GetApplicationIdentifiers()
    {
        var result = new List<byte[]>();
        int templateIndex = 0;
        foreach (DataObjects.DataObject dataObject in _dataObjects)
        {
            if (dataObject.Tag == Iso7816.TagApplicationIdentifier)
            {
                result.Add((byte[])dataObject.Value.Clone());
            }
            else if (dataObject.Tag == Iso7816.TagApplicationTemplate)
            {
                byte[]? aid = _applicationTemplates[templateIndex++].GetApplicationIdentifier();
                if (aid != null)
                {
                    result.Add(aid);
                }
            }
        }
        return result;
    }

    /// <summary>Whether the directory lists an application, in a template or outside one.</summary>
    /// <param name="aid">an application identifier</param>
    /// <returns>whether one of <see cref="GetApplicationIdentifiers"/> equals <paramref name="aid"/></returns>
    public bool HasApplication(byte[] aid) => GetApplicationIdentifiers().Any(identifier => identifier.AsSpan().SequenceEqual(aid));

    /// <summary>Returns the tags of the data objects (at the top level, not in templates), each once, in the order of
    /// their first occurrence.</summary>
    public int[] GetTags() => DataObjects.GetTags(_dataObjects);

    /// <summary>Returns a copy of the value of the first data object (at the top level) with the given tag, or
    /// <see langword="null"/>.</summary>
    public byte[]? GetDataObject(int tag) => (byte[]?)DataObjects.Find(_dataObjects, tag)?.Clone();

    /// <summary>Returns copies of the values of all data objects (at the top level) with the given tag, in order.</summary>
    public List<byte[]> GetDataObjects(int tag) => DataObjects.FindAll(_dataObjects, tag);

    /// <summary>Encodes the data objects as the content of a transparent EF.DIR, in order, without padding.</summary>
    public byte[] ToBerTlv() => DataObjects.Encode(_dataObjects);

    /// <inheritdoc/>
    public bool Equals(ApplicationDirectory? other) => other is not null && other.ToBerTlv().AsSpan().SequenceEqual(ToBerTlv());

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as ApplicationDirectory);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        hashCode.AddBytes(ToBerTlv());
        return hashCode.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString() => $"ApplicationDirectory [{Hex.BytesToHexString(ToBerTlv())}]";

    /// <summary>Builds an <see cref="ApplicationDirectory"/> from data objects, in the order added.</summary>
    public sealed class Builder
    {
        private readonly List<DataObjects.DataObject> _dataObjects = [];

        internal Builder()
        {
        }

        /// <summary>Adds an application template.</summary>
        /// <exception cref="ArgumentException">if the template is <see langword="null"/></exception>
        public Builder Add(ApplicationTemplate applicationTemplate)
        {
            if (applicationTemplate == null)
            {
                throw new ArgumentException("Application template must not be null", nameof(applicationTemplate));
            }
            _dataObjects.Add(new DataObjects.DataObject(Iso7816.TagApplicationTemplate, applicationTemplate.GetValue()));
            return this;
        }

        /// <summary>Adds an application template with only an application identifier.</summary>
        /// <exception cref="ArgumentException">if the application identifier is <see langword="null"/></exception>
        public Builder AddApplication(byte[] aid) =>
            Add(ApplicationTemplate.CreateBuilder().Add(Iso7816.TagApplicationIdentifier, aid).Build());

        /// <summary>Adds a data object, for instance an application identifier (<c>4F</c>) outside a template.</summary>
        /// <exception cref="ArgumentException">if the tag is 0 or the value is <see langword="null"/>, or if the tag is
        /// <c>61</c> and the value is not a well-formed template value</exception>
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
            if (tag == Iso7816.TagApplicationTemplate)
            {
                try
                {
                    ApplicationTemplate.FromValue(value);
                }
                catch (IOException e)
                {
                    throw new ArgumentException($"Malformed application template {Hex.BytesToHexString(value)}", nameof(value), e);
                }
            }
            _dataObjects.Add(new DataObjects.DataObject(tag, (byte[])value.Clone()));
            return this;
        }

        /// <summary>Builds the <see cref="ApplicationDirectory"/> with the data objects added so far. The templates were
        /// checked when added, so this does not fail.</summary>
        public ApplicationDirectory Build() => new(new List<DataObjects.DataObject>(_dataObjects));
    }
}

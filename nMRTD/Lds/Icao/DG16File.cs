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

using System.Text;
using nMRTD.SmartCards;

namespace nMRTD.Lds.Icao;

/// <summary>
/// Port of <c>org.jmrtd.lds.icao.DG16File</c> (JMRTD 0.8.11, be9b4459 and 7717b578): the EF_DG16 file, person(s) to
/// notify (Doc 9303-10 (8th ed.), 4.7.16, Tables 80 and 81, example in Appendix A.6).
/// </summary>
/// <remarks>
/// The content is the number of templates (<c>02</c>, one byte), followed by one template per person, tagged
/// <c>A1</c>, <c>A2</c>, and so on. Each template contains the date the details were recorded (<c>5F50</c>,
/// <c>YYYYMMDD</c>), the name (<c>5F51</c>, primary and secondary identifiers separated by fillers as in the MRZ), the
/// telephone number (<c>5F52</c>) and the address (<c>5F53</c>). When reading, the number of templates may also be the
/// first element of the first template (Table 80 says it "occurs only in first template"), and a number that doesn't
/// match the templates is accepted (JMRTD logs it). Unknown data objects are skipped.
/// </remarks>
public class DG16File : DataGroup
{
    /// <summary>Number of templates, one byte.</summary>
    public const int COUNT_TAG = 0x02;

    /// <summary>Date the details were recorded, <c>YYYYMMDD</c>.</summary>
    public const int DATE_RECORDED_TAG = 0x5F50;

    /// <summary>Name of the person to notify, primary and secondary identifiers as in the MRZ.</summary>
    public const int NAME_TAG = 0x5F51;

    /// <summary>Telephone number of the person to notify, in international form.</summary>
    public const int TELEPHONE_TAG = 0x5F52;

    /// <summary>Address of the person to notify, free-form text.</summary>
    public const int ADDRESS_TAG = 0x5F53;

    private const int MaxPersons = 0xFF;

    private List<PersonToNotify> _persons = [];

    /// <summary>Constructs a new file.</summary>
    /// <param name="persons">the persons to notify, at most 255</param>
    /// <exception cref="ArgumentException">if the list or a person is <see langword="null"/>, or there are more than 255</exception>
    public DG16File(IList<PersonToNotify> persons)
        : base(LDSFileTags.EF_DG16_TAG)
    {
        if (persons == null)
        {
            throw new ArgumentException("Null persons", nameof(persons));
        }
        if (persons.Count > MaxPersons)
        {
            throw new ArgumentException($"At most {MaxPersons} persons, found {persons.Count}", nameof(persons));
        }
        if (persons.Any(person => person == null))
        {
            throw new ArgumentException("Null person", nameof(persons));
        }
        _persons = [.. persons];
    }

    /// <summary>Constructs a new file from binary representation.</summary>
    /// <exception cref="IOException">on error reading from the input stream</exception>
    public DG16File(Stream inputStream)
        : base(LDSFileTags.EF_DG16_TAG, inputStream)
    {
    }

    /// <summary>Returns the persons to notify, in the order of the templates.</summary>
    public IReadOnlyList<PersonToNotify> GetPersons() => _persons.AsReadOnly();

    /// <inheritdoc/>
    protected override void ReadContent(Stream inputStream)
    {
        byte[] content = Io.InputStreams.ReadFully(inputStream, GetLength());
        _persons = [];
        int count = -1;
        using var contentStream = new MemoryStream(content, writable: false);
        using var tlvInputStream = new TlvInputStream(contentStream, leaveOpen: true);
        while (contentStream.Position < contentStream.Length)
        {
            int tag = tlvInputStream.ReadTag();
            tlvInputStream.ReadLength();
            byte[] value = tlvInputStream.ReadValue();
            if (tag == COUNT_TAG && _persons.Count == 0)
            {
                count = ReadCount(value);
            }
            else if (!TlvUtil.IsPrimitive(tag))
            {
                // A template: Ax, or BF followed by the template number from the 31st.
                (PersonToNotify person, int templateCount) = ReadTemplate(value, _persons.Count == 0 && count < 0);
                if (templateCount >= 0)
                {
                    count = templateCount;
                }
                _persons.Add(person);
            }
            // NOTE: Java logs a warning for an unexpected data object, and for a number of templates that is missing
            // or doesn't match the templates; omitted per the non-essential-warning-omission precedent.
        }
    }

    /// <inheritdoc/>
    protected override void WriteContent(Stream outputStream)
    {
        using var tlvOutputStream = new TlvOutputStream(outputStream, leaveOpen: true);
        tlvOutputStream.WriteTag(COUNT_TAG);
        tlvOutputStream.WriteValue([(byte)_persons.Count]);
        for (int i = 0; i < _persons.Count; i++)
        {
            PersonToNotify person = _persons[i];
            tlvOutputStream.WriteTag(GetTemplateTag(i + 1));
            WriteString(DATE_RECORDED_TAG, person.GetDateRecorded(), tlvOutputStream);
            WriteString(NAME_TAG, person.GetName(), tlvOutputStream);
            WriteString(TELEPHONE_TAG, person.GetTelephone(), tlvOutputStream);
            WriteString(ADDRESS_TAG, person.GetAddress(), tlvOutputStream);
            tlvOutputStream.WriteValueEnd(); // Template.
        }
        tlvOutputStream.Flush();
    }

    /// <inheritdoc/>
    public override string ToString() => $"DG16File [{string.Join(", ", _persons)}]";

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        foreach (PersonToNotify person in _persons)
        {
            hashCode.Add(person);
        }
        return hashCode.ToHashCode();
    }

    /// <inheritdoc/>
    public override bool Equals(object? obj) =>
        obj is not null && (ReferenceEquals(this, obj) || (obj.GetType() == GetType() && _persons.SequenceEqual(((DG16File)obj)._persons)));

    /// <summary>Returns the tag of the template with the given number: <c>A1</c> for the first, and so on, <c>BF1F</c>
    /// from the 31st: the context-specific constructed tag with that tag number.</summary>
    /// <param name="number">the number of the template, starting at 1</param>
    internal static int GetTemplateTag(int number) => TlvUtil.GetTag(TlvUtil.ContextSpecificClass, true, number);

    private static int ReadCount(byte[] value)
    {
        if (value.Length != 1)
        {
            throw new IOException($"Number of templates in DG16 should be a single byte, found {value.Length} bytes");
        }
        return value[0];
    }

    private static (PersonToNotify Person, int Count) ReadTemplate(byte[] template, bool mayHaveCount)
    {
        int count = -1;
        string? dateRecorded = null;
        string? name = null;
        string? telephone = null;
        string? address = null;
        using var templateStream = new MemoryStream(template, writable: false);
        using var tlvInputStream = new TlvInputStream(templateStream, leaveOpen: true);
        bool isFirst = true;
        while (templateStream.Position < templateStream.Length)
        {
            int tag = tlvInputStream.ReadTag();
            tlvInputStream.ReadLength();
            byte[] value = tlvInputStream.ReadValue();
            switch (tag)
            {
                case COUNT_TAG:
                    if (!(mayHaveCount && isFirst))
                    {
                        throw new IOException("Unexpected number of templates inside a DG16 template");
                    }
                    count = ReadCount(value);
                    break;
                case DATE_RECORDED_TAG:
                    dateRecorded = Encoding.UTF8.GetString(value);
                    break;
                case NAME_TAG:
                    name = Encoding.UTF8.GetString(value);
                    break;
                case TELEPHONE_TAG:
                    telephone = Encoding.UTF8.GetString(value);
                    break;
                case ADDRESS_TAG:
                    address = Encoding.UTF8.GetString(value);
                    break;
                default:
                    // NOTE: Java logs a warning for an unexpected data object in a template; omitted per precedent.
                    break;
            }
            isFirst = false;
        }
        return (new PersonToNotify(dateRecorded, name, telephone, address), count);
    }

    private static void WriteString(int tag, string? value, TlvOutputStream tlvOutputStream)
    {
        if (value == null)
        {
            return;
        }
        tlvOutputStream.WriteTag(tag);
        tlvOutputStream.WriteValue(Encoding.UTF8.GetBytes(value));
    }

    /// <summary>A person to notify: the content of one template in DG16. The fields are kept as they are encoded, and
    /// are <see langword="null"/> if absent.</summary>
    /// <param name="dateRecorded">the date the details were recorded, <c>YYYYMMDD</c>, or <see langword="null"/></param>
    /// <param name="name">the name, primary and secondary identifiers separated by fillers as in the MRZ, for instance
    /// <c>SMITH&lt;&lt;CHARLES&lt;R</c>, or <see langword="null"/></param>
    /// <param name="telephone">the telephone number in international form, or <see langword="null"/></param>
    /// <param name="address">the address, free-form text, or <see langword="null"/></param>
    public sealed class PersonToNotify(string? dateRecorded, string? name, string? telephone, string? address) : IEquatable<PersonToNotify>
    {
        /// <summary>Returns the date the details were recorded, <c>YYYYMMDD</c> (data object <c>5F50</c>), or <see langword="null"/>.</summary>
        public string? GetDateRecorded() => dateRecorded;

        /// <summary>Returns the name, primary and secondary identifiers separated by fillers as in the MRZ (data object
        /// <c>5F51</c>), or <see langword="null"/>.</summary>
        public string? GetName() => name;

        /// <summary>Returns the telephone number, in international form (data object <c>5F52</c>), or <see langword="null"/>.</summary>
        public string? GetTelephone() => telephone;

        /// <summary>Returns the address, free-form text (data object <c>5F53</c>), or <see langword="null"/>.</summary>
        public string? GetAddress() => address;

        /// <inheritdoc/>
        public override string ToString() => $"PersonToNotify [{dateRecorded}, {name}, {telephone}, {address}]";

        /// <inheritdoc/>
        public bool Equals(PersonToNotify? other) =>
            other is not null && dateRecorded == other.GetDateRecorded() && name == other.GetName()
            && telephone == other.GetTelephone() && address == other.GetAddress();

        /// <inheritdoc/>
        public override bool Equals(object? obj) => Equals(obj as PersonToNotify);

        /// <inheritdoc/>
        public override int GetHashCode()
        {
            var hashCode = new HashCode();
            hashCode.Add(dateRecorded);
            hashCode.Add(name);
            hashCode.Add(telephone);
            hashCode.Add(address);
            return hashCode.ToHashCode();
        }
    }
}

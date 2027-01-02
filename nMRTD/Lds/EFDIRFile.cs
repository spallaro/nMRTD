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

using nMRTD.SmartCards;

namespace nMRTD.Lds;

/// <summary>
/// Port of <c>org.jmrtd.lds.EFDIRFile</c> (JMRTD 0.8.11, 4255efdd and 7717b578): EF.DIR (<c>2F00</c>, in the master
/// file), the applications on the chip (Doc 9303-10 (8th ed.), 3.11.2, and ISO/IEC 7816-4, 12.2.1). EF.DIR is required if an
/// LDS2 application is present, and then EF.CardSecurity contains a secured copy of it, an <see cref="EFDIRInfo"/>.
/// </summary>
/// <remarks>
/// The file has no outer tag: it is a sequence of application templates (<c>61</c>), each containing an application
/// identifier (<c>4F</c>), and possibly application identifiers outside a template and other data objects, with
/// padding (<c>00</c> or <c>FF</c>) between them. The parsing is done by <see cref="ApplicationDirectory"/>, see
/// <see cref="GetApplicationDirectory"/>; this class adds the Doc 9303 application identifiers and keeps the content as
/// read: <see cref="GetEncoded"/> returns it, and <see cref="Equals(EFDIRFile?)"/> compares it byte for byte, so that
/// the file can be compared with the copy in <see cref="EFDIRInfo.GetEFDIRFile"/>.
/// </remarks>
public sealed class EFDIRFile : IEquatable<EFDIRFile>
{
    /// <summary>LDS1 eMRTD application.</summary>
    public static readonly byte[] LDS1_EMRTD_AID = [0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01];

    /// <summary>LDS2 Travel Records application.</summary>
    public static readonly byte[] TRAVEL_RECORDS_AID = [0xA0, 0x00, 0x00, 0x02, 0x47, 0x20, 0x01];

    /// <summary>LDS2 Visa Records application.</summary>
    public static readonly byte[] VISA_RECORDS_AID = [0xA0, 0x00, 0x00, 0x02, 0x47, 0x20, 0x02];

    /// <summary>LDS2 Additional Biometrics application.</summary>
    public static readonly byte[] ADDITIONAL_BIOMETRICS_AID = [0xA0, 0x00, 0x00, 0x02, 0x47, 0x20, 0x03];

    /// <summary>More than any EF.DIR needs, against large allocations on malformed input.</summary>
    private const int MaxLength = 32767;

    /// <summary>The content of the file, as read.</summary>
    private readonly byte[] _encoded;

    private readonly ApplicationDirectory _applicationDirectory;

    /// <summary>Constructs a file with an application template for each application identifier, in the given order.</summary>
    /// <param name="applicationIdentifiers">the application identifiers, for instance <see cref="LDS1_EMRTD_AID"/></param>
    /// <exception cref="ArgumentException">if the list or one of the identifiers is <see langword="null"/></exception>
    public EFDIRFile(IEnumerable<byte[]> applicationIdentifiers)
    {
        if (applicationIdentifiers == null)
        {
            throw new ArgumentException("Null applicationIdentifiers", nameof(applicationIdentifiers));
        }
        ApplicationDirectory.Builder builder = ApplicationDirectory.CreateBuilder();
        foreach (byte[] aid in applicationIdentifiers)
        {
            if (aid == null)
            {
                throw new ArgumentException("Null application identifier", nameof(applicationIdentifiers));
            }
            builder.AddApplication(aid);
        }
        _applicationDirectory = builder.Build();
        _encoded = _applicationDirectory.ToBerTlv();
    }

    /// <summary>Constructs a file from its content.</summary>
    /// <exception cref="ArgumentException">if <paramref name="inputStream"/> is <see langword="null"/></exception>
    /// <exception cref="IOException">if the content can't be read, is malformed, or is longer than 32767 bytes</exception>
    public EFDIRFile(Stream inputStream)
    {
        _encoded = ReadFully(inputStream);
        _applicationDirectory = ApplicationDirectory.FromBerTlv(_encoded);
    }

    /// <summary>
    /// Returns the application identifiers, in order: those of the application templates, and those outside a template
    /// (ISO/IEC 7816-4, 12.2.1). A template without an application identifier contributes none.
    /// </summary>
    public IReadOnlyList<byte[]> GetApplicationIdentifiers() => _applicationDirectory.GetApplicationIdentifiers().AsReadOnly();

    /// <summary>Returns the parsed content: the application templates, with all their data objects (such as the label),
    /// the application identifiers outside a template, and the other data objects.</summary>
    public ApplicationDirectory GetApplicationDirectory() => _applicationDirectory;

    /// <summary>Whether the file lists an application.</summary>
    /// <param name="aid">an application identifier, for instance <see cref="TRAVEL_RECORDS_AID"/></param>
    public bool HasApplication(byte[] aid) => _applicationDirectory.HasApplication(aid);

    /// <summary>Returns the content of the file, as read.</summary>
    public byte[] GetEncoded() => (byte[])_encoded.Clone();

    /// <summary>Whether another EF.DIR has the same content, byte for byte.</summary>
    public bool Equals(EFDIRFile? other) => other is not null && other._encoded.AsSpan().SequenceEqual(_encoded);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as EFDIRFile);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        hashCode.AddBytes(_encoded);
        return hashCode.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString() =>
        $"EFDIRFile [{string.Join(", ", _applicationDirectory.GetApplicationIdentifiers().Select(Hex.BytesToHexString))}]";

    private static byte[] ReadFully(Stream inputStream)
    {
        if (inputStream == null)
        {
            throw new ArgumentException("Null inputStream", nameof(inputStream));
        }
        using var result = new MemoryStream();
        byte[] buffer = new byte[256];
        int count;
        while ((count = inputStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (result.Length + count > MaxLength)
            {
                throw new IOException($"EF.DIR longer than {MaxLength} bytes");
            }
            result.Write(buffer, 0, count);
        }
        return result.ToArray();
    }
}

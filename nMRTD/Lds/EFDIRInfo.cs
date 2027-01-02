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
using Org.BouncyCastle.Asn1;

namespace nMRTD.Lds;

/*
 * EFDIRInfo ::= SEQUENCE {
 *   protocol OBJECT IDENTIFIER(id-EFDIR),
 *   eFDIR    OCTET STRING
 * }
 * id-EFDIR OBJECT IDENTIFIER ::= { id-icao-mrtd-security 13 }
 */

/// <summary>
/// Port of <c>org.jmrtd.lds.EFDIRInfo</c> (JMRTD 0.8.11, 4255efdd): a secured copy of EF.DIR (Doc 9303-11 (8th ed.), 9.2.10),
/// in EF.CardSecurity. EF.DIR in the master file is not signed, so it could be changed, for instance to hide
/// applications from the terminal. EF.CardSecurity contains this SecurityInfo, with the full content of EF.DIR, if more
/// than the eMRTD application (LDS1) is present on the chip (Doc 9303-11 (8th ed.), 9.2.11). To check EF.DIR as read from the
/// master file, compare it with <see cref="GetEFDIRFile"/>, which compares the contents byte for byte.
/// </summary>
public class EFDIRInfo : SecurityInfo
{
    private readonly string _oid;

    private readonly byte[] _eFDIR;

    /// <summary>Constructs a new object.</summary>
    /// <param name="eFDIR">the content of EF.DIR</param>
    public EFDIRInfo(byte[] eFDIR)
        : this(ID_EFDIR, eFDIR)
    {
    }

    /// <summary>Constructs a new object.</summary>
    /// <param name="oid">the object identifier, must be <see cref="SecurityInfo.ID_EFDIR"/></param>
    /// <param name="eFDIR">the content of EF.DIR</param>
    /// <exception cref="ArgumentException">if the identifier is wrong or the content is <see langword="null"/></exception>
    internal EFDIRInfo(string oid, byte[] eFDIR)
    {
        if (!CheckRequiredIdentifier(oid))
        {
            throw new ArgumentException($"Wrong identifier: {oid}", nameof(oid));
        }
        _oid = oid;
        _eFDIR = (byte[])(eFDIR ?? throw new ArgumentException("Null eFDIR", nameof(eFDIR))).Clone();
    }

    /// <summary>Returns the content of EF.DIR, as copied into this SecurityInfo.</summary>
    public byte[] GetEFDIR() => (byte[])_eFDIR.Clone();

    /// <summary>Returns the copy of EF.DIR, parsed.</summary>
    /// <exception cref="IOException">if the copy is not a well-formed EF.DIR</exception>
    public EFDIRFile GetEFDIRFile() => new(new MemoryStream(_eFDIR, writable: false));

    /// <summary>Returns a DER object with this SecurityInfo data (DER sequence).</summary>
    [Obsolete("This method will be removed from the visible interface (because of dependency on BC API)")]
    public override Asn1Object GetDERObject() => new DLSequence(new DerObjectIdentifier(_oid), new DerOctetString(_eFDIR));

    /// <inheritdoc/>
    public override string GetObjectIdentifier() => _oid;

    /// <inheritdoc/>
    public override string GetProtocolOIDString() => "id-EFDIR";

    /// <inheritdoc/>
    public override string ToString() => $"EFDIRInfo [protocol: {GetProtocolOIDString()}, eFDIR: {Hex.BytesToHexString(_eFDIR)}]";

    /// <inheritdoc/>
    public override bool Equals(object? other) =>
        other is not null && (ReferenceEquals(this, other)
            || (other.GetType() == typeof(EFDIRInfo) && _oid == ((EFDIRInfo)other)._oid && _eFDIR.AsSpan().SequenceEqual(((EFDIRInfo)other)._eFDIR)));

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        hashCode.Add(_oid);
        hashCode.AddBytes(_eFDIR);
        return hashCode.ToHashCode();
    }

    /// <summary>Whether the object identifier identifies an EFDIRInfo structure: <see cref="SecurityInfo.ID_EFDIR"/>.</summary>
    internal static bool CheckRequiredIdentifier(string oid) => ID_EFDIR == oid;
}

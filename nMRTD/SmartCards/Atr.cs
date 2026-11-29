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
/// Port of <c>net.sf.scuba.smartcards.ATR</c> (SCUBA 0.1.1, 74650ba): an Answer-to-Reset as specified in
/// ISO/IEC 7816-3, the contact ATR of a card, or the pseudo-ATR that a PC/SC reader (PC/SC Part 3) builds for a
/// contactless card.
/// </summary>
/// <remarks>
/// The structure is <c>TS T0 {TAi TBi TCi TDi} T1 ... TK [TCK]</c>, at most 32 bytes after TS. TS is <c>3B</c> (direct
/// convention) or <c>3F</c> (inverse convention), in the decoded form that readers deliver. T0 and each TDi say which
/// interface bytes follow; T0 also gives the number K of historical bytes. TCK is present unless only T=0 is
/// indicated. Instances are immutable. The historical bytes can be interpreted with
/// <see cref="AtrInfo.FromHistoricalBytes"/>.
/// </remarks>
public sealed class Atr : IEquatable<Atr>
{
    /// <summary>The maximum length of an ATR: TS and at most 32 further bytes.</summary>
    private const int MaxLength = 33;

    /// <summary>The maximum number of historical bytes.</summary>
    private const int MaxHistoricalBytesLength = 15;

    private const int TsDirect = 0x3B;
    private const int TsInverse = 0x3F;

    /// <summary>T = 15 in a TDi doesn't indicate a protocol, it qualifies global interface bytes.</summary>
    private const int TGlobal = 15;

    /* The fixed part of the PC/SC Part 3 pseudo-ATR: TS, T0 (high nibble only), TD1, TD2. */
    private const int PseudoAtrT0HighNibble = 0x80;
    private const int PseudoAtrTd1 = 0x80;
    private const int PseudoAtrTd2 = 0x01;

    private const int TypeBApplicationDataLength = 4;
    private const int TypeBProtocolInfoLength = 3;

    private readonly byte[] _bytes;
    private readonly int _historicalBytesOffset;
    private readonly int _historicalBytesLength;
    private readonly int[] _protocols;
    private readonly bool _isTckValid;

    private Atr(byte[] bytes, int historicalBytesOffset, int historicalBytesLength, int[] protocols, bool isTckValid)
    {
        _bytes = bytes;
        _historicalBytesOffset = historicalBytesOffset;
        _historicalBytesLength = historicalBytesLength;
        _protocols = protocols;
        _isTckValid = isTckValid;
    }

    /// <summary>Parses an ATR. A wrong TCK is not an error: see <see cref="IsTckValid"/>.</summary>
    /// <param name="bytes">the ATR, as returned by the reader</param>
    /// <returns>the parsed ATR, or <see langword="null"/> if <paramref name="bytes"/> is <see langword="null"/> or empty</returns>
    /// <exception cref="IOException">if <paramref name="bytes"/> is not a well-formed ATR: TS other than <c>3B</c> or
    /// <c>3F</c>, fewer bytes than T0 and the TDi announce, bytes after the end, or more than 33 bytes</exception>
    public static Atr? Parse(byte[]? bytes)
    {
        if (bytes == null || bytes.Length == 0)
        {
            return null;
        }
        int ts = bytes[0];
        if (ts != TsDirect && ts != TsInverse)
        {
            throw new IOException($"Not an ATR: TS is {ts:X2}, expected 3B or 3F");
        }
        if (bytes.Length > MaxLength)
        {
            throw new IOException($"Not an ATR: {bytes.Length} bytes, at most {MaxLength} allowed");
        }
        if (bytes.Length < 2)
        {
            throw new IOException("Truncated ATR: no T0");
        }
        int t0 = bytes[1];
        int historicalBytesLength = t0 & 0x0F;
        int indicator = t0 >> 4;
        int offset = 2;
        var protocolSet = new SortedSet<int>();
        bool isTckRequired = false;
        while (true)
        {
            /* TAi, TBi, TCi: one byte each if the indicator says so. */
            offset += BitCount(indicator & 0x07);
            if ((indicator & 0x08) == 0)
            {
                break;
            }
            if (offset >= bytes.Length)
            {
                throw new IOException("Truncated ATR: interface bytes missing");
            }
            int td = bytes[offset++];
            int t = td & 0x0F;
            if (t != TGlobal)
            {
                protocolSet.Add(t);
            }
            if (t != 0)
            {
                isTckRequired = true;
            }
            indicator = td >> 4;
        }
        if (offset > bytes.Length)
        {
            throw new IOException("Truncated ATR: interface bytes missing");
        }
        int historicalBytesOffset = offset;
        offset += historicalBytesLength;
        if (offset > bytes.Length)
        {
            throw new IOException($"Truncated ATR: {bytes.Length - historicalBytesOffset} of {historicalBytesLength} historical bytes");
        }
        bool isTckValid = true;
        if (isTckRequired)
        {
            if (offset >= bytes.Length)
            {
                throw new IOException("Truncated ATR: TCK missing");
            }
            offset++;
            isTckValid = Xor(bytes, 1, offset) == 0;
        }
        if (offset != bytes.Length)
        {
            throw new IOException($"Not an ATR: {bytes.Length - offset} bytes after the end");
        }
        if (protocolSet.Count == 0)
        {
            protocolSet.Add(0);
        }
        return new Atr((byte[])bytes.Clone(), historicalBytesOffset, historicalBytesLength, [.. protocolSet], isTckValid);
    }

    /// <summary>
    /// Builds the pseudo-ATR that a PC/SC reader returns for a contactless smart card (PC/SC Part 3, table 3-5):
    /// <c>3B 8n 80 01</c>, the historical bytes, TCK. For an ISO/IEC 14443 Type A card the historical bytes are those
    /// of the ATS; a contactless storage card uses the same form (table 3-6).
    /// </summary>
    /// <param name="historicalBytes">the historical bytes, at most 15</param>
    /// <returns>the pseudo-ATR</returns>
    /// <exception cref="ArgumentException">if there are more than 15 historical bytes</exception>
    public static Atr PseudoAtr(byte[] historicalBytes)
    {
        if (historicalBytes == null)
        {
            throw new ArgumentException("Historical bytes must not be null", nameof(historicalBytes));
        }
        if (historicalBytes.Length > MaxHistoricalBytesLength)
        {
            throw new ArgumentException($"At most {MaxHistoricalBytesLength} historical bytes allowed, got {historicalBytes.Length}", nameof(historicalBytes));
        }
        int length = 4 + historicalBytes.Length + 1;
        byte[] bytes = new byte[length];
        bytes[0] = TsDirect;
        bytes[1] = (byte)(PseudoAtrT0HighNibble | historicalBytes.Length);
        bytes[2] = PseudoAtrTd1;
        bytes[3] = PseudoAtrTd2;
        Array.Copy(historicalBytes, 0, bytes, 4, historicalBytes.Length);
        bytes[length - 1] = (byte)Xor(bytes, 1, length - 1);
        return new Atr(bytes, 4, historicalBytes.Length, [0, 1], true);
    }

    /// <summary>
    /// Builds the pseudo-ATR that a PC/SC reader returns for an ISO/IEC 14443 Type B contactless smart card (PC/SC
    /// Part 3, table 3-5): <c>3B 88 80 01</c>, the application data and protocol info from the ATQB, a byte with the
    /// MBLI from the ATTRIB response in the high nibble, TCK.
    /// </summary>
    /// <param name="applicationData">the application data from the ATQB, 4 bytes</param>
    /// <param name="protocolInfo">the protocol info from the ATQB, 3 bytes</param>
    /// <param name="mbli">the maximum buffer length index from the ATTRIB response, 0 to 15</param>
    /// <returns>the pseudo-ATR</returns>
    /// <exception cref="ArgumentException">if a length or the MBLI is out of range</exception>
    public static Atr PseudoAtrTypeB(byte[] applicationData, byte[] protocolInfo, int mbli)
    {
        if (applicationData == null || applicationData.Length != TypeBApplicationDataLength)
        {
            throw new ArgumentException($"Application data must be {TypeBApplicationDataLength} bytes", nameof(applicationData));
        }
        if (protocolInfo == null || protocolInfo.Length != TypeBProtocolInfoLength)
        {
            throw new ArgumentException($"Protocol info must be {TypeBProtocolInfoLength} bytes", nameof(protocolInfo));
        }
        if (mbli < 0 || mbli > 15)
        {
            throw new ArgumentException($"MBLI must be 0 to 15, got {mbli}", nameof(mbli));
        }
        byte[] historicalBytes = new byte[TypeBApplicationDataLength + TypeBProtocolInfoLength + 1];
        Array.Copy(applicationData, 0, historicalBytes, 0, TypeBApplicationDataLength);
        Array.Copy(protocolInfo, 0, historicalBytes, TypeBApplicationDataLength, TypeBProtocolInfoLength);
        historicalBytes[^1] = (byte)(mbli << 4);
        return PseudoAtr(historicalBytes);
    }

    /// <summary>Returns the encoded ATR.</summary>
    /// <returns>a copy of the bytes of this ATR</returns>
    public byte[] GetBytes() => (byte[])_bytes.Clone();

    /// <summary>Returns the historical bytes.</summary>
    /// <returns>a copy of the historical bytes, possibly empty</returns>
    public byte[] GetHistoricalBytes() => _bytes.AsSpan(_historicalBytesOffset, _historicalBytesLength).ToArray();

    /// <summary>
    /// Returns the transmission protocols indicated in the TDi bytes: distinct, in ascending order, without T=15
    /// (which qualifies global interface bytes instead of indicating a protocol). Without TD1 this is T=0 only.
    /// </summary>
    /// <returns>the protocol numbers, for example <c>{0, 1}</c></returns>
    public int[] GetProtocols() => (int[])_protocols.Clone();

    /// <summary>Returns whether the check byte TCK is right: whether the exclusive-or of T0 up to and including TCK is zero.</summary>
    /// <returns><see langword="true"/> if TCK is right, or if there is no TCK because only T=0 is indicated</returns>
    public bool IsTckValid() => _isTckValid;

    /// <summary>
    /// Returns whether this ATR has the form of a PC/SC Part 3 pseudo-ATR for a contactless card: <c>3B 8n 80 01</c>,
    /// n historical bytes, TCK. The same form is used for Type A, Type B and storage cards.
    /// </summary>
    /// <returns>whether this is a PC/SC pseudo-ATR</returns>
    public bool IsPseudoAtr() =>
        _bytes.Length == 4 + _historicalBytesLength + 1
        && _bytes[0] == TsDirect
        && (_bytes[1] & 0xF0) == PseudoAtrT0HighNibble
        && _bytes[2] == PseudoAtrTd1
        && _bytes[3] == PseudoAtrTd2;

    /// <inheritdoc/>
    public bool Equals(Atr? other) => other is not null && (ReferenceEquals(this, other) || _bytes.AsSpan().SequenceEqual(other._bytes));

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as Atr);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hashCode = new HashCode();
        hashCode.AddBytes(_bytes);
        return hashCode.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString() => $"ATR [{Hex.BytesToHexString(_bytes)}]";

    /// <summary>The exclusive-or of <c>bytes[from]</c> up to, not including, <c>bytes[to]</c>.</summary>
    private static int Xor(byte[] bytes, int from, int to)
    {
        int result = 0;
        for (int i = from; i < to; i++)
        {
            result ^= bytes[i];
        }
        return result;
    }

    /// <summary>The number of bits set in a value of at most 3 bits.</summary>
    private static int BitCount(int value) => (value & 1) + ((value >> 1) & 1) + ((value >> 2) & 1);
}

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
/// The UID and the ISO/IEC 14443 type of a contactless card behind a PC/SC reader, from the PC/SC Part 3 GET DATA
/// pseudo-APDUs that the reader answers: <c>FF CA 00 00</c> (UID of a Type A card, PUPI of a Type B card) and
/// <c>FF CA 01 00</c> (historical bytes of the ATS, defined for Type A only). Port of the GET DATA part of SCUBA's
/// <c>TerminalCardService</c> (SCUBA 0.1.1, 064fcf5), apart from the PC/SC calls, which <see cref="PcscCardService"/>
/// passes in.
/// </summary>
/// <remarks>
/// The commands are only sent if the ATR has the form of a PC/SC pseudo-ATR for contactless cards, so a contact card
/// doesn't receive them, and at most once per session (<see cref="Reset"/> starts a new one). They are answered by the
/// reader, not the card, so the caller sends them without notifying its APDU listeners.
/// </remarks>
/// <param name="getAtr">returns the ATR of the card</param>
/// <param name="transmit">sends a command APDU to the reader and returns the response APDU, status word included</param>
internal sealed class ContactlessGetData(Func<byte[]> getAtr, Func<byte[], byte[]> transmit)
{
    /// <summary>GET DATA, UID or PUPI: <c>FF CA 00 00 00</c>.</summary>
    internal static readonly byte[] GetDataUid = [0xFF, Iso7816.InsGetData, 0x00, 0x00, 0x00];

    /// <summary>GET DATA, historical bytes of the ATS: <c>FF CA 01 00 00</c>.</summary>
    internal static readonly byte[] GetDataHistoricalBytes = [0xFF, Iso7816.InsGetData, 0x01, 0x00, 0x00];

    private readonly object _lock = new();

    private bool _isUidQueried;
    private byte[]? _uid;
    private bool _isTypeQueried;
    private Iso14443Type? _type;

    /// <summary>Forgets the answers, for a new session.</summary>
    public void Reset()
    {
        lock (_lock)
        {
            _isUidQueried = false;
            _uid = null;
            _isTypeQueried = false;
            _type = null;
        }
    }

    /// <summary>The UID (Type A) or PUPI (Type B) of a contactless card.</summary>
    /// <returns>a copy of the identifier, or <see langword="null"/> if the card isn't contactless or the reader doesn't
    /// answer the command</returns>
    public byte[]? GetUid()
    {
        lock (_lock)
        {
            if (!_isUidQueried)
            {
                _isUidQueried = true;
                _uid = IsContactless() ? GetData(GetDataUid) : null;
            }
            return (byte[]?)_uid?.Clone();
        }
    }

    /// <summary>
    /// The ISO/IEC 14443 type of a contactless card: <see cref="Iso14443Type.A"/> if the reader answers both
    /// <c>FF CA 00 00</c> and <c>FF CA 01 00</c>, <see cref="Iso14443Type.B"/> if it answers the first and reports
    /// <c>6A81</c> (function not supported) for the second, <see langword="null"/> otherwise. Readers differ in this;
    /// SCUBA checked it with an OMNIKEY 5x21.
    /// </summary>
    public Iso14443Type? GetIso14443Type()
    {
        lock (_lock)
        {
            if (!_isTypeQueried)
            {
                _isTypeQueried = true;
                _type = null;
                if (GetUid() != null)
                {
                    int sw = new ResponseApdu(transmit(GetDataHistoricalBytes)).Sw;
                    if (sw == Iso7816.SwNoError)
                    {
                        _type = Iso14443Type.A;
                    }
                    else if (sw == Iso7816.SwFunctionNotSupported)
                    {
                        _type = Iso14443Type.B;
                    }
                }
            }
            return _type;
        }
    }

    /// <summary>The length of the historical bytes of a Type B pseudo-ATR built from the ATQB: application data (4),
    /// protocol info (3), MBLI (1).</summary>
    internal const int AtqbHistoricalBytesLength = 8;

    /// <summary>
    /// The historical bytes to report for a card of the given type. For a Type B card, SCUBA reports none: the
    /// historical bytes of its pseudo-ATR are ATQB fields, which are not data objects. That form has exactly 8 bytes
    /// (PC/SC Part 3, table 3-5). Some readers put other data there, of another length: the REINER SCT cyberJack RFID
    /// basis gives 15 bytes of compact-TLV data objects for the Italian identity card and passport, with the card
    /// capabilities of the passport. So nMRTD reports none for Type B only if there are 8 bytes, unlike SCUBA 0.1.1,
    /// which reports none for every Type B card. Reported upstream as JMRTD bug #94
    /// (https://sourceforge.net/p/jmrtd/bugs/94/).
    /// </summary>
    /// <param name="type">the ISO/IEC 14443 type, or <see langword="null"/> if not known</param>
    /// <param name="historicalBytes">the historical bytes of the ATR</param>
    /// <returns>the historical bytes, or <see langword="null"/> if they are ATQB fields</returns>
    internal static byte[]? HistoricalBytesFor(Iso14443Type? type, byte[]? historicalBytes) =>
        type == Iso14443Type.B && historicalBytes?.Length == AtqbHistoricalBytesLength ? null : historicalBytes;

    /// <summary>Whether the ATR has the form of the PC/SC Part 3 pseudo-ATR for contactless cards.</summary>
    private bool IsContactless()
    {
        try
        {
            return Atr.Parse(getAtr())?.IsPseudoAtr() == true;
        }
        catch (IOException)
        {
            // Not a well-formed ATR.
            return false;
        }
    }

    private byte[]? GetData(byte[] command)
    {
        var response = new ResponseApdu(transmit(command));
        return response.Sw == Iso7816.SwNoError ? response.Data : null;
    }
}

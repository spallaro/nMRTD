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

using PCSC;
using PCSC.Exceptions;

namespace nMRTD.SmartCards;

/// <summary>
/// New concrete <see cref="CardService"/> implementation (no JMRTD/scuba Java source to mirror) that
/// provides cross-platform (Windows/Linux/macOS) PC/SC smart-card access via the <c>PCSC</c> NuGet
/// package. Keeps this project's references to <c>PCSC.*</c> confined to this file, <see cref="PcscReaders"/> and
/// the connection part of <see cref="PcscDocumentReader"/>, per the porting convention that the rest of the library only ever sees the
/// <see cref="CardService"/> abstraction.
///
/// Deliberately minimal: a synchronous establish-context -&gt; connect -&gt; transmit -&gt; disconnect flow.
/// To wait for a reader and a document before opening, and for its removal afterwards, use
/// <see cref="PcscReaders"/>, or <see cref="PcscDocumentReader"/> for the whole reading. T=0 GET RESPONSE chaining is left as call sites' responsibility (the
/// higher <c>nMRTD</c> protocol layer already needs to handle GET RESPONSE chaining regardless of
/// transport, since JMRTD's own APDU senders do), not implemented as a transport-level feature here.
/// </summary>
public sealed class PcscCardService : CardService
{
    private readonly string? _readerName;
    private readonly bool _isExclusive;
    private readonly IContextFactory _contextFactory;

    private ISCardContext? _context;
    private ICardReader? _reader;
    private int _sequenceNumber;

    /// <summary>The answers of the reader to GET DATA, per session.</summary>
    private readonly ContactlessGetData _getData;

    /// <param name="readerName">
    /// The PC/SC reader name to connect to, or <see langword="null"/> to use the first reader reported
    /// by the PC/SC resource manager at <see cref="Open"/> time. Use <see cref="GetReaderNames"/> to
    /// enumerate available readers up front.
    /// </param>
    public PcscCardService(string? readerName = null)
        : this(readerName, isExclusive: false)
    {
    }

    /// <summary>Creates a card service that can keep the other programs away from the card.</summary>
    /// <param name="readerName">
    /// The PC/SC reader name to connect to, or <see langword="null"/> to use the first reader reported by the PC/SC
    /// resource manager at <see cref="Open"/> time.
    /// </param>
    /// <param name="isExclusive">
    /// Whether no other program can use the card from <see cref="Open"/> to <see cref="Close"/>. <see cref="Open"/> fails
    /// if another program is connected to the card: <see cref="PcscDocumentReader"/> tries again until it is free.
    /// </param>
    public PcscCardService(string? readerName, bool isExclusive)
        : this(readerName, isExclusive, ContextFactory.Instance)
    {
    }

    /// <summary>The same with the given PC/SC context factory (for tests).</summary>
    internal PcscCardService(string? readerName, bool isExclusive, IContextFactory contextFactory)
    {
        _readerName = readerName;
        _isExclusive = isExclusive;
        _contextFactory = contextFactory;
        _getData = new ContactlessGetData(GetAtr, TransmitToReader);
    }

    /// <summary>Enumerates the smart-card reader names currently known to the PC/SC resource manager.</summary>
    public static string[] GetReaderNames()
    {
        try
        {
            using ISCardContext context = ContextFactory.Instance.Establish(SCardScope.System);
            return context.GetReaders();
        }
        catch (PCSCException ex)
        {
            throw new CardServiceException("Failed to enumerate PC/SC readers: " + ex.Message, ex);
        }
    }

    public override bool IsOpen => _reader is { IsConnected: true };

    public override void Open()
    {
        if (IsOpen)
        {
            return;
        }

        try
        {
            _context = _contextFactory.Establish(SCardScope.System);
            string readerName = _readerName ?? SelectFirstReader(_context);
            // SCardProtocol.Any: accept whatever protocol (T=0 or T=1) the reader negotiates --
            // contactless readers commonly report T=1, but this should not be hardcoded.
            _reader = _context.ConnectReader(
                readerName, _isExclusive ? SCardShareMode.Exclusive : SCardShareMode.Shared, SCardProtocol.Any);
            _getData.Reset();
        }
        catch (PCSCException ex)
        {
            CloseInternal();
            throw new CardServiceException("Failed to open PC/SC connection: " + ex.Message, ex);
        }
    }

    private static string SelectFirstReader(ISCardContext context)
    {
        string[] readers = context.GetReaders();
        if (readers.Length == 0)
        {
            throw new CardServiceException("No PC/SC smart card readers are available.");
        }
        return readers[0];
    }

    public override ResponseApdu Transmit(CommandApdu commandApdu)
    {
        ArgumentNullException.ThrowIfNull(commandApdu);
        var responseApdu = new ResponseApdu(TransmitToReader(commandApdu.GetBytes()));
        NotifyExchangedApdu(new ApduEvent(this, "RAW", _sequenceNumber++, commandApdu, responseApdu));
        return responseApdu;
    }

    /// <summary>Sends a command APDU and returns the response APDU, without notifying the APDU listeners.</summary>
    private byte[] TransmitToReader(byte[] commandBytes)
    {
        if (_reader is null)
        {
            throw new CardServiceException("Card service is not open.");
        }

        // Sized generously for the extended-length response (up to 65536 bytes of data + SW1 SW2) that
        // large LDS files (e.g. DG2 facial images) can require; PCSC.ICardReader.Transmit needs a
        // caller-sized receive buffer up front, it does not grow one for us.
        byte[] receiveBuffer = new byte[65538];
        int received;
        try
        {
            received = _reader.Transmit(commandBytes, receiveBuffer);
        }
        catch (PCSCException ex)
        {
            throw new CardServiceException("APDU transmit failed: " + ex.Message, ex);
        }

        byte[] responseBytes = new byte[received];
        Array.Copy(receiveBuffer, responseBytes, received);
        return responseBytes;
    }

    public override byte[] GetAtr()
    {
        if (_reader is null)
        {
            throw new CardServiceException("Card service is not open.");
        }
        try
        {
            return _reader.GetStatus().GetAtr();
        }
        catch (PCSCException ex)
        {
            throw new CardServiceException("Failed to read ATR: " + ex.Message, ex);
        }
    }

    /// <summary>
    /// The historical bytes of the ATR, or <see langword="null"/> for an ISO/IEC 14443 Type B card (see
    /// <see cref="GetIso14443Type"/>), whose pseudo-ATR carries ATQB and ATTRIB fields instead (SCUBA 0.1.1, 064fcf5).
    /// A card is only taken for Type B if its pseudo-ATR has 8 historical bytes, so data objects that some readers put
    /// there in more bytes are returned (SCUBA 0.1.2, 9c87b78 and 7524b10; JMRTD bug #94).
    /// </summary>
    public override byte[]? GetHistoricalBytes() =>
        GetIso14443Type() == Iso14443Type.B ? null : base.GetHistoricalBytes();

    /// <summary>
    /// The UID (Type A) or PUPI (Type B) of a contactless card, from the PC/SC Part 3 GET DATA pseudo-APDU
    /// <c>FF CA 00 00 00</c>, which the reader answers. Only sent if the ATR has the form of a PC/SC pseudo-ATR for
    /// contactless cards, so a contact card doesn't receive it; sent at most once per session, and not passed to the
    /// APDU listeners (SCUBA 0.1.1, 064fcf5).
    /// </summary>
    /// <returns>the identifier, or <see langword="null"/> if the card isn't contactless or the reader doesn't answer
    /// the command</returns>
    public override byte[]? GetUid() => _getData.GetUid();

    /// <summary>
    /// The ISO/IEC 14443 type of a contactless card: PC/SC Part 3 defines GET DATA <c>FF CA 01 00</c> (the historical
    /// bytes of the ATS) for Type A cards only. So <see cref="Iso14443Type.A"/> if the reader answers both
    /// <c>FF CA 00 00</c> and <c>FF CA 01 00</c>, <see cref="Iso14443Type.B"/> if it answers the first, reports
    /// <c>6A81</c> (function not supported) for the second, and the pseudo-ATR has 8 historical bytes,
    /// <see langword="null"/> otherwise. Readers differ in this: a REINER SCT cyberJack reports <c>6A81</c> for Type A
    /// cards too (SCUBA 0.1.1, 064fcf5; SCUBA 0.1.2, 7524b10).
    /// </summary>
    public override Iso14443Type? GetIso14443Type() => _getData.GetIso14443Type();

    public override bool IsConnectionLost(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is PCSCException pcscException)
            {
                return pcscException.SCardError switch
                {
                    SCardError.RemovedCard => true,
                    SCardError.ResetCard => true,
                    SCardError.NoSmartcard => true,
                    SCardError.UnpoweredCard => true,
                    SCardError.UnresponsiveCard => true,
                    SCardError.ReaderUnavailable => true,
                    SCardError.NoService => true,
                    SCardError.Shutdown => true,
                    // The reader got no answer from the card, and the card may be in any state.
                    SCardError.CommunicationError => true,
                    SCardError.CommunicationDataLost => true,
                    SCardError.InvalidHandle => true,
                    _ => false,
                };
            }
        }
        return false;
    }

    public override void Close() => CloseInternal();

    private void CloseInternal()
    {
        _getData.Reset();
        if (_reader is not null)
        {
            try
            {
                _reader.Disconnect(SCardReaderDisposition.Reset);
            }
            catch (PCSCException)
            {
                // Best-effort: the card or reader may already be gone.
            }
            _reader.Dispose();
            _reader = null;
        }

        if (_context is not null)
        {
            _context.Dispose();
            _context = null;
        }
    }
}

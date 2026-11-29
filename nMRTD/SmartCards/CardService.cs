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

namespace nMRTD.SmartCards;

/// <summary>
/// Port of <c>net.sf.scuba.smartcards.CardService</c> (abstract class, not an interface — confirmed by
/// JMRTD's own <c>FileSystemCardService</c>/<c>AbstractMRTDCardService</c>/<c>PassportService</c>
/// inheritance chain). <see cref="Transmit"/> is the single low-level I/O method; every concrete
/// implementation must call <see cref="NotifyExchangedApdu"/> after each raw transmit so that
/// listeners (e.g. JMRTD's own secure-messaging APDU sender) can observe the raw exchange.
/// </summary>
public abstract class CardService : IDisposable
{
    private readonly List<IApduListener> _apduListeners = new();

    public abstract void Open();

    public abstract bool IsOpen { get; }

    public abstract ResponseApdu Transmit(CommandApdu commandApdu);

    public abstract byte[] GetAtr();

    /// <summary>
    /// Returns the historical bytes of the card: those of the ATR (ISO/IEC 7816-3), or of the ATS (ISO/IEC 14443-4).
    /// They can be interpreted with <see cref="AtrInfo.FromHistoricalBytes"/> (SCUBA 0.1.1, 201d547).
    /// </summary>
    /// <remarks>
    /// The default implementation parses <see cref="GetAtr"/> and returns its historical bytes, or
    /// <see langword="null"/> if it is not a well-formed ATR. Implementations that know better override this, for
    /// instance to return <see langword="null"/> for an ISO/IEC 14443 Type B card, whose pseudo-ATR carries ATQB fields
    /// instead of historical bytes. An implementation that wraps another <see cref="CardService"/> must override this
    /// and delegate to it.
    /// </remarks>
    /// <returns>the historical bytes, possibly empty, or <see langword="null"/> if not available as such</returns>
    /// <exception cref="CardServiceException">if the card operation failed</exception>
    public virtual byte[]? GetHistoricalBytes()
    {
        try
        {
            return Atr.Parse(GetAtr())?.GetHistoricalBytes();
        }
        catch (IOException)
        {
            // Not a well-formed ATR: no historical bytes.
            return null;
        }
    }

    /// <summary>
    /// Returns the identifier the card sent during ISO/IEC 14443-3 anticollision: the UID of a Type A card (4, 7 or 10
    /// bytes) or the PUPI of a Type B card (4 bytes). Many cards, including most eMRTDs, use a random identifier per
    /// session, so it doesn't identify the card (SCUBA 0.1.1, 201d547).
    /// </summary>
    /// <remarks>
    /// The default implementation returns <see langword="null"/>. An implementation that wraps another
    /// <see cref="CardService"/> must override this and delegate to it.
    /// </remarks>
    /// <returns>the UID or PUPI, or <see langword="null"/> if the card isn't contactless or the identifier isn't known</returns>
    /// <exception cref="CardServiceException">if the card operation failed</exception>
    public virtual byte[]? GetUid() => null;

    /// <summary>Returns the ISO/IEC 14443 type of the current activation of the card (SCUBA 0.1.1, 201d547).</summary>
    /// <remarks>
    /// The default implementation returns <see langword="null"/>. An implementation that wraps another
    /// <see cref="CardService"/> must override this and delegate to it.
    /// </remarks>
    /// <returns>the type, or <see langword="null"/> if the card isn't contactless or the type isn't known</returns>
    /// <exception cref="CardServiceException">if the card operation failed</exception>
    public virtual Iso14443Type? GetIso14443Type() => null;

    public abstract bool IsConnectionLost(Exception exception);

    public abstract void Close();

    public virtual void AddApduListener(IApduListener listener)
    {
        ArgumentNullException.ThrowIfNull(listener);
        lock (_apduListeners)
        {
            _apduListeners.Add(listener);
        }
    }

    public virtual void RemoveApduListener(IApduListener listener)
    {
        ArgumentNullException.ThrowIfNull(listener);
        lock (_apduListeners)
        {
            _apduListeners.Remove(listener);
        }
    }

    public virtual IReadOnlyCollection<IApduListener> ApduListeners
    {
        get
        {
            lock (_apduListeners)
            {
                return _apduListeners.ToArray();
            }
        }
    }

    /// <summary>
    /// Notifies listeners about an APDU event. <c>virtual</c> (unlike a plain <c>protected</c> helper)
    /// because <see cref="AbstractMRTDCardService"/>'s concrete subclass (<c>PassportService</c>) overrides
    /// the listener registry itself (delegating to a shared <c>SecureMessagingAPDUSender</c>, see
    /// <c>AddApduListener</c>/<c>RemoveApduListener</c>/<c>ApduListeners</c> above) and needs its override
    /// of this method to notify through that shared registry too, matching Java's own overridable
    /// <c>notifyExchangedAPDU</c> contract.
    /// </summary>
    protected virtual void NotifyExchangedApdu(ApduEvent apduEvent)
    {
        ArgumentNullException.ThrowIfNull(apduEvent);
        IApduListener[] snapshot;
        lock (_apduListeners)
        {
            snapshot = _apduListeners.ToArray();
        }
        foreach (IApduListener listener in snapshot)
        {
            listener.ExchangedApdu(apduEvent);
        }
    }

    public void Dispose()
    {
        Close();
        GC.SuppressFinalize(this);
    }
}

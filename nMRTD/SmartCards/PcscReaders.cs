/*
 * nMRTD - A .Net API for accessing Machine Readable Travel Documents.
 *
 * Copyright (C) Sebastiano Pallaro.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 *
 * Distributed under the terms of GNU LGPL v3.
 * See LICENSE for more information.
 */

using PCSC;
using PCSC.Exceptions;

namespace nMRTD.SmartCards;

/// <summary>What <see cref="PcscReaders.WaitForCard"/> is waiting for.</summary>
public enum ReaderWaitState
{
    /// <summary>No reader is connected (or the reader asked for is not): waiting for one.</summary>
    NoReader,

    /// <summary>At least one reader is connected: waiting for a card on it.</summary>
    WaitingForCard,
}

/// <summary>
/// The PC/SC readers: listing them, and waiting for a document to be placed on one or removed from it. Not part of
/// JMRTD or SCUBA; the same API as nNIS.
/// </summary>
/// <remarks>
/// Waiting uses <c>SCardGetStatusChange</c> with a timeout of <see cref="PollInterval"/>, and lists the readers again
/// after each timeout, so a reader plugged in while waiting is found. Windows stops the smart card service when the
/// last reader is unplugged: that is reported as <see cref="ReaderWaitState.NoReader"/>, like an empty list. Pass the
/// name of the reader returned to <see cref="PcscCardService(string?)"/>.
/// </remarks>
/// <example>
/// <code>
/// string readerName = PcscReaders.WaitForCard(
///     onStateChanged: state => Console.WriteLine(state == ReaderWaitState.NoReader
///         ? "Connect a reader..."
///         : "Place the document on the reader..."));
/// var service = new PassportService(new PcscCardService(readerName), PassportService.NormalMaxTransceiveLength,
///     PassportService.DefaultMaxBlocksize, false, true);
/// // ... read the document, then before reading the next one:
/// PcscReaders.WaitForRemoval(readerName);
/// </code>
/// </example>
public static class PcscReaders
{
    /// <summary>How long one wait for a change lasts before the readers are listed again.</summary>
    public static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(500);

    /// <summary>
    /// The names of the connected readers. Empty if there is none, or if the smart card service is not running.
    /// </summary>
    /// <exception cref="CardServiceException">The PC/SC subsystem failed in another way.</exception>
    public static IReadOnlyList<string> List() => List(ContextFactory.Instance);

    /// <summary><see cref="List()"/> with the given PC/SC context factory (for tests).</summary>
    internal static IReadOnlyList<string> List(IContextFactory contextFactory)
    {
        try
        {
            using ISCardContext context = contextFactory.Establish(SCardScope.System);
            return context.GetReaders() ?? [];
        }
        catch (PCSCException ex) when (IsNoReader(ex.SCardError))
        {
            return [];
        }
        catch (PCSCException ex)
        {
            throw new CardServiceException($"Cannot list the PC/SC readers: {ex.SCardError} ({ex.Message}).", ex);
        }
    }

    /// <summary>
    /// Waits until a document is on a reader and returns the name of that reader. Returns at once if a document is
    /// already there.
    /// </summary>
    /// <param name="readerName">
    /// The reader to watch, or <see langword="null"/> for all: the first reader with a document is returned.
    /// </param>
    /// <param name="onStateChanged">Called when the wait changes from one state to the other, and at the start.</param>
    /// <param name="cancellationToken">Stops the wait with <see cref="OperationCanceledException"/>.</param>
    /// <exception cref="CardServiceException">The smart card service could not be reached.</exception>
    public static string WaitForCard(
        string? readerName = null,
        Action<ReaderWaitState>? onStateChanged = null,
        CancellationToken cancellationToken = default) =>
        WaitForCardMatching(
            readerName is null ? null : name => string.Equals(name, readerName, StringComparison.Ordinal),
            onStateChanged,
            cancellationToken);

    /// <summary>
    /// Waits until a document is on one of the readers chosen by a filter and returns the name of that reader.
    /// Returns at once if a document is already there.
    /// </summary>
    /// <param name="readerFilter">
    /// Chooses the readers to watch by name, or <see langword="null"/> for all. It is applied again each time the
    /// readers are listed, so it also chooses among readers connected while waiting.
    /// </param>
    /// <param name="onStateChanged">Called when the wait changes from one state to the other, and at the start.</param>
    /// <param name="cancellationToken">Stops the wait with <see cref="OperationCanceledException"/>.</param>
    /// <exception cref="CardServiceException">The smart card service could not be reached.</exception>
    public static string WaitForCardMatching(
        Func<string, bool>? readerFilter,
        Action<ReaderWaitState>? onStateChanged = null,
        CancellationToken cancellationToken = default) =>
        WaitForCardMatching(ContextFactory.Instance, readerFilter, onStateChanged, cancellationToken);

    /// <summary><see cref="WaitForCardMatching(Func{string, bool}?, Action{ReaderWaitState}?, CancellationToken)"/>
    /// with the given PC/SC context factory (for tests).</summary>
    internal static string WaitForCardMatching(
        IContextFactory contextFactory,
        Func<string, bool>? readerFilter,
        Action<ReaderWaitState>? onStateChanged,
        CancellationToken cancellationToken)
    {
        ReaderWaitState? reported = null;
        void Report(ReaderWaitState state)
        {
            if (reported != state)
            {
                reported = state;
                onStateChanged?.Invoke(state);
            }
        }

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string[] readers = Watched(contextFactory, readerFilter);
            if (readers.Length == 0)
            {
                Report(ReaderWaitState.NoReader);
                Pause(PollInterval, cancellationToken);
                continue;
            }

            Report(ReaderWaitState.WaitingForCard);
            string? found = WaitForChange(contextFactory, readers, FirstReader(IsCardReady), PollInterval, cancellationToken);
            if (found is not null)
            {
                return found;
            }
        }
    }

    /// <summary>
    /// Waits until the reader has no document on it (or the reader is gone), so that the same document is not read
    /// again.
    /// </summary>
    /// <param name="readerName">The reader to watch.</param>
    /// <param name="cancellationToken">Stops the wait with <see cref="OperationCanceledException"/>.</param>
    /// <exception cref="CardServiceException">The smart card service could not be reached.</exception>
    public static void WaitForRemoval(string readerName, CancellationToken cancellationToken = default) =>
        WaitForRemoval(ContextFactory.Instance, readerName, cancellationToken);

    /// <summary><see cref="WaitForRemoval(string, CancellationToken)"/> with the given PC/SC context factory (for
    /// tests).</summary>
    internal static void WaitForRemoval(IContextFactory contextFactory, string readerName, CancellationToken cancellationToken) =>
        WaitForRemoval(contextFactory, readerName, PollInterval, cancellationToken);

    /// <summary>The same with another poll interval.</summary>
    internal static void WaitForRemoval(
        IContextFactory contextFactory, string readerName, TimeSpan pollInterval, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(readerName);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Watched(contextFactory, name => string.Equals(name, readerName, StringComparison.Ordinal)).Length == 0)
            {
                return;
            }
            if (WaitForChange(contextFactory, [readerName], FirstReader(state => !state.HasFlag(SCRState.Present)), pollInterval, cancellationToken) is not null)
            {
                return;
            }
        }
    }

    /// <summary>The connected readers to watch: all, or those the filter chooses.</summary>
    internal static string[] Watched(IContextFactory contextFactory, Func<string, bool>? readerFilter) =>
        readerFilter is null ? [.. List(contextFactory)] : [.. List(contextFactory).Where(readerFilter)];

    /// <summary>A card is on the reader and answered the reset; not muted, not held exclusively by another program.</summary>
    private static bool IsCardReady(SCRState state) =>
        state.HasFlag(SCRState.Present) && !state.HasFlag(SCRState.Mute) && !state.HasFlag(SCRState.Exclusive);

    /// <summary>Chooses the first reader whose state satisfies the condition.</summary>
    private static Func<SCardReaderState[], string?> FirstReader(Func<SCRState, bool> condition) =>
        states => states.FirstOrDefault(state => condition(state.EventState))?.ReaderName;

    /// <summary>
    /// Looks at the readers now and then waits for one change, at most <paramref name="pollInterval"/>. Returns what
    /// <paramref name="choose"/> finds in their states, or <see langword="null"/> if it finds nothing (timeout, or the
    /// readers changed: the caller lists them again).
    /// </summary>
    internal static T? WaitForChange<T>(
        IContextFactory contextFactory,
        string[] readers,
        Func<SCardReaderState[], T?> choose,
        TimeSpan pollInterval,
        CancellationToken cancellationToken)
        where T : class
    {
        ISCardContext context;
        try
        {
            context = contextFactory.Establish(SCardScope.System);
        }
        catch (PCSCException ex) when (IsNoReader(ex.SCardError))
        {
            Pause(pollInterval, cancellationToken);
            return null;
        }
        catch (PCSCException ex)
        {
            throw new CardServiceException($"Cannot reach the smart card service: {ex.SCardError} ({ex.Message}).", ex);
        }

        SCardReaderState[] states = readers
            .Select(name => new SCardReaderState { ReaderName = name, CurrentState = SCRState.Unaware })
            .ToArray();
        try
        {
            // Cancellation interrupts the blocking call through SCardCancel.
            using CancellationTokenRegistration registration = cancellationToken.Register(() =>
            {
                try
                {
                    context.Cancel();
                }
                catch (PCSCException)
                {
                    // The context may be closing.
                }
            });

            // With the current state "unaware" the call returns at once, with the state of each reader.
            SCardError rc = context.GetStatusChange(IntPtr.Zero, states);
            for (int pass = 0; pass < 2; pass++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (rc == SCardError.Timeout)
                {
                    return null;
                }
                if (rc != SCardError.Success)
                {
                    // Cancelled, a reader gone, the service stopping: the caller lists the readers again, after a
                    // pause so that an error that persists doesn't become a busy loop.
                    Pause(pollInterval, cancellationToken);
                    return null;
                }

                if (choose(states) is T chosen)
                {
                    return chosen;
                }

                if (pass == 0)
                {
                    // Nothing yet: wait for a change from the state just read. Its high word counts the events of the
                    // reader: without it the state would look changed, and the call would return at once.
                    foreach (SCardReaderState state in states)
                    {
                        state.CurrentStateValue = new IntPtr(state.EventStateValue.ToInt64() & ~(long)SCRState.Changed);
                    }
                    rc = context.GetStatusChange((IntPtr)(int)pollInterval.TotalMilliseconds, states);
                }
            }
            return null;
        }
        finally
        {
            foreach (SCardReaderState state in states)
            {
                state.Dispose();
            }
            context.Dispose();
        }
    }

    /// <summary>Waits the interval, or less if the wait is cancelled.</summary>
    internal static void Pause(TimeSpan interval, CancellationToken cancellationToken)
    {
        if (cancellationToken.WaitHandle.WaitOne(interval))
        {
            cancellationToken.ThrowIfCancellationRequested();
        }
    }

    internal static bool IsNoReader(SCardError error) =>
        error is SCardError.NoService or SCardError.ServiceStopped or SCardError.NoReadersAvailable
            or SCardError.UnknownReader or SCardError.ReaderUnavailable;
}

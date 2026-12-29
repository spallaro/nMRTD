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

using nMRTD.SmartCards;

namespace nMRTD;

/// <summary>
/// Reads documents through a PC/SC reader: it waits for a document, connects to it so that no other program can
/// interfere, and says what it is doing. Not part of JMRTD or SCUBA. <see cref="PcscReaders"/>,
/// <see cref="PcscCardService"/> and <see cref="PassportService"/> do the same work one step at a time.
/// </summary>
/// <remarks>
/// <para>
/// Connecting is tried again until it succeeds, because another program can take the document first (on Windows, the
/// Certificate Propagation service or a smart card middleware). A document taken away meanwhile is waited for again.
/// Nothing after that is tried again: not PACE or BAC, since some chips answer more and more slowly after wrong keys.
/// </para>
/// <para>
/// The calls block, and the events are raised on the calling thread. The cancellation works while waiting and between
/// two blocks of a file; a command already sent to the document, or a connection being opened, can't be interrupted.
/// </para>
/// </remarks>
/// <example>
/// <code>
/// var reader = new PcscDocumentReader(new PcscDocumentReaderOptions { AccessTimeout = TimeSpan.FromSeconds(30) });
/// reader.StateChanged += status => Console.WriteLine(status.State);
/// reader.Progress += progress => Console.WriteLine($"{progress.CurrentBytes} / {progress.TotalBytes}");
///
/// var files = reader.Read(session =>
/// {
///     // PACE or BAC on session.Service, and then:
///     return session.ReadFiles(PassportService.EF_DG1, PassportService.EF_DG2, PassportService.EF_SOD);
/// });
/// reader.WaitForRemoval();
/// </code>
/// </example>
public sealed class PcscDocumentReader
{
    private readonly PcscDocumentReaderOptions _options;
    private readonly IContextFactory _contextFactory;
    private DocumentReaderState? _state;

    /// <summary>Creates a reader.</summary>
    /// <param name="options">how to look for the document and read it, or <see langword="null"/> for the defaults. Later
    /// changes to the object have no effect</param>
    /// <exception cref="ArgumentException">if an option is out of range</exception>
    public PcscDocumentReader(PcscDocumentReaderOptions? options = null)
        : this(options, ContextFactory.Instance)
    {
    }

    /// <summary>The same with the given PC/SC context factory (for tests).</summary>
    internal PcscDocumentReader(PcscDocumentReaderOptions? options, IContextFactory contextFactory)
    {
        _options = (options ?? new PcscDocumentReaderOptions()).CheckedCopy();
        _contextFactory = contextFactory;
    }

    /// <summary>Raised when the state changes. An exception of the handler stops the reading.</summary>
    public event Action<DocumentReaderStatus>? StateChanged;

    /// <summary>Raised after each block of a file. An exception of the handler stops the reading.</summary>
    public event Action<DocumentReadProgress>? Progress;

    /// <summary>The reader with the last document, or <see langword="null"/> if none was found yet.</summary>
    public string? ReaderName { get; private set; }

    /// <summary>Waits for a document, connects to it, reads it and releases it.</summary>
    /// <param name="read">reads the document; what it throws ends the reading and reaches the caller</param>
    /// <param name="cancellationToken">stops the wait or the reading with <see cref="OperationCanceledException"/></param>
    /// <exception cref="CardServiceException">PC/SC failed, or there is no document and
    /// <see cref="PcscDocumentReaderOptions.WaitForDocument"/> is <see langword="false"/></exception>
    /// <exception cref="TimeoutException">a time limit of the options expired</exception>
    /// <exception cref="OperationCanceledException">the reading was cancelled</exception>
    public void Read(Action<PcscDocumentSession> read, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(read);
        Read<object?>(session =>
        {
            read(session);
            return null;
        }, cancellationToken);
    }

    /// <summary>Waits for a document, connects to it, reads it and releases it.</summary>
    /// <param name="read">reads the document; what it throws ends the reading and reaches the caller</param>
    /// <param name="cancellationToken">stops the wait or the reading with <see cref="OperationCanceledException"/></param>
    /// <returns>what <paramref name="read"/> returns</returns>
    /// <exception cref="CardServiceException">PC/SC failed, or there is no document and
    /// <see cref="PcscDocumentReaderOptions.WaitForDocument"/> is <see langword="false"/></exception>
    /// <exception cref="TimeoutException">a time limit of the options expired</exception>
    /// <exception cref="OperationCanceledException">the reading was cancelled</exception>
    public T Read<T>(Func<PcscDocumentSession, T> read, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(read);
        _state = null;
        string? readerName = null;
        CardService? card = null;
        T result;
        try
        {
            try
            {
                var connector = new PcscDocumentConnector(_contextFactory, _options, state => Report(state, null));
                (card, readerName) = connector.Connect(cancellationToken);
                ReaderName = readerName;
                var service = new PassportService(
                    card,
                    _options.MaxTransceiveLengthForPaceProtocol,
                    _options.MaxTransceiveLengthForSecureMessaging,
                    _options.MaxBlockSize,
                    _options.IsSfiEnabled,
                    _options.ShouldCheckMac);
                card = service;
                service.Open();
                Report(DocumentReaderState.DocumentDetected, readerName);
                result = read(new PcscDocumentSession(service, readerName, _options, progress =>
                {
                    Report(DocumentReaderState.Reading, readerName);
                    if (progress is not null)
                    {
                        Progress?.Invoke(progress);
                    }
                }, cancellationToken));
            }
            finally
            {
                // Before the last state, so that the handler finds the document released.
                card?.Close();
            }
        }
        catch (Exception e)
        {
            _state = DocumentReaderState.Failed;
            StateChanged?.Invoke(new DocumentReaderStatus(
                DocumentReaderState.Failed, readerName, e, card?.IsConnectionLost(e) ?? false));
            throw;
        }
        Report(DocumentReaderState.Completed, readerName);
        return result;
    }

    /// <summary>
    /// Waits until the last document read is taken off the reader (or the reader is gone), so that it is not read again.
    /// Returns at once if no document was found yet.
    /// </summary>
    /// <param name="cancellationToken">stops the wait with <see cref="OperationCanceledException"/></param>
    /// <exception cref="CardServiceException">the smart card service could not be reached</exception>
    public void WaitForRemoval(CancellationToken cancellationToken = default)
    {
        if (ReaderName is not null)
        {
            PcscReaders.WaitForRemoval(_contextFactory, ReaderName, _options.PollInterval, cancellationToken);
        }
    }

    private void Report(DocumentReaderState state, string? readerName)
    {
        if (_state != state)
        {
            _state = state;
            StateChanged?.Invoke(new DocumentReaderStatus(state, readerName));
        }
    }
}

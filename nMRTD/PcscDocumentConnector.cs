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

using System.Diagnostics;

using PCSC;
using PCSC.Exceptions;

using nMRTD.SmartCards;

namespace nMRTD;

/// <summary>The part of <see cref="PcscDocumentReader"/> that finds a document and connects to it.</summary>
/// <param name="contextFactory">the PC/SC context factory</param>
/// <param name="options">the checked options</param>
/// <param name="report">called with the state of the wait, also when it has not changed</param>
internal sealed class PcscDocumentConnector(
    IContextFactory contextFactory, PcscDocumentReaderOptions options, Action<DocumentReaderState> report)
{
    /// <summary>How long the current wait has lasted: for a document, or for another program to release it.</summary>
    private readonly Stopwatch _wait = new();

    private bool _isInUse;

    /// <summary>Waits for a document, as the options say, and connects to it.</summary>
    /// <returns>the open card service, and the name of its reader</returns>
    /// <exception cref="CardServiceException">PC/SC failed, or there is no document and the options say not to wait</exception>
    /// <exception cref="TimeoutException">a time limit of the options expired</exception>
    /// <exception cref="OperationCanceledException">the wait was cancelled</exception>
    public (CardService Service, string ReaderName) Connect(CancellationToken cancellationToken)
    {
        _wait.Restart();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            CardServiceException? failure = null;
            DocumentReaderState? state = null;
            foreach (string readerName in FindDocuments(cancellationToken))
            {
                try
                {
                    return (Open(readerName), readerName);
                }
                catch (CardServiceException e) when (StateAfter(e) is not null)
                {
                    // With several documents, one in use counts more than one that does not answer.
                    if (state != DocumentReaderState.InUse)
                    {
                        state = StateAfter(e);
                        failure = e;
                    }
                }
            }

            if (state is DocumentReaderState reached)
            {
                Report(reached, failure);
                PcscReaders.Pause(Limit(options.AccessRetryInterval), cancellationToken);
            }
        }
    }

    private CardService Open(string readerName)
    {
        CardService service = new PcscCardService(readerName, options.ExclusiveAccess, contextFactory);
        service = options.CardServiceWrapper?.Invoke(service) ?? service;
        try
        {
            service.Open();
            return service;
        }
        catch
        {
            service.Dispose();
            throw;
        }
    }

    /// <summary>The readers with a document that answers. Empty after a wait for one, if there was none.</summary>
    private string[] FindDocuments(CancellationToken cancellationToken)
    {
        string[] readers = PcscReaders.Watched(contextFactory, options.IsWatched);
        if (readers.Length == 0)
        {
            Report(DocumentReaderState.NoReader, null);
            PcscReaders.Pause(Limit(options.PollInterval), cancellationToken);
            return [];
        }

        // Without a limit yet: a document already there is found also with a time limit of zero.
        TimeSpan interval = options.PollInterval;
        if (options.DocumentTimeout - _wait.Elapsed is TimeSpan left && left < interval)
        {
            interval = left > MinimumWait ? left : MinimumWait;
        }
        return PcscReaders.WaitForChange(contextFactory, readers, Choose, interval, cancellationToken) ?? [];
    }

    private string[]? Choose(SCardReaderState[] states)
    {
        SCardReaderState[] present = [.. states.Where(state => state.EventState.HasFlag(SCRState.Present))];
        // One that another program holds is chosen too: connecting to it says that it is in use.
        string[] answering = [.. present.Where(state => !state.EventState.HasFlag(SCRState.Mute)).Select(state => state.ReaderName)];
        if (answering.Length > 0)
        {
            return answering;
        }
        Report(present.Length > 0 ? DocumentReaderState.NotResponding : DocumentReaderState.WaitingForDocument, null);
        return null;
    }

    /// <summary>Reports the state, unless the wait ends here.</summary>
    private void Report(DocumentReaderState state, CardServiceException? failure)
    {
        bool isInUse = state == DocumentReaderState.InUse;
        if (isInUse != _isInUse)
        {
            _isInUse = isInUse;
            _wait.Restart();
        }
        report(state);

        if (!isInUse && !options.WaitForDocument)
        {
            throw new CardServiceException(state switch
            {
                DocumentReaderState.NoReader => "There is no PC/SC reader, or not the one asked for.",
                DocumentReaderState.NotResponding => "The document on the reader does not answer.",
                _ => "There is no document on the reader.",
            }, failure!);
        }
        TimeSpan? timeout = isInUse ? options.AccessTimeout : options.DocumentTimeout;
        if (_wait.Elapsed >= timeout)
        {
            throw new TimeoutException(isInUse
                ? "Another program did not release the document in time."
                : "No document that answers was placed on a reader in time.", failure);
        }
    }

    private static readonly TimeSpan MinimumWait = TimeSpan.FromMilliseconds(1);

    /// <summary>The interval, or what is left of the time limit if it is less.</summary>
    private TimeSpan Limit(TimeSpan interval)
    {
        TimeSpan? left = (_isInUse ? options.AccessTimeout : options.DocumentTimeout) - _wait.Elapsed;
        if (left is null || left > interval)
        {
            return interval;
        }
        return left > MinimumWait ? left.Value : MinimumWait;
    }

    /// <summary>What a failed connection says about the document, or <see langword="null"/> if waiting does not help.</summary>
    private static DocumentReaderState? StateAfter(CardServiceException exception)
    {
        if (exception.InnerException is not PCSCException { SCardError: SCardError error })
        {
            return null;
        }
        if (PcscReaders.IsNoReader(error))
        {
            return DocumentReaderState.NoReader;
        }
        return error switch
        {
            SCardError.SharingViolation => DocumentReaderState.InUse,
            SCardError.NoSmartcard or SCardError.RemovedCard => DocumentReaderState.WaitingForDocument,
            SCardError.UnresponsiveCard or SCardError.UnpoweredCard or SCardError.ResetCard
                or SCardError.CommunicationError or SCardError.CommunicationDataLost => DocumentReaderState.NotResponding,
            _ => null,
        };
    }
}

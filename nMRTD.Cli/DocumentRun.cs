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

using nMRTD.Logging;
using nMRTD.SmartCards;
using nMRTD.Verification;

namespace nMRTD.Cli;

/// <summary>Waits for a document, reads it with <see cref="DocumentReader"/> and gives each failure its exit code.</summary>
/// <param name="options">the command-line options</param>
/// <param name="readerName">the PC/SC reader to use, or <c>null</c> for the first one with a document</param>
/// <param name="trustStore">the trusted CSCA certificates, with <c>--csca</c></param>
/// <param name="log">the progress, for <c>--verbose</c></param>
/// <param name="messages">what the user has to do: stderr, as stdout carries the result alone</param>
public sealed class DocumentRun(CliOptions options, string? readerName, CscaTrustStore? trustStore, TextWriter log, TextWriter messages)
{
    private ReadReport _report = new();
    private DocumentReaderState? _state;

    /// <summary>Creates the reader; the tests put a simulated one here.</summary>
    public Func<PcscDocumentReaderOptions, PcscDocumentReader> CreateReader { get; init; } = options => new PcscDocumentReader(options);

    /// <summary>Takes the log events of the library, with <c>--verbose</c>.</summary>
    public Action<LogEvent>? Trace { get; init; }

    /// <summary>Called when the wait is over, and cannot be stopped any more.</summary>
    public Action? DocumentDetected { get; init; }

    /// <summary>Reads the document.</summary>
    /// <param name="cancellationToken">stops the wait</param>
    /// <returns>the result, with the reason if the reading stopped</returns>
    public ReadReport Run(CancellationToken cancellationToken)
    {
        _report.Environment.Reader = readerName;
        PcscDocumentReader documentReader = CreateReader(new PcscDocumentReaderOptions
        {
            ReaderName = readerName,
            WaitForDocument = options.Wait,
            ExclusiveAccess = !options.Shared,
            CardServiceWrapper = service => new WaitNoticeCardService(service, messages, WaitNoticeCardService.DefaultDelay),
        });
        documentReader.StateChanged += OnStateChanged;
        if (options.Verbose)
        {
            documentReader.Progress += WriteProgress;
        }

        try
        {
            documentReader.Read(ReadDocument, cancellationToken);
        }
        catch (Exception e)
        {
            (_report.FailureExitCode, _report.Error) = Describe(e);
        }
        return _report;
    }

    private void ReadDocument(PcscDocumentSession session)
    {
        if (Trace != null)
        {
            session.Service.AddLogListener(new DelegateLogListener(Trace));
        }
        var reader = new DocumentReader(session.Service, log) { TrustStore = trustStore, FileReader = session.ReadFile };
        _report = reader.Report;
        _report.Environment.Reader = session.ReaderName;
        reader.Read(options.Credentials, options.AccessMode, options.SkipPassiveAuthentication);
    }

    /// <summary>The exit code and the message of what stopped the run.</summary>
    private (int ExitCode, string Error) Describe(Exception exception) => exception switch
    {
        OperationCanceledException => (ExitCodes.WaitCancelled, "The wait for the document was stopped."),
        ReadFailure e => (e.ExitCode, e.Message),
        CardServiceException when _state == DocumentReaderState.NoReader => (ExitCodes.ReaderNotFound, exception.Message),
        CardServiceException when _state is not (DocumentReaderState.DocumentDetected or DocumentReaderState.Reading)
            => (ExitCodes.CardNotConnected, $"The card could not be connected (is it on the reader?): {exception.Message}"),
        CardServiceException => (ExitCodes.CommunicationError, $"Card communication error: {exception.Message}"),
        _ => (ExitCodes.UnexpectedError, $"Unexpected error: {exception.GetType().Name}: {exception.Message}"),
    };

    private void OnStateChanged(DocumentReaderStatus status)
    {
        switch (status.State)
        {
            case DocumentReaderState.NoReader when options.Wait:
                messages.WriteLine(options.Reader is null
                    ? "Waiting for a PC/SC reader to be connected... (Ctrl+C to stop)"
                    : $"Waiting for the reader \"{options.Reader}\" to be connected... (Ctrl+C to stop)");
                break;
            case DocumentReaderState.WaitingForDocument when options.Wait:
                messages.WriteLine("Place the document on the reader... (Ctrl+C to stop)");
                break;
            case DocumentReaderState.NotResponding when options.Wait:
                messages.WriteLine("The document does not answer: move it, or take it off and put it back... (Ctrl+C to stop)");
                break;
            case DocumentReaderState.InUse:
                messages.WriteLine(
                    "Another program is using the document. Trying again until it is free... (Ctrl+C to stop; --shared to share it)");
                break;
            case DocumentReaderState.DocumentDetected:
                DocumentDetected?.Invoke();
                log.WriteLine($"Connected to the document on {status.ReaderName}{(options.Shared ? " (shared)" : "")}.");
                break;
        }
        if (status.State != DocumentReaderState.Failed)
        {
            _state = status.State;
        }
    }

    /// <summary>The progress of the longer files, at each quarter.</summary>
    private void WriteProgress(DocumentReadProgress progress)
    {
        const int Quarters = 4;
        long before = Math.Max(0, progress.FileBytes - PassportService.DefaultMaxBlocksize) * Quarters / progress.FileLength;
        if (progress.FileLength > 10 * PassportService.DefaultMaxBlocksize && progress.FileBytes * Quarters / progress.FileLength > before)
        {
            log.WriteLine($"  File {progress.Fid:X4}: {progress.FileBytes} of {progress.FileLength} bytes.");
        }
    }
}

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

// nMRTD.Cli: reads and checks an electronic travel document through a PC/SC reader with the nMRTD library.
// Not a port of any JMRTD Java source. See CLI.md for the documentation.

using System.Globalization;

using nMRTD;
using nMRTD.Cli;
using nMRTD.Logging;
using nMRTD.SmartCards;
using nMRTD.Verification;

return Run(args);

static int Run(string[] args)
{
    (CliOptions? options, CliOptions.Problem? problem) = CliOptions.Parse(args);
    if (problem != null)
    {
        Console.Error.WriteLine($"Error: {problem.Message}");
        Console.Error.WriteLine("Use --help for the options.");
        return problem.ExitCode;
    }
    if (options!.Help)
    {
        PrintUsage();
        return ExitCodes.Success;
    }
    if (options.ListReaders)
    {
        return PrintReaderList();
    }

    // The progress and the APDU trace go to stderr, and only with --verbose: stdout carries the result alone.
    TextWriter log = options.Verbose ? new SafeTextWriter(Console.Error) : TextWriter.Null;

    CscaTrustStore? trustStore = null;
    if (options.CscaPath != null)
    {
        try
        {
            trustStore = CscaTrustStore.Load(options.CscaPath);
        }
        catch (FileNotFoundException e)
        {
            return Fail(options, ExitCodes.CscaNotLoaded, e.Message);
        }
        foreach (string warning in trustStore.Warnings)
        {
            log.WriteLine($"Skipped CSCA file {warning}");
        }
        if (trustStore.Certificates.Count == 0)
        {
            return Fail(options, ExitCodes.CscaNotLoaded, $"No CSCA certificate could be read from {options.CscaPath}.");
        }
        log.WriteLine($"Loaded {trustStore.Certificates.Count} trusted CSCA certificate(s) and {trustStore.Crls.Count} certificate revocation list(s) from {options.CscaPath}.");
    }

    string? readerName = options.Reader;
    if (!options.Wait)
    {
        // Find the reader first, to tell "no reader" from "no card".
        string[] readers;
        try
        {
            readers = PcscCardService.GetReaderNames();
        }
        catch (CardServiceException e)
        {
            return Fail(options, ExitCodes.ReaderNotFound, $"PC/SC readers could not be listed: {e.Message}");
        }
        if (readers.Length == 0)
        {
            return Fail(options, ExitCodes.ReaderNotFound, "No PC/SC reader found.");
        }
        if (options.Reader != null && !readers.Contains(options.Reader))
        {
            return Fail(options, ExitCodes.ReaderNotFound, $"Reader \"{options.Reader}\" not found (see --list-readers).");
        }
        readerName ??= readers[0];
    }

    var report = new ReadReport();
    report.Environment.Reader = readerName;
    DocumentReaderState? state = null;
    var documentReader = new PcscDocumentReader(new PcscDocumentReaderOptions
    {
        ReaderName = readerName,
        WaitForDocument = options.Wait,
        ExclusiveAccess = !options.Shared,
        CardServiceWrapper = service => new WaitNoticeCardService(service, Console.Error, WaitNoticeCardService.DefaultDelay),
    });

    using var cancellation = new CancellationTokenSource();
    ConsoleCancelEventHandler onCancel = (_, e) =>
    {
        // Let the wait end cleanly instead of killing the process in the middle of a PC/SC call; the second time, if the
        // reader does not come back from the call, end the process.
        e.Cancel = !cancellation.IsCancellationRequested;
        cancellation.Cancel();
    };
    documentReader.StateChanged += status =>
    {
        // The messages go to stderr, as stdout carries the result alone.
        switch (status.State)
        {
            case DocumentReaderState.NoReader when options.Wait:
                Console.Error.WriteLine(options.Reader is null
                    ? "Waiting for a PC/SC reader to be connected... (Ctrl+C to stop)"
                    : $"Waiting for the reader \"{options.Reader}\" to be connected... (Ctrl+C to stop)");
                break;
            case DocumentReaderState.WaitingForDocument when options.Wait:
                Console.Error.WriteLine("Place the document on the reader... (Ctrl+C to stop)");
                break;
            case DocumentReaderState.NotResponding when options.Wait:
                Console.Error.WriteLine("The document does not answer: move it, or take it off and put it back... (Ctrl+C to stop)");
                break;
            case DocumentReaderState.InUse:
                Console.Error.WriteLine(
                    "Another program is using the document. Trying again until it is free... (Ctrl+C to stop; --shared to share it)");
                break;
            case DocumentReaderState.DocumentDetected:
                // From here on Ctrl+C ends the tool, as usual.
                Console.CancelKeyPress -= onCancel;
                log.WriteLine($"Connected to the document on {status.ReaderName}{(options.Shared ? " (shared)" : "")}.");
                break;
        }
        if (status.State != DocumentReaderState.Failed)
        {
            state = status.State;
        }
    };
    if (options.Verbose)
    {
        documentReader.Progress += WriteProgress;
    }

    Console.CancelKeyPress += onCancel;
    try
    {
        documentReader.Read(session =>
        {
            if (options.Verbose)
            {
                session.Service.AddLogListener(new DelegateLogListener(WriteLogEvent));
            }
            var reader = new DocumentReader(session.Service, log) { TrustStore = trustStore, FileReader = session.ReadFile };
            report = reader.Report;
            report.Environment.Reader = session.ReaderName;
            reader.Read(options.Credentials, options.AccessMode, options.SkipPassiveAuthentication);
        }, cancellation.Token);
    }
    catch (OperationCanceledException)
    {
        report.FailureExitCode = ExitCodes.WaitCancelled;
        report.Error = "The wait for the document was stopped.";
    }
    catch (ReadFailure e)
    {
        report.FailureExitCode = e.ExitCode;
        report.Error = e.Message;
    }
    catch (CardServiceException e) when (state == DocumentReaderState.NoReader)
    {
        report.FailureExitCode = ExitCodes.ReaderNotFound;
        report.Error = e.Message;
    }
    catch (CardServiceException e) when (state is not (DocumentReaderState.DocumentDetected or DocumentReaderState.Reading))
    {
        report.FailureExitCode = ExitCodes.CardNotConnected;
        report.Error = $"The card could not be connected (is it on the reader?): {e.Message}";
    }
    catch (CardServiceException e)
    {
        report.FailureExitCode = ExitCodes.CommunicationError;
        report.Error = $"Card communication error: {e.Message}";
    }
    catch (Exception e)
    {
        report.FailureExitCode = ExitCodes.UnexpectedError;
        report.Error = $"Unexpected error: {e.GetType().Name}: {e.Message}";
    }
    finally
    {
        Console.CancelKeyPress -= onCancel;
    }

    WriteReport(report, options);
    return report.ExitCode();
}

/// <summary>The progress of the longer files, at each quarter, for --verbose.</summary>
static void WriteProgress(DocumentReadProgress progress)
{
    const int Quarters = 4;
    long before = Math.Max(0, progress.FileBytes - PassportService.DefaultMaxBlocksize) * Quarters / progress.FileLength;
    if (progress.FileLength > 10 * PassportService.DefaultMaxBlocksize && progress.FileBytes * Quarters / progress.FileLength > before)
    {
        Console.Error.WriteLine($"  File {progress.Fid:X4}: {progress.FileBytes} of {progress.FileLength} bytes.");
    }
}

/// <summary>A problem before the card is read: the report in the chosen format on stdout, with the message in its
/// error field (also on stderr with --verbose).</summary>
static int Fail(CliOptions options, int exitCode, string message)
{
    if (options.Verbose)
    {
        Console.Error.WriteLine($"Error: {message}");
    }
    var report = new ReadReport { FailureExitCode = exitCode, Error = message };
    WriteReport(report, options);
    return exitCode;
}

static void WriteReport(ReadReport report, CliOptions options)
{
    using Stream stdout = Console.OpenStandardOutput();
    ReportOutput.Write(report, options.Output, options.Format, stdout);
}

static int PrintReaderList()
{
    string[] readers;
    try
    {
        readers = PcscCardService.GetReaderNames();
    }
    catch (CardServiceException e)
    {
        Console.Error.WriteLine($"Error: PC/SC readers could not be listed: {e.Message}");
        return ExitCodes.ReaderNotFound;
    }

    if (readers.Length == 0)
    {
        Console.Error.WriteLine("Error: No PC/SC reader found.");
        return ExitCodes.ReaderNotFound;
    }

    foreach (string reader in readers)
    {
        Console.WriteLine(reader);
    }
    return ExitCodes.Success;
}

static void PrintUsage()
{
    Console.WriteLine("""
        nMRTD.Cli -- reads and checks an electronic travel document through a PC/SC reader.

        Usage:
          nMRTD.Cli --can <CAN> [options]
          nMRTD.Cli --doc <number> --dob <yyMMdd> --doe <yyMMdd> [options]
          nMRTD.Cli --list-readers

        Access:
          --can <CAN>                    Card Access Number (PACE only)
          --doc <number>                 Document number, without check digit (MRZ access key)
          --dob <yyMMdd>                 Date of birth (MRZ access key)
          --doe <yyMMdd>                 Date of expiry (MRZ access key)
          --pace                         Use PACE only (default: PACE, or BAC if the document has no PACE)
          --bac                          Use BAC only (needs the MRZ access key)
          --reader <name>                PC/SC reader to use (default: the first one with a document;
                                         with --no-wait, the first one found)
          --no-wait                      Fail if there is no reader or no document on it (default: wait
                                         for them; Ctrl+C stops the wait)
          --shared                       Let other programs use the document during the reading (default:
                                         keep them away, waiting until the document is free)
          --list-readers                 List the PC/SC readers and exit

        Checks:
          --csca <path>                  Trusted CSCA certificates (.cer/.crt/.der/.pem, ICAO master list .ml,
                                         or a folder of them, with the CSCAs' revocation lists .crl): check
                                         the Document Signer certificate and its revocation
          --skip-passive-authentication  Do not check the data group hashes and the EF.SOD signature

        Output (stdout):
          --output-json                  JSON (default: human readable text)
          --output-xml                   XML
          --include-information          Add the parsed data group information (images in Base64)
          --include-raw                  Add each data group's bytes in Base64
          --share                        Leave out everything that identifies the holder or the document,
                                         to share the result
          --verbose                      Print the progress and the APDU exchanges to stderr
          -h, --help                     Show this help

        Exit codes: 0 read and every check passed; negative for each problem:
          -1 invalid arguments, -2 missing access key, -3 CSCA certificates not loaded,
          -10 reader not found, -11 card not connected, -12 wait stopped,
          -20 PACE not available, -21 PACE failed, -22 BAC failed,
          -30 communication error, -31 unexpected error,
          -40 data group hash mismatch, -41 invalid EF.SOD signature, -42 Document Signer not trusted,
          -46 Document Signer revoked (CRL in the --csca path),
          -43 Chip Authentication failed, -44 Active Authentication failed,
          -45 Chip/Active Authentication with a key not covered by EF.SOD.
        When several checks fail, the code is the first in this list. See CLI.md.
        """);
}

/// <summary>Short human-readable status line to print next to the raw status word hex in
/// <see cref="WriteLogEvent"/>. Covers a handful of well-known ISO 7816-4 / ICAO 9303 status words plus a
/// couple of range-based guesses (<c>61xx</c>/<c>63xx</c>); not exhaustive -- falls back to a generic
/// "Error" for anything else, or the empty string if <paramref name="sw"/> could not be parsed at all.</summary>
static string DescribeStatusWord(int sw) => sw switch
{
    0x9000 => "OK",
    0x6700 => "Wrong length",
    0x6982 => "Security status not satisfied",
    0x6985 => "Conditions of use not satisfied",
    0x6986 => "Command not allowed",
    0x6988 => "SM data objects incorrect",
    0x6A80 => "Incorrect parameters in data field",
    0x6A82 => "File not found",
    0x6A88 => "Referenced data not found",
    0x6D00 => "Instruction not supported",
    0x6E00 => "Class not supported",
    0x6F00 => "Unknown error",
    -1 => "",
    _ when (sw & 0xFF00) == 0x6100 => "More data available",
    _ when (sw & 0xFF00) == 0x6300 => "Verification failed",
    _ => "Error",
};

/// <summary>Extracts the 4 hex digits following <c>"SW="</c> in an APDU response trace message (see
/// <c>SecureMessagingAPDUSender.LogApduExchange</c>), or <c>-1</c> if not found/parseable.</summary>
static int ExtractStatusWord(string message)
{
    int index = message.IndexOf("SW=", StringComparison.Ordinal);
    if (index < 0 || index + 7 > message.Length)
    {
        return -1;
    }

    return int.TryParse(message.AsSpan(index + 3, 4), System.Globalization.NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int sw) ? sw : -1;
}

/// <summary>
/// Prints a <see cref="LogEvent"/> raised by the library (via <c>PassportService.AddLogListener</c>) to
/// stderr in real time, color-coded and formatted so a request is visually distinct from its response, and
/// both are visually distinct from a plain protocol-step message or an error. Used only when
/// <c>--verbose</c> is given -- see <see cref="Run"/>. The two APDU cases rely on the fixed
/// <c>"--&gt; "</c>/<c>"&lt;-- "</c> markers that <c>SecureMessagingAPDUSender.LogApduExchange</c>
/// documents as part of its message format specifically so a listener like this one can tell them apart.
/// </summary>
static void WriteLogEvent(LogEvent logEvent)
{
    using var error = new SafeTextWriter(Console.Error);
    ConsoleColor previousColor = Console.ForegroundColor;
    string time = logEvent.Timestamp.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
    try
    {
        if (logEvent.Category == "APDU" && logEvent.Message.StartsWith("--> ", StringComparison.Ordinal))
        {
            Console.ForegroundColor = ConsoleColor.DarkCyan;
            error.WriteLine($"  {time}  -> {logEvent.Message[4..]}");
            return;
        }

        if (logEvent.Category == "APDU" && logEvent.Message.StartsWith("<-- ", StringComparison.Ordinal))
        {
            int sw = ExtractStatusWord(logEvent.Message);
            Console.ForegroundColor = sw == 0x9000 ? ConsoleColor.Green
                : (sw & 0xFF00) is 0x6100 or 0x6300 ? ConsoleColor.Yellow
                : ConsoleColor.Red;
            string description = DescribeStatusWord(sw);
            string suffix = description.Length == 0 ? string.Empty : $"  ({description})";
            error.WriteLine($"  {time}  <- {logEvent.Message[4..]}{suffix}");
            return;
        }

        switch (logEvent.Level)
        {
            case LogLevel.Error:
                Console.ForegroundColor = ConsoleColor.Red;
                error.WriteLine($"  {time}  [{logEvent.Category}] ERROR: {logEvent.Message}");
                for (Exception? e = logEvent.Exception; e != null; e = e.InnerException)
                {
                    error.WriteLine($"  {time}      {(e == logEvent.Exception ? "->" : "caused by")} {e.GetType().Name}: {e.Message}");
                }
                break;
            case LogLevel.Warning:
                Console.ForegroundColor = ConsoleColor.Yellow;
                error.WriteLine($"  {time}  [{logEvent.Category}] WARN: {logEvent.Message}");
                break;
            case LogLevel.Information:
                Console.ForegroundColor = ConsoleColor.White;
                error.WriteLine($"  {time}  [{logEvent.Category}] {logEvent.Message}");
                break;
            case LogLevel.Debug:
            default:
                Console.ForegroundColor = ConsoleColor.DarkGray;
                error.WriteLine($"  {time}  [{logEvent.Category}] {logEvent.Message}");
                break;
        }
    }
    finally
    {
        Console.ForegroundColor = previousColor;
    }
}


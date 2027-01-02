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

using nMRTD;
using nMRTD.Cli;
using nMRTD.SmartCards;
using nMRTD.Verification;

return Run(args);

static int Run(string[] args)
{
    (CliOptions? options, CliOptions.Problem? problem) = CliOptions.Parse(args);
    if (problem != null)
    {
        return PrintProblem(problem);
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

    if (options.AskAccessKey(AccessKeyPrompt.OnConsole()) is { } accessKeyProblem)
    {
        return PrintProblem(accessKeyProblem);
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

    using var cancellation = new CancellationTokenSource();
    ConsoleCancelEventHandler onCancel = (_, e) =>
    {
        // Let the wait end cleanly instead of killing the process in the middle of a PC/SC call; the second time, if the
        // reader does not come back from the call, end the process.
        e.Cancel = !cancellation.IsCancellationRequested;
        cancellation.Cancel();
    };
    var run = new DocumentRun(options, readerName, trustStore, log, Console.Error)
    {
        Trace = options.Verbose ? new LogEventWriter(Console.Error).Write : null,
        // From there on Ctrl+C ends the tool, as usual.
        DocumentDetected = () => Console.CancelKeyPress -= onCancel,
    };

    Console.CancelKeyPress += onCancel;
    ReadReport report = run.Run(cancellation.Token);
    Console.CancelKeyPress -= onCancel;

    WriteReport(report, options);
    return report.ExitCode();
}

/// <summary>A problem with the arguments or with the answers about the access key.</summary>
static int PrintProblem(CliOptions.Problem problem)
{
    Console.Error.WriteLine($"Error: {problem.Message}");
    Console.Error.WriteLine("Use --help for the options.");
    return problem.ExitCode;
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
          nMRTD.Cli --ask-can [options]
          nMRTD.Cli --ask-mrz [options]
          nMRTD.Cli --can <CAN> [options]
          nMRTD.Cli --doc <number> --dob <yyMMdd> --doe <yyMMdd> [options]
          nMRTD.Cli --list-readers

        Access:
          --ask-can                      Ask for the Card Access Number, without showing it
          --ask-mrz                      Ask for the document number and the dates, without showing them
          --can <CAN>                    Card Access Number (PACE only)
          --doc <number>                 Document number, without check digit (MRZ access key)
          --dob <yyMMdd>                 Date of birth (MRZ access key)
          --doe <yyMMdd>                 Date of expiry (MRZ access key)
                                         The shell saves --can, --doc, --dob and --doe in its history, with
                                         their values: --ask-can and --ask-mrz avoid it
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
          -47 CSCA of another state than the document's,
          -43 Chip Authentication failed, -44 Active Authentication failed,
          -45 Chip/Active Authentication with a key not covered by EF.SOD,
          -49 data group listed in EF.SOD but not given, -51 data group not listed in EF.SOD,
          -50 Chip/Active Authentication not completed or not verifiable,
          -48 Passive Authentication not completed.
        When several checks fail, the code is the first in this list. See CLI.md.
        """);
}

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

using System.Globalization;

using nMRTD.Logging;

namespace nMRTD.Cli;

/// <summary>Writes the log events of the library, for <c>--verbose</c>.</summary>
/// <param name="output">where to write: stderr, as stdout carries the result alone</param>
public sealed class LogEventWriter(TextWriter output)
{
    /// <summary>
    /// Prints a <see cref="LogEvent"/> raised by the library (via <c>PassportService.AddLogListener</c>) to
    /// stderr in real time, color-coded and formatted so a request is visually distinct from its response, and
    /// both are visually distinct from a plain protocol-step message or an error. Used only when
    /// <c>--verbose</c> is given. The two APDU cases rely on the fixed
    /// <c>"--&gt; "</c>/<c>"&lt;-- "</c> markers that <c>SecureMessagingAPDUSender.LogApduExchange</c>
    /// documents as part of its message format specifically so a listener like this one can tell them apart.
    /// </summary>
    public void Write(LogEvent logEvent)
    {
        using var error = new SafeTextWriter(output);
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

    /// <summary>Short human-readable status line to print next to the raw status word hex in
    /// <see cref="Write"/>. Covers a handful of well-known ISO 7816-4 / ICAO 9303 status words plus a
    /// couple of range-based guesses (<c>61xx</c>/<c>63xx</c>); not exhaustive -- falls back to a generic
    /// "Error" for anything else, or the empty string if <paramref name="sw"/> could not be parsed at all.</summary>
    private static string DescribeStatusWord(int sw) => sw switch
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
    private static int ExtractStatusWord(string message)
    {
        int index = message.IndexOf("SW=", StringComparison.Ordinal);
        if (index < 0 || index + 7 > message.Length)
        {
            return -1;
        }

        return int.TryParse(message.AsSpan(index + 3, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int sw) ? sw : -1;
    }
}

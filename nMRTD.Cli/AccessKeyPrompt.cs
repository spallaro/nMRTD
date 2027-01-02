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
using System.Text;

namespace nMRTD.Cli;

/// <summary>Asks for the access key (<c>--ask-can</c> and <c>--ask-mrz</c>), so that it is not on the command line, which
/// the shell saves in its history.</summary>
/// <param name="readKey">reads a key without showing it, or <c>null</c> if the input is not a console</param>
/// <param name="input">the input when it is not a console: a value on each line, without prompts</param>
/// <param name="messages">where the prompts go: stderr, as stdout carries the result alone</param>
public sealed class AccessKeyPrompt(Func<ConsoleKeyInfo>? readKey, TextReader input, TextWriter messages)
{
    private const int CanLength = 6;
    private const int DateLength = 6;
    private const char Filler = '<';

    /// <summary>A prompt on the console of the process.</summary>
    public static AccessKeyPrompt OnConsole() =>
        new(Console.IsInputRedirected ? null : () => Console.ReadKey(intercept: true), Console.In, Console.Error);

    /// <summary>Asks for the Card Access Number.</summary>
    /// <exception cref="InvalidAccessKeyException">if the input is not a console, and has no valid value</exception>
    public string AskCan() =>
        Ask("Card Access Number", value => value.Length == CanLength && value.All(IsDigit), "it has 6 digits");

    /// <summary>Asks for the MRZ access key.</summary>
    /// <exception cref="InvalidAccessKeyException">if the input is not a console, and has no valid value</exception>
    public (string DocumentNumber, string DateOfBirth, string DateOfExpiry) AskMrz() =>
        (Ask("Document number", value => value.Length > 0 && value.All(c => IsDigit(c) || c is >= 'A' and <= 'Z' || c == Filler),
                "it has only letters and digits"),
            Ask("Date of birth (yyMMdd)", IsDate, "it must be a date as yyMMdd"),
            Ask("Date of expiry (yyMMdd)", IsDate, "it must be a date as yyMMdd"));

    /// <summary>0 to 9 only, unlike <see cref="char.IsDigit(char)"/>.</summary>
    private static bool IsDigit(char c) => c is >= '0' and <= '9';

    /// <summary>A date of the MRZ: the unknown parts of a date of birth are fillers (ICAO Doc 9303-3, 4.8).</summary>
    private static bool IsDate(string value) =>
        value.Length == DateLength
        && (value.Contains(Filler)
            ? value.All(c => IsDigit(c) || c == Filler)
            : DateTime.TryParseExact(value, "yyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _));

    /// <summary>Asks until the value is valid. The messages never have the value.</summary>
    private string Ask(string name, Func<string, bool> isValid, string rule)
    {
        if (readKey == null)
        {
            // Nobody is there to type it again. A file can start with a byte order mark.
            string line = input.ReadLine()?.Trim().Trim('\uFEFF').ToUpperInvariant()
                ?? throw new InvalidAccessKeyException(ExitCodes.MissingAccessKey, $"{name}: the input has no value for it.");
            return isValid(line) ? line : throw new InvalidAccessKeyException(ExitCodes.InvalidArguments, $"{name} not valid: {rule}.");
        }

        while (true)
        {
            messages.Write($"{name}: ");
            string value = ReadHidden(readKey).Trim().ToUpperInvariant();
            if (isValid(value))
            {
                return value;
            }
            messages.WriteLine($"Not valid: {rule}.");
        }
    }

    /// <summary>Reads a line, and shows an asterisk for each character.</summary>
    private string ReadHidden(Func<ConsoleKeyInfo> nextKey)
    {
        var value = new StringBuilder();
        for (ConsoleKeyInfo key = nextKey(); key.Key != ConsoleKey.Enter; key = nextKey())
        {
            if (key.Key == ConsoleKey.Backspace)
            {
                if (value.Length > 0)
                {
                    value.Length--;
                    messages.Write("\b \b");
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                value.Append(key.KeyChar);
                messages.Write('*');
            }
        }
        messages.WriteLine();
        return value.ToString();
    }
}

/// <summary>The input has no valid access key.</summary>
public sealed class InvalidAccessKeyException(int exitCode, string message) : Exception(message)
{
    public int ExitCode { get; } = exitCode;
}

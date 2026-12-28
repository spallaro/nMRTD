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
using System.Xml;

namespace nMRTD.Cli;

/// <summary>
/// Makes the text that comes from the chip harmless in the output. The chip chooses, for example, the names in the
/// certificates: a line break could add a false line to the result, and an escape sequence hide the true ones on a
/// terminal. Such characters are written as <c>\uXXXX</c>.
/// </summary>
public static class SafeText
{
    /// <summary>For a line of text: escapes the control characters, the line separators, and the characters that change
    /// the direction of the text.</summary>
    public static string ForLine(string text) => Escape(text, (value, i) => IsUnsafeInLine(value[i]));

    /// <summary>For a line of text in a given encoding: escapes also the characters that become a control character in it.
    /// The code pages of the Windows console have such replacements: a left arrow (U+2190) becomes an escape.</summary>
    public static string ForLine(string text, Encoding encoding) =>
        Escape(text, (value, i) => IsUnsafeInLine(value[i])
            || (value[i] > '\u007F' && encoding.GetBytes([value[i]]) is [< 0x20 or 0x7F]));

    /// <summary>For XML: escapes the characters that XML does not allow, which <see cref="XmlWriter"/> refuses.</summary>
    public static string ForXml(string text) => Escape(text, (value, i) => !IsAllowedInXml(value, i));

    private static string Escape(string text, Func<string, int, bool> isUnsafe)
    {
        StringBuilder? result = null;
        for (int i = 0; i < text.Length; i++)
        {
            if (isUnsafe(text, i))
            {
                result ??= new StringBuilder(text, 0, i, text.Length + 16);
                result.Append("\\u").Append(((int)text[i]).ToString("X4", CultureInfo.InvariantCulture));
            }
            else
            {
                result?.Append(text[i]);
            }
        }
        return result?.ToString() ?? text;
    }

    private static bool IsUnsafeInLine(char c) =>
        char.IsControl(c)
        || c is '\u2028' or '\u2029' // line and paragraph separator
            or '\u061C' or '\u200E' or '\u200F' or (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069'); // direction

    private static bool IsAllowedInXml(string text, int i)
    {
        char c = text[i];
        if (char.IsHighSurrogate(c))
        {
            return i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]);
        }
        if (char.IsLowSurrogate(c))
        {
            return i > 0 && char.IsHighSurrogate(text[i - 1]);
        }
        return XmlConvert.IsXmlChar(c);
    }
}

/// <summary>Writes each text to another writer with <see cref="SafeText.ForLine(string, Encoding)"/>: for the trace.</summary>
public sealed class SafeTextWriter(TextWriter writer) : TextWriter(CultureInfo.InvariantCulture)
{
    public override Encoding Encoding => writer.Encoding;

    public override void Write(char value) => writer.Write(value);

    public override void Write(string? value) => writer.Write(value == null ? null : SafeText.ForLine(value, Encoding));

    public override void WriteLine(string? value) => writer.WriteLine(value == null ? null : SafeText.ForLine(value, Encoding));

    public override void Flush() => writer.Flush();
}

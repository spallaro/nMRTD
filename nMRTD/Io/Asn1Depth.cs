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

namespace nMRTD.Io;

/// <summary>
/// Guards the ASN.1 parsers against deeply nested input from the chip. Bouncy Castle decodes ASN.1
/// recursively with no limit on the nesting depth, so a small file of nested constructed objects
/// (for example a run of indefinite-length <c>30 80</c> SEQUENCEs) overflows the stack. A
/// <see cref="StackOverflowException"/> cannot be caught and tears down the whole process, so the
/// data has to be checked <em>before</em> it reaches Bouncy Castle.
/// </summary>
/// <remarks>
/// The check walks the tag-length-value structure iteratively, with an explicit stack, and refuses
/// anything nested beyond <see cref="MaxDepth"/>. It is deliberately permissive about everything
/// else (indefinite lengths, long or non-minimal length octets, children that overrun their parent):
/// the one and only goal is that nothing Bouncy Castle would recurse into gets past unseen. Reading
/// the content of a primitive object happens in chunks, as the bytes arrive, so a large declared
/// length on a short stream ends in an <see cref="EndOfStreamException"/>, not an
/// <see cref="OutOfMemoryException"/>.
/// </remarks>
internal static class Asn1Depth
{
    /// <summary>
    /// The deepest ASN.1 nesting that is read. Real travel-document files stay well under this (the
    /// deepest seen is a DG2 at 15); Bouncy Castle overflows the stack only in the thousands, so this
    /// leaves a wide margin on both sides.
    /// </summary>
    internal const int MaxDepth = 64;

    /// <summary>Marks an open indefinite-length scope on the scope stack (no definite end offset).</summary>
    private const long Indefinite = long.MinValue;

    /// <summary>The size of the chunks in which primitive content is read.</summary>
    private const int ChunkSize = 64 * 1024;

    /// <summary>
    /// Checks that no object in the data is nested beyond <see cref="MaxDepth"/>. Malformedness that is
    /// not about depth is left for the real parser to report, exactly as before, so this only ever adds
    /// a refusal, never changes an existing one.
    /// </summary>
    /// <param name="encoded">the encoded data, one or more objects</param>
    /// <exception cref="Asn1TooDeepException">if an object is nested beyond <see cref="MaxDepth"/></exception>
    public static void EnsureDepth(byte[] encoded)
    {
        try
        {
            using var stream = new MemoryStream(encoded, writable: false);
            while (ReadObject(stream) != null)
            {
                // Walk every top-level object; ReadObject throws if one is too deep.
            }
        }
        catch (Asn1TooDeepException)
        {
            throw;
        }
        catch (IOException)
        {
            // Not about depth (truncation, a length that overflows, ...). Bouncy Castle cannot recurse
            // past such a point either, so let it fail the way it does today.
        }
    }

    /// <summary>
    /// Reads exactly one encoded object from the stream, refusing nesting beyond <see cref="MaxDepth"/>,
    /// and returns its raw bytes. Reads no further than the end of that object, so a stream holding
    /// several objects can be read one at a time.
    /// </summary>
    /// <param name="input">the stream</param>
    /// <returns>the bytes of the object, or <c>null</c> if the stream is at its end</returns>
    /// <exception cref="Asn1TooDeepException">if the object is nested beyond <see cref="MaxDepth"/></exception>
    /// <exception cref="IOException">if the encoding is malformed or the stream ends inside the object</exception>
    public static byte[]? ReadObject(Stream input)
    {
        using var acc = new MemoryStream();
        var ends = new List<long>();
        bool started = false;

        while (true)
        {
            while (ends.Count > 0 && ends[^1] != Indefinite && acc.Length >= ends[^1])
            {
                ends.RemoveAt(ends.Count - 1);
            }
            if (started && ends.Count == 0)
            {
                break;
            }

            int tag = ReadByte(input, acc);
            if (tag < 0)
            {
                if (!started)
                {
                    return null;
                }
                throw new EndOfStreamException("Truncated ASN.1: end of stream inside an object");
            }
            started = true;

            if ((tag & 0x1F) == 0x1F)
            {
                int b;
                do
                {
                    b = ReadByteOrThrow(input, acc);
                }
                while ((b & 0x80) != 0);
            }

            int lengthByte = ReadByteOrThrow(input, acc);

            if (tag == 0x00 && lengthByte == 0x00)
            {
                if (ends.Count == 0 || ends[^1] != Indefinite)
                {
                    throw new IOException("Unexpected ASN.1 end-of-contents marker");
                }
                ends.RemoveAt(ends.Count - 1);
                continue;
            }

            bool constructed = (tag & 0x20) != 0;

            if (lengthByte == 0x80)
            {
                if (!constructed)
                {
                    throw new IOException("Indefinite length on a primitive ASN.1 object");
                }
                Push(ends, Indefinite);
            }
            else if ((lengthByte & 0x80) != 0)
            {
                int count = lengthByte & 0x7F;
                long length = 0;
                bool saturated = false;
                for (int i = 0; i < count; i++)
                {
                    int b = ReadByteOrThrow(input, acc);
                    // A length too large for a long is not refused: it just means the scope does not close
                    // within any real file, so the walk keeps descending (and counting depth) into it. Refusing
                    // here would let a huge declared length stop the depth check and reach the recursive decoder.
                    if (saturated)
                    {
                        continue;
                    }
                    if (length > long.MaxValue >> 8)
                    {
                        length = long.MaxValue;
                        saturated = true;
                    }
                    else
                    {
                        length = (length << 8) | (uint)b;
                    }
                }
                PushOrRead(input, acc, ends, constructed, length);
            }
            else
            {
                PushOrRead(input, acc, ends, constructed, lengthByte);
            }
        }

        return acc.ToArray();
    }

    private static void PushOrRead(Stream input, MemoryStream acc, List<long> ends, bool constructed, long length)
    {
        if (constructed)
        {
            long end = length > long.MaxValue - acc.Length ? long.MaxValue : acc.Length + length;
            Push(ends, end);
        }
        else
        {
            CopyBytes(input, acc, length);
        }
    }

    private static void Push(List<long> ends, long end)
    {
        ends.Add(end);
        if (ends.Count > MaxDepth)
        {
            throw new Asn1TooDeepException(MaxDepth);
        }
    }

    private static int ReadByte(Stream input, MemoryStream acc)
    {
        int b = input.ReadByte();
        if (b >= 0)
        {
            acc.WriteByte((byte)b);
        }
        return b;
    }

    private static int ReadByteOrThrow(Stream input, MemoryStream acc)
    {
        int b = ReadByte(input, acc);
        if (b < 0)
        {
            throw new EndOfStreamException("Truncated ASN.1: end of stream inside an object header");
        }
        return b;
    }

    private static void CopyBytes(Stream input, MemoryStream acc, long length)
    {
        byte[] buffer = new byte[(int)Math.Min(length, ChunkSize)];
        long remaining = length;
        while (remaining > 0)
        {
            int read = input.Read(buffer, 0, (int)Math.Min(remaining, buffer.Length));
            if (read <= 0)
            {
                throw new EndOfStreamException($"End of stream after {length - remaining} of {length} bytes of ASN.1 content");
            }
            acc.Write(buffer, 0, read);
            remaining -= read;
        }
    }
}

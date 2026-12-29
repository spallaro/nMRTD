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

using nMRTD.SmartCards;

namespace nMRTD;

/// <summary>
/// How a <see cref="PcscDocumentReader"/> looks for a document, connects to it and reads it. Every property has a
/// default that works with the common documents and readers.
/// </summary>
public sealed class PcscDocumentReaderOptions
{
    /// <summary>The reader to use, or <see langword="null"/> (the default) for any: the first one with a document.</summary>
    public string? ReaderName { get; set; }

    /// <summary>
    /// Chooses the readers to use by name, or <see langword="null"/> (the default) for all. It is applied again each
    /// time the readers are listed. With <see cref="ReaderName"/> too, a reader has to satisfy both.
    /// </summary>
    public Func<string, bool>? ReaderFilter { get; set; }

    /// <summary>
    /// Whether to wait for a reader and a document (the default). If <see langword="false"/>, the reading fails at once
    /// with a <see cref="CardServiceException"/> when there is none, or when the chip does not answer.
    /// </summary>
    public bool WaitForDocument { get; set; } = true;

    /// <summary>
    /// How long to wait for a reader and a document that answers, or <see langword="null"/> (the default) for no limit.
    /// After it the reading fails with a <see cref="TimeoutException"/>.
    /// </summary>
    public TimeSpan? DocumentTimeout { get; set; }

    /// <summary>How long one wait for a change lasts before the readers are listed again: 500 ms by default.</summary>
    public TimeSpan PollInterval { get; set; } = PcscReaders.PollInterval;

    /// <summary>
    /// Whether no other program can use the document while it is read (the default). If <see langword="false"/> the
    /// document is shared, as with <see cref="PcscCardService(string?)"/>.
    /// </summary>
    public bool ExclusiveAccess { get; set; } = true;

    /// <summary>
    /// How long to wait before trying again to connect to a document that another program is using, or that did not
    /// answer: 100 ms by default.
    /// </summary>
    public TimeSpan AccessRetryInterval { get; set; } = TimeSpan.FromMilliseconds(100);

    /// <summary>
    /// How long to try to connect to a document that another program is using, or <see langword="null"/> (the default)
    /// for no limit. After it the reading fails with a <see cref="TimeoutException"/>; with <see cref="TimeSpan.Zero"/>,
    /// after the first attempt. A program that never releases the document makes the wait endless without a limit.
    /// </summary>
    public TimeSpan? AccessTimeout { get; set; }

    /// <summary>The maximum length of the PACE commands: 256 (the default) or 65536. See <see cref="PassportService"/>.</summary>
    public int MaxTransceiveLengthForPaceProtocol { get; set; } = PassportService.NormalMaxTransceiveLength;

    /// <summary>The maximum length of the protected commands: 256 (the default) or 65536. See <see cref="PassportService"/>.</summary>
    public int MaxTransceiveLengthForSecureMessaging { get; set; } = PassportService.NormalMaxTransceiveLength;

    /// <summary>
    /// The bytes to ask for with each READ BINARY, <see cref="PassportService.DefaultMaxBlocksize"/> by default. It is
    /// also how often <see cref="PcscDocumentReader.Progress"/> is raised and the cancellation is checked.
    /// </summary>
    public int MaxBlockSize { get; set; } = PassportService.DefaultMaxBlocksize;

    /// <summary>Whether to select the files with their short identifier, which saves commands (the default).</summary>
    public bool IsSfiEnabled { get; set; } = true;

    /// <summary>Whether to check the MAC of the protected responses (the default). Keep it <see langword="true"/>.</summary>
    public bool ShouldCheckMac { get; set; } = true;

    /// <summary>
    /// The status words that say that the document does not have a file, or does not let it be read, so that
    /// <see cref="PcscDocumentSession.ReadFiles"/> leaves it out: <c>6A82</c> (file not found) and <c>6982</c> (security
    /// status not satisfied, for example DG3) by default. Any other error makes the reading fail.
    /// </summary>
    public IReadOnlyCollection<int> AbsentFileStatusWords { get; set; } =
        [Iso7816.SwFileNotFound & 0xFFFF, Iso7816.SwSecurityStatusNotSatisfied & 0xFFFF];

    /// <summary>
    /// Puts another card service around the one of the reader, for example to trace or to time the commands, or
    /// <see langword="null"/> (the default). It is called at each attempt to connect, with a service not yet open. The
    /// service it returns has to open and close the one it gets.
    /// </summary>
    public Func<CardService, CardService>? CardServiceWrapper { get; set; }

    /// <summary>A copy that later changes don't touch, after checking the values.</summary>
    /// <exception cref="ArgumentException">if a value is out of range or missing</exception>
    internal PcscDocumentReaderOptions CheckedCopy()
    {
        CheckInterval(PollInterval, nameof(PollInterval));
        CheckInterval(AccessRetryInterval, nameof(AccessRetryInterval));
        CheckTimeout(DocumentTimeout, nameof(DocumentTimeout));
        CheckTimeout(AccessTimeout, nameof(AccessTimeout));
        if (MaxBlockSize <= 0)
        {
            throw new ArgumentException($"{nameof(MaxBlockSize)} must be positive.");
        }
        if (AbsentFileStatusWords is null)
        {
            throw new ArgumentException($"{nameof(AbsentFileStatusWords)} is missing.");
        }
        return (PcscDocumentReaderOptions)MemberwiseClone();
    }

    /// <summary>Whether the options choose the reader.</summary>
    internal bool IsWatched(string readerName) =>
        (ReaderName is null || string.Equals(readerName, ReaderName, StringComparison.Ordinal))
        && (ReaderFilter is null || ReaderFilter(readerName));

    private static void CheckInterval(TimeSpan interval, string name)
    {
        // The wait of PC/SC takes whole milliseconds, in an int.
        if (interval.TotalMilliseconds is < 1 or > int.MaxValue)
        {
            throw new ArgumentException($"{name} must be at least one millisecond, and at most {int.MaxValue}.");
        }
    }

    private static void CheckTimeout(TimeSpan? timeout, string name)
    {
        if (timeout < TimeSpan.Zero)
        {
            throw new ArgumentException($"{name} must not be negative: null means no limit.");
        }
    }
}

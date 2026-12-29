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

using nMRTD.SmartCards;

namespace nMRTD.Cli;

/// <summary>
/// Passes everything to another card service, and writes a notice when the reader takes long to come back. The call
/// itself cannot be stopped: PC/SC has no time limit for it, and the driver of the reader decides when to give up.
/// </summary>
/// <param name="service">the service that talks to the reader; closed with this one</param>
/// <param name="output">where the notice goes</param>
/// <param name="delay">how long a call can take without a notice</param>
public sealed class WaitNoticeCardService(CardService service, TextWriter output, TimeSpan delay) : CardService
{
    /// <summary>Longer than the key agreement of a slow chip: an Italian identity card takes 7 seconds for the one of PACE
    /// with a 2048-bit Diffie-Hellman group.</summary>
    public static readonly TimeSpan DefaultDelay = TimeSpan.FromSeconds(15);

    private string OpenNotice => $"The reader has not opened the card for {delay.TotalSeconds:0} seconds: another program "
        + "may be waiting for an answer from it. Still waiting...";

    private string AnswerNotice => $"No answer from the card for {delay.TotalSeconds:0} seconds. Still waiting: the driver "
        + "of the reader can take about a minute to give up.";

    public override bool IsOpen => service.IsOpen;

    public override IReadOnlyCollection<IApduListener> ApduListeners => service.ApduListeners;

    public override void Open() => Watch(OpenNotice, () =>
    {
        service.Open();
        return true;
    });

    public override ResponseApdu Transmit(CommandApdu commandApdu) => Watch(AnswerNotice, () => service.Transmit(commandApdu));

    public override byte[] GetAtr() => Watch(AnswerNotice, service.GetAtr);

    public override byte[]? GetHistoricalBytes() => Watch(AnswerNotice, service.GetHistoricalBytes);

    public override byte[]? GetUid() => Watch(AnswerNotice, service.GetUid);

    public override Iso14443Type? GetIso14443Type() => Watch(AnswerNotice, service.GetIso14443Type);

    public override bool IsConnectionLost(Exception exception) => service.IsConnectionLost(exception);

    public override void AddApduListener(IApduListener listener) => service.AddApduListener(listener);

    public override void RemoveApduListener(IApduListener listener) => service.RemoveApduListener(listener);

    public override void Close() => service.Close();

    private T Watch<T>(string notice, Func<T> call)
    {
        using var timer = new Timer(_ => Write(notice), null, delay, Timeout.InfiniteTimeSpan);
        return call();
    }

    private void Write(string notice)
    {
        try
        {
            output.WriteLine(notice);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            // Nobody reads the notice: an exception on the thread of a timer would end the tool.
        }
    }
}

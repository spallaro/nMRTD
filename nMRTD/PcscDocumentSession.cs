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

/// <summary>The document that a <see cref="PcscDocumentReader"/> connected to. Valid until the reading ends.</summary>
public sealed class PcscDocumentSession
{
    private readonly PcscDocumentReaderOptions _options;
    private readonly Action<DocumentReadProgress?> _report;

    /// <param name="service">the open service</param>
    /// <param name="readerName">the reader with the document</param>
    /// <param name="options">the checked options</param>
    /// <param name="report">called with <see langword="null"/> when files are about to be read, and then with the progress</param>
    /// <param name="cancellationToken">stops the reading of the files</param>
    internal PcscDocumentSession(
        PassportService service,
        string readerName,
        PcscDocumentReaderOptions options,
        Action<DocumentReadProgress?> report,
        CancellationToken cancellationToken)
    {
        Service = service;
        ReaderName = readerName;
        CancellationToken = cancellationToken;
        _options = options;
        _report = report;
    }

    /// <summary>The open service, for PACE or BAC and for everything else. The reader closes it.</summary>
    public PassportService Service { get; }

    /// <summary>The name of the reader with the document.</summary>
    public string ReaderName { get; }

    /// <summary>The token given to <see cref="PcscDocumentReader.Read(Action{PcscDocumentSession}, CancellationToken)"/>.</summary>
    public CancellationToken CancellationToken { get; }

    /// <summary>
    /// Reads files completely, reporting the progress on all of them. First it asks the length of each file: this takes
    /// no more commands, because the bytes read for it are not read again.
    /// </summary>
    /// <param name="fids">the identifiers, such as <see cref="PassportService.EF_DG1"/></param>
    /// <returns>the content by identifier, without the files that the document does not have or does not let be read (see
    /// <see cref="PcscDocumentReaderOptions.AbsentFileStatusWords"/>). A copied chip can hide a file: Passive
    /// Authentication says which ones are missing</returns>
    /// <exception cref="CardServiceException">if a file cannot be read</exception>
    /// <exception cref="IOException">if the reading stops in the middle of a file</exception>
    /// <exception cref="OperationCanceledException">if the reading was cancelled</exception>
    public IReadOnlyDictionary<short, byte[]> ReadFiles(params short[] fids)
    {
        ArgumentNullException.ThrowIfNull(fids);
        _report(null);
        var files = new List<(short Fid, CardFileInputStream Stream)>();
        foreach (short fid in fids.Distinct())
        {
            CancellationToken.ThrowIfCancellationRequested();
            try
            {
                files.Add((fid, OpenFile(fid)));
            }
            catch (CardServiceException e) when (IsAbsent(e))
            {
                // Left out of the result.
            }
        }
        return ReadAll(files);
    }

    /// <summary>Reads a file completely, reporting the progress.</summary>
    /// <param name="fid">the identifier, such as <see cref="PassportService.EF_SOD"/></param>
    /// <exception cref="CardServiceException">if the file cannot be read, also because the document does not have it: see
    /// its status word</exception>
    /// <exception cref="IOException">if the reading stops in the middle of the file</exception>
    /// <exception cref="OperationCanceledException">if the reading was cancelled</exception>
    public byte[] ReadFile(short fid)
    {
        CancellationToken.ThrowIfCancellationRequested();
        _report(null);
        return ReadAll([(fid, OpenFile(fid))])[fid];
    }

    private CardFileInputStream OpenFile(short fid) => Service.GetInputStream(fid, _options.MaxBlockSize);

    private bool IsAbsent(CardServiceException e) =>
        e.Sw != CardServiceException.SwNotSet && _options.AbsentFileStatusWords.Contains(e.Sw & 0xFFFF);

    private Dictionary<short, byte[]> ReadAll(List<(short Fid, CardFileInputStream Stream)> files)
    {
        var contents = new Dictionary<short, byte[]>();
        long total = files.Sum(file => file.Stream.Length);
        long current = 0;
        byte[] block = new byte[_options.MaxBlockSize];
        foreach ((short fid, CardFileInputStream stream) in files)
        {
            using var content = new MemoryStream();
            while (true)
            {
                CancellationToken.ThrowIfCancellationRequested();
                int count = stream.Read(block, 0, block.Length);
                if (count == 0)
                {
                    break;
                }
                content.Write(block, 0, count);
                current += count;
                _report(new DocumentReadProgress(
                    fid, contents.Count + 1, files.Count, content.Length, stream.Length, current, total));
            }
            contents[fid] = content.ToArray();
        }
        return contents;
    }
}

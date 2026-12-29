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

namespace nMRTD;

/// <summary>A change in what a <see cref="PcscDocumentReader"/> is doing.</summary>
/// <param name="State">the new state</param>
/// <param name="ReaderName">the reader with the document, or <see langword="null"/> before a document is found</param>
/// <param name="Error">why the document was not read, with <see cref="DocumentReaderState.Failed"/> only. It is an
/// <see cref="OperationCanceledException"/> if the application stopped the reading</param>
/// <param name="IsConnectionLost">with <see cref="DocumentReaderState.Failed"/>, whether the document was taken away or
/// stopped answering: reading it again can succeed</param>
public sealed record DocumentReaderStatus(
    DocumentReaderState State, string? ReaderName, Exception? Error = null, bool IsConnectionLost = false);

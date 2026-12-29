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

/// <summary>What a <see cref="PcscDocumentReader"/> is doing.</summary>
public enum DocumentReaderState
{
    /// <summary>No reader is connected (or none that the options choose): waiting for one.</summary>
    NoReader,

    /// <summary>A reader is connected, without a document on it: waiting for the document.</summary>
    WaitingForDocument,

    /// <summary>Something is on the reader, but its chip does not answer: waiting for it to be moved or replaced.</summary>
    NotResponding,

    /// <summary>Another program is using the document: trying again until it is free.</summary>
    InUse,

    /// <summary>The document is connected, and the reading can start.</summary>
    DocumentDetected,

    /// <summary>The files are being read: see <see cref="PcscDocumentReader.Progress"/>.</summary>
    Reading,

    /// <summary>The reading ended, and the document was released.</summary>
    Completed,

    /// <summary>The document was not read: see <see cref="DocumentReaderStatus.Error"/>.</summary>
    Failed,
}

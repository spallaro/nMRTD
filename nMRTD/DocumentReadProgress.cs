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

/// <summary>
/// How much of the files was read, of those in one call of <see cref="PcscDocumentSession.ReadFiles"/> or
/// <see cref="PcscDocumentSession.ReadFile"/>. The lengths are those that the chip declares.
/// </summary>
/// <param name="Fid">the identifier of the file being read</param>
/// <param name="FileNumber">the number of the file, from 1</param>
/// <param name="FileCount">how many files there are to read, without those that the document does not have</param>
/// <param name="FileBytes">the bytes read of this file</param>
/// <param name="FileLength">the length of this file</param>
/// <param name="CurrentBytes">the bytes read of all the files</param>
/// <param name="TotalBytes">the length of all the files</param>
public sealed record DocumentReadProgress(
    short Fid, int FileNumber, int FileCount, long FileBytes, long FileLength, long CurrentBytes, long TotalBytes);

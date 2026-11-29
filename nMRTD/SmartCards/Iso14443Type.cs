/*
 * nMRTD - A .Net API for accessing Machine Readable Travel Documents.
 *
 * Copyright (C) Sebastiano Pallaro.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 *
 * This is a porting from SCUBA, Copyright (C) The SCUBA team (https://scuba.sourceforge.net/).
 *
 * Distributed under the terms of GNU LGPL v3.
 * See LICENSE for more information.
 */

namespace nMRTD.SmartCards;

/// <summary>
/// Port of <c>net.sf.scuba.smartcards.ISO14443Type</c> (SCUBA 0.1.1, 201d547): the ISO/IEC 14443-2 / -3 type of a
/// contactless card, the RF signal interface and the initialization and anticollision. It names the RF type only, not
/// whether the card supports ISO/IEC 14443-4. Where a type is unknown, or the card isn't contactless, APIs use
/// <see langword="null"/>.
/// </summary>
public enum Iso14443Type
{
    /// <summary>Type A (NFC-A): UID, ATQA, SAK, and for ISO/IEC 14443-4 cards the ATS.</summary>
    A,

    /// <summary>Type B (NFC-B): PUPI, ATQB, ATTRIB.</summary>
    B,
}

/*
 * nMRTD - A .Net API for accessing Machine Readable Travel Documents.
 *
 * Copyright (C) Sebastiano Pallaro.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 *
 * This is a porting from jMRTD, Copyright (C) The jMRTD Team (https://jmrtd.org/).
 *
 * Distributed under the terms of GNU LGPL v3.
 * See LICENSE for more information.
 */

namespace nMRTD.SmartCards;

/// <summary>
/// Port of <c>net.sf.scuba.smartcards.ISO7816</c>: ISO/IEC 7816-4 CLA/INS/SW constants used by JMRTD.
/// Plain constants holder, zero behavior, trivially AOT-safe.
/// </summary>
public static class Iso7816
{
    // CLA
    public const byte ClaIso7816 = 0x00;
    public const byte ClaCommandChaining = 0x10;

    // INS
    public const byte InsExternalAuthenticate = 0x82;
    public const byte InsGetChallenge = 0x84;
    public const byte InsGetResponse = 0xC0;
    public const byte InsInternalAuthenticate = 0x88;
    public const byte InsMse = 0x22;
    public const byte InsPso = 0x2A;
    public const byte InsReadBinary = 0xB0;
    public const byte InsReadBinary2 = 0xB1;
    public const byte InsSelectFile = 0xA4;

    /// <summary>GET DATA; with CLA <c>FF</c> the PC/SC Part 3 pseudo-APDU that the reader answers (SCUBA 0.1.1, 064fcf5).</summary>
    public const byte InsGetData = 0xCA;

    // SW (16-bit status words, widened to int per CommandApdu/ResponseApdu.Sw)
    public const int SwNoError = 0x9000;
    public const int SwFileNotFound = 0x6A82;
    public const int SwEndOfFile = 0x6282;
    public const int SwWrongLength = 0x6700;
    public const int SwSecurityStatusNotSatisfied = 0x6982;
    public const int SwConditionsNotSatisfied = 0x6985;
    public const int SwCommandNotAllowed = 0x6986;
    public const int SwUnknown = 0x6F00;

    /// <summary>Wrong parameters P1-P2 (offset outside the EF).</summary>
    public const int SwWrongP1P2 = 0x6B00;

    /// <summary>Incorrect parameters P1-P2.</summary>
    public const int SwIncorrectP1P2 = 0x6A86;

    /// <summary>Wrong Le field: <c>6CXX</c>, XX gives the exact length.</summary>
    public const int SwCorrectLength00 = 0x6C00;

    /// <summary>Instruction not supported.</summary>
    public const int SwInsNotSupported = 0x6D00;

    /// <summary>Class not supported.</summary>
    public const int SwClaNotSupported = 0x6E00;

    /// <summary>Function not supported (SCUBA 0.1.1, 4b55e55).</summary>
    public const int SwFunctionNotSupported = 0x6A81;

    // Interindustry data objects and files that describe the card (SCUBA 0.1.1, 6929330).

    /// <summary>Card service data (one byte), in EF.ATR/INFO, or with compact header <c>31</c> in the historical bytes.</summary>
    public const int TagCardServiceData = 0x43;

    /// <summary>Card capabilities (one to three software function tables), in EF.ATR/INFO, or with compact header
    /// <c>71</c> to <c>73</c> in the historical bytes.</summary>
    public const int TagCardCapabilities = 0x47;

    /// <summary>Application identifier (AID), with compact header <c>FX</c> in the historical bytes.</summary>
    public const int TagApplicationIdentifier = 0x4F;

    /// <summary>Extended length information: the maximum number of bytes in a command APDU and in a response APDU. In
    /// EF.ATR/INFO or in the FMD of an application, never in the historical bytes.</summary>
    public const int TagExtendedLengthInfo = 0x7F66;

    // Application templates and EF.DIR (SCUBA 0.1.2, 4e1409c).

    /// <summary>Application label.</summary>
    public const int TagApplicationLabel = 0x50;

    /// <summary>File reference: a file identifier or a path of the application's DF.</summary>
    public const int TagFileReference = 0x51;

    /// <summary>Command APDU to select the application.</summary>
    public const int TagCommandApdu = 0x52;

    /// <summary>Discretionary data.</summary>
    public const int TagDiscretionaryData = 0x53;

    /// <summary>Application template.</summary>
    public const int TagApplicationTemplate = 0x61;

    /// <summary>Discretionary template.</summary>
    public const int TagDiscretionaryTemplate = 0x73;

    /// <summary>Coexistent tag allocation scheme.</summary>
    public const int TagCoexistentTagAllocationScheme = 0x79;

    /// <summary>Uniform resource locator.</summary>
    public const int TagUniformResourceLocator = 0x5F50;

    /// <summary>File identifier of EF.DIR, in the MF.</summary>
    public const short EfDir = 0x2F00;

    /// <summary>File identifier of EF.ATR/INFO, in the MF.</summary>
    public const short EfAtrInfo = 0x2F01;
}

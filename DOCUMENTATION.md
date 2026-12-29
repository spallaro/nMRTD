# nMRTD internals

How nMRTD is built, and how it was ported from [JMRTD](https://jmrtd.org/), for those who change the
library or want to know why it works as it does.

To use the library, see the [wiki](https://github.com/spallaro/nMRTD/wiki): the guide, with the
examples, and the [API Reference](https://github.com/spallaro/nMRTD/wiki/API-Reference). This document
assumes the terms of ICAO Doc 9303 (MRZ, LDS, data groups, EF.SOD).

## Contents

1. [Layers](#1-layers)
2. [Reading a file](#2-reading-a-file)
3. [Secure messaging](#3-secure-messaging)
4. [Protocols](#4-protocols)
5. [LDS files](#5-lds-files)
6. [Porting conventions](#6-porting-conventions)
7. [Differences from JMRTD](#7-differences-from-jmrtd)
8. [Native AOT and trimming](#8-native-aot-and-trimming)
9. [.NET Framework](#9-net-framework)

## 1. Layers

![nMRTD architecture](docs/architecture.svg)

| Namespace | Content |
|---|---|
| `nMRTD` | `PassportService`, the file system, the access keys |
| `nMRTD.Protocol` | BAC, PACE, Chip, Terminal and Active Authentication, secure messaging |
| `nMRTD.Lds` | The files of the document; the data groups are in `nMRTD.Lds.Icao`, the biometric records in `nMRTD.Lds.Iso19794` and `nMRTD.Lds.Iso39794` |
| `nMRTD.Cbeff` | The CBEFF structures (ISO/IEC 7816-11) around the biometric records |
| `nMRTD.Cert` | The card verifiable certificates of Terminal Authentication |
| `nMRTD.SmartCards` | The port of SCUBA: APDUs, TLV, ATR, PC/SC |
| `nMRTD.Io` | Buffers and stream helpers |
| `nMRTD.Logging` | The log listeners |
| `nMRTD.Verification` | The checks on the document; not ported, see [below](#the-checks-on-the-document) |

The services are a chain, each adding to the one above it:

```
CardService                        open, transmit an APDU, close
  ├─ PcscCardService               over PC/SC
  └─ FileSystemCardService         + reading files
       └─ AbstractMRTDCardService  + the protocols of the document
            └─ PassportService     the implementation
```

`PassportService` is a `CardService` that wraps another one, normally a `PcscCardService`. It knows
nothing of PC/SC: only `PcscCardService`, `PcscReaders` and `PcscDocumentReader` use the PCSC package.

`PcscDocumentReader`, not part of JMRTD, is built on them. It joins the wait for a document to the connection, because
the document can go away, or another program can take it, between the two. `PcscDocumentConnector` tries again until it
connects; an error that waiting cannot solve ends the reading. Only the connection is tried again, never PACE or BAC.
`PcscDocumentSession.ReadFiles` opens every file first, for the total length: `DefaultFileSystem` keeps the bytes read
for the length, so they are not read twice.

For each protocol there is a class with the steps (`PaceProtocol`) and a class that builds the APDUs
(`PACEAPDUSender`), joined by an interface:

| Interface | Protocol | Sender |
|---|---|---|
| `IApduLevelBacCapable` | `BACProtocol` | `BACAPDUSender` |
| `IApduLevelPaceCapable` | `PaceProtocol` | `PACEAPDUSender` |
| `IApduLevelEacCACapable` | `EACCAProtocol` | `EACCAAPDUSender` |
| `IApduLevelEacTACapable` | `EACTAProtocol` | `EACTAAPDUSender` |
| `IApduLevelAACapable` | `AAProtocol` | `AAAPDUSender` |
| `IApduLevelReadBinaryCapable` | `DefaultFileSystem` | `ReadBinaryAPDUSender` |

All the senders share one `SecureMessagingAPDUSender`, the only way to the chip. So there is one
sequence number for the APDU events, one list of APDU listeners and one `LogSource` for the session.

## 2. Reading a file

```
CardFileInputStream → DefaultFileSystem → ReadBinaryAPDUSender → SecureMessagingAPDUSender → CardService
```

- **Two file systems.** `PassportService` has one `DefaultFileSystem` for the master file, used until
  `SendSelectApplet`, and one for the passport application. The first never uses short file
  identifiers, which some documents don't support for EF.CardAccess.
- **Selecting is lazy.** `SelectFile` sends nothing for a file already known. For a new one it reads
  the first 8 bytes, whose tag and length give the length of the file.
- **Files without an outer tag.** EF.ATR/INFO and EF.DIR are read until the end of the file. EF.CVCA
  has a fixed length.
- **Cache.** What is read stays in a `FragmentBuffer`, and is not asked to the chip again for as long as
  the `PassportService` exists. For this reason a file already read can't prove that new session keys
  work.
- **Block size.** The caller chooses it. If the chip answers 67xx to a long block, the file system goes
  on with 223 bytes (`PassportService.DefaultMaxBlocksize`).
- **Limits.** A declared length over 16 MiB is refused, and the values of TLV objects are allocated as
  the data arrives.
- **TLV.** `TlvInputStream` refuses an object that ends after the one enclosing it. The check needs the
  position of the stream; without it, there is no check.

`CardFileInputStream` reads forward only. Selecting and reading take a lock on the file system, so two
streams open on different files don't disturb each other.

## 3. Secure messaging

BAC, PACE and Chip Authentication each end with a new `SecureMessagingWrapper`, which holds the two
session keys and the send sequence counter. `PassportService` gives the same instance to both file
systems; nothing else replaces it.

| Started by | Wrapper | Send sequence counter |
|---|---|---|
| BAC | `DESedeSecureMessagingWrapper` | From the two nonces |
| PACE, Chip Authentication | `DESedeSecureMessagingWrapper` or `AESSecureMessagingWrapper` | 0 |

`SendSelectMf` and `Close` remove the wrapper.

The counter has to stay equal to the chip's, and goes up by one for each command and each response. The
delicate case is a wrong length:

- **A plain 67xx** (the status word alone) is taken as not counted: `UndoWrap` takes the command back, and the
  file system can ask again for a shorter block.
- **A protected 67xx** was counted: it is unwrapped like any other response, and its MAC is checked.
- **Any other plain status word** is an error: `CardServiceException`, with that status word.

The wrapper throws `InvalidOperationException` for a wrong MAC or a malformed response.
`SecureMessagingAPDUSender` turns it into a `CardServiceException`, so this is what the caller sees.

An exception in an APDU listener is logged and has no effect on the exchange. One in a log listener is
not caught.

## 4. Protocols

How to call them is in the wiki, from
[Access control](https://github.com/spallaro/nMRTD/wiki/Access-control) on. Here is what is not evident
from the specifications.

- **BAC.** The key seed has the check digits of the three MRZ fields; `BacKey` computes them.
- **PACE.**
  - The protocol OID says the mapping, the key agreement, the cipher and the key length.
    `PACEInfo.ToMappingType`, `ToKeyAgreementAlgorithm`, `ToCipherAlgorithm` and `ToKeyLength` read it.
  - Generic Mapping, Integrated Mapping and Chip Authentication Mapping are all implemented, over DH and
    ECDH where the standard has them.
  - With Chip Authentication Mapping, data that can't be decrypted at the end is logged but doesn't
    make PACE fail: check the result before taking the chip as genuine.
- **Chip Authentication.**
  - If DG14 has the key but not the protocol, 3DES is assumed.
  - 3DES uses MSE:Set KAT, AES uses MSE:Set AT and one GENERAL AUTHENTICATE, with extended length when
    needed.
- **Terminal Authentication.**
  - The chip verifies the certificates one at a time, from its trusted CVCA down to the terminal.
  - Certificates have ECDSA signatures as `r‖s`, not DER; `CardVerifiableCertificate` converts them.
  - The key can stay in an HSM: `TerminalKeySigner` gets the data and returns the signature.
- **Active Authentication.** `DoAA` returns the signature of the chip without verifying it.
- **Passive Authentication** is not a protocol: it is in `nMRTD.Verification`.

When a step with the chip fails, the exception is `CardServiceProtocolException`, with the number of the
step. Wrong arguments, such as an incomplete certificate chain, are an `ArgumentException` or a plain
`CardServiceException`.

### The checks on the document

JMRTD leaves them to the application. `nMRTD.Verification` has them: `PassiveAuthentication`,
`CscaTrustStore`, `ChipAuthentication`, `PaceChipAuthentication` and `ActiveAuthentication`. It is in the same assembly but is not
ported code: it uses the rest of the library, and nothing in the rest of the library uses it. A test
enforces this, so that the ported code stays comparable with JMRTD.

- A false document gives a result, not an exception. Exceptions are for a lost connection.
- `IsAuthentic` is strict, and always `false` without trusted CSCA certificates. A missing CRL is
  reported but doesn't block.
- The country of the CSCA must be the issuing state in DG1. `IcaoCountry` has the two-letter codes; an
  unknown code gives `NotVerifiable`, and `IsAuthentic` is `false`.
- `ChipAuthentication.Perform` sends its own READ BINARY as the proof. `PassportService` keeps the files
  already read, so reading EF.COM again might not reach the chip, and a copy would pass. Without the check
  of the MACs (`shouldCheckMac`) the outcome is never `Succeeded`.
- `PaceChipAuthentication.Verify` is for PACE with Chip Authentication Mapping. Read EF.CardSecurity with
  `ReadMasterFileBytes` between `DoPace` and `SendSelectApplet`. `Succeeded` alone proves nothing, because
  anyone can write an EF.CardSecurity: the answer is `IsChipOf`, with the result of Passive Authentication.
  The domain parameters of PACE come from EF.CardAccess, which is not signed, and must be those of the signed
  key, the generator included: with one of its choice a copy could satisfy the equation without the private key.

## 5. LDS files

```
LDSFile
  └─ AbstractLDSFile
       ├─ CVCAFile                        no outer tag
       └─ AbstractTaggedLDSFile           checks the tag, reads the length
            ├─ COMFile, SODFile
            └─ DataGroup
                 ├─ CBEFFDataGroup           DG2, DG3, DG4
                 ├─ DisplayedImageDataGroup  DG5, DG6, DG7
                 ├─ AdditionalDetailDataGroup  DG11, DG12
                 └─ DG1, DG13, DG14, DG15, DG16
```

A class for a tagged file has two methods to write: `ReadContent` and `WriteContent`, after the tag and
the length. `CardAccessFile`, `CardSecurityFile`, `ATRInfoFile` and `EFDIRFile`, which are outside the
passport application, are separate classes.

`LDSFileUtil.GetLDSFile` makes the right class for a file identifier. DG8, DG9 and DG10 have no class,
as in JMRTD, and throw `NotSupportedException`.

The security information of EF.CardAccess, EF.CardSecurity and DG14 comes from
`SecurityInfo.GetInstance`, which chooses the class by OID and returns `null` for one it doesn't know.
The files skip those.

For DG2, DG3 and DG4, the format in each biometric header says if the record is ISO/IEC 19794 or
ISO/IEC 39794. `ISO39794EncodingProfile` is for writing only: both profiles are always read.

## 6. Porting conventions

The comments in the code refer to this chapter.

- **Same structure.** Classes, methods and constants keep the names of JMRTD, so that a change there can
  be found and brought here. Methods begin with a capital letter, and getters stay methods.
- **No reflection.** What Java does with providers and `Class.forName` is a `switch` or a static method.
  `CVCertificateFactorySpi` is the example: a factory registered by name in Java, a static method here.
- **Bouncy Castle only.** Keys, certificates and algorithms are its types; there is no provider to
  choose, and the overloads that take one are not ported.
- **No `Serializable`.**
- **Equality by value.** Java keys compare by content and Bouncy Castle's by reference, so the classes
  that hold one compare the bytes.
- **Exceptions.** Java's `IllegalStateException` is `InvalidOperationException`, and
  `IllegalArgumentException` is `ArgumentException`.
- **Logging.** Minor warnings of JMRTD that don't change the result may be left out; the others go to
  the log listeners.
- **Fixes.** A bug of JMRTD that can cause a wrong reading is fixed here and reported there. A harmless
  oddity is kept. In both cases a comment says so.
- **Tests.** The tests of JMRTD are ported with their names (`nMRTD.Tests/Jmrtd`), and those of SCUBA
  are in `nMRTD.Tests/Scuba`.

The [release notes](RELEASENOTES.md) say which commits of JMRTD and SCUBA each release is based on, and
name the commits that were ported.

## 7. Differences from JMRTD

What is only in nMRTD is listed in
[Coming from JMRTD](https://github.com/spallaro/nMRTD/wiki/Coming-from-JMRTD#only-in-nmrtd).

Corrected, or done in another way:

| Where | Difference |
|---|---|
| `PACEDomainParameterInfo.GetParameters` | Works, for EC and DH parameters; in JMRTD it can only throw. |
| `ChipAuthenticationPublicKeyInfo` | A DH key with the order `q` is written as X9.42; JMRTD writes PKCS #3, which has no `q`. |
| `LenientAsn1` | Integers with superfluous leading bytes are rewritten and decoded again; JMRTD relaxes Bouncy Castle for the current thread, which .NET can't do. |
| `ReadBinaryAPDUSender` | "No response APDU" has the cause in `InnerException`; JMRTD drops it. |
| `FingerImageInfo` | The right writer's palm is marked as right. |
| `FaceImageInfo.FeaturePoint`, `StandardBiometricHeader`, `PADDataBlock` | Equality and hash codes by content. |

Kept as in JMRTD:

| Where | Behaviour |
|---|---|
| `ActiveAuthenticationInfo` | Without the signature algorithm, which is optional, it is refused as malformed. |
| `IcaoCountry` | `XES`, `XMP` and `XDC` exist as constants, but are not found by code. |
| `PADDataBlock`, `FaceImageIdentityMetadataBlock` | An absent risk level or height is read as 0, and written as 0. |
| `PACEGMMappingResult` | The terminal's key pair counts in `Equals` and not in `GetHashCode`. |

## 8. Native AOT and trimming

How to publish an application is in the
[wiki](https://github.com/spallaro/nMRTD/wiki/Platforms,-AOT-and-trimming). In the library:

- `IsTrimmable` and the trim analyzer are on for .NET 6, 8 and 10; `IsAotCompatible`, with the AOT and
  single-file analyzers, for .NET 8 and 10. nMRTD gives no warning of either kind: keep it so.
- .NET 8 has its own target because, without it, .NET 8 and 9 applications would get the .NET 6 build,
  which is not marked for AOT.
- A new `SecurityInfo`, file or algorithm is added to a `switch` or to a static table, never found by
  the name of its type.
- The codes of the biometric records become enums with `Enum.IsDefined(typeof(T), code)`, on enum types
  known at compile time. The analyzers accept it.
- The only warning when publishing is IL2104, for the `PCSC` assembly.
- `InvariantGlobalization` is on: the data of a document doesn't depend on the language of the system.

## 9. .NET Framework

The `net462` and `net472` targets are built from the same code.

- [PolySharp](https://github.com/Sergio0694/PolySharp) generates the types that the language needs. It
  is used in the build only, and is not a dependency of the package.
- `nMRTD/Compat` has the missing members of the base library, such as `Convert.ToHexString`, as
  extension members with the same names, so that the code that calls them has no `#if`.
- Interfaces can't have static members or default implementations there. The constants are in
  `LDSFileTags`, `ImageInfoTypes`, `CBEFFBiometricTypes` and `FaceImageLandmarkCoordinatesCodec`; on
  .NET the old ones in the interfaces remain, as `[Obsolete]`. A class of yours that implements
  `IApduLevelEacCACapable` must also have the `SendGeneralAuthenticate` with two parameters.
- The tests of the library run on both targets, on the .NET Framework 4.8.1 runtime, which replaces the
  earlier 4.x ones.

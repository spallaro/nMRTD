# nMRTD

[![NuGet version](https://img.shields.io/nuget/v/nMRTD.svg)](https://www.nuget.org/packages/nMRTD/)
[![.NET Framework](https://img.shields.io/badge/.NET%20Framework-4.6.2%20|%204.7.2-white)](https://learn.microsoft.com/lifecycle/products/microsoft-net-framework)
[![Target Framework](https://img.shields.io/badge/.NET-6%20|%208%20|%2010-white)](https://dotnet.microsoft.com/platform/support/policy/dotnet-core)
[![Native AOT](https://img.shields.io/badge/.NET%20AOT-8%20|%2010-white)](https://learn.microsoft.com/dotnet/core/deploying/native-aot/)
[![License: LGPL v3](https://img.shields.io/badge/License-LGPL%20v3-white.svg)](https://opensource.org/license/lgpl-3-0)

> **Status:** THIS IS AN EARLY-STAGE PORT: the core protocol stack (BAC, PACE, EAC, Active/Passive Authentication) and the LDS/biometric data model are implemented and covered by an automated test suite (the ported JMRTD tests, unit tests and end-to-end tests against a simulated chip), but the library has been exercised against only a few real-world documents (see [Tested documents](#tested-documents)). Treat it as a foundation to build on and validate for your own use case, not as a production-hardened SDK yet.

> **Please note:** this project is AI-assisted.

**nMRTD** is a .NET 6/8/10 and .NET Framework 4.6.2/4.7.2 library for reading electronic Machine Readable Travel Documents (eMRTDs) — biometric passports, electronic ID cards, and similar ICAO-compliant documents — over NFC/contactless smart card readers, implementing the [ICAO Doc 9303](https://www.icao.int/publications/doc-series/doc-9303) specification.

It is a from-scratch **C# port of [JMRTD](https://jmrtd.org/)**, the reference Java implementation of the MRTD standards, targeting **.NET 6/8/10** and **.NET Framework 4.6.2/4.7.2**, **Native AOT** (.NET 8 and 10), and cross-platform smart card access (Windows, Linux, macOS) via PC/SC. Its version numbers are its own; the current code is based on JMRTD 0.8.12-SNAPSHOT (upstream commit `157b0f1b`) and SCUBA 0.1.2, and each release says its base in the [release notes](https://github.com/spallaro/nMRTD/blob/main/RELEASENOTES.md).

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick start](#quick-start)
  - [Reading a document with BAC](#reading-a-document-with-bac)
  - [Authenticating with PACE, via MRZ or CAN](#authenticating-with-pace-via-mrz-or-can)
- [Documentation](#documentation)
- [Command-line tool (nMRTD.Cli)](#command-line-tool-nmrtdcli)
- [Tested documents](#tested-documents)
- [Tests](#tests)
- [License](#license)

## Features

- **Smart card access layer** — a `CardService` abstraction (command/response APDUs, file system, TLV utilities) with a cross-platform PC/SC implementation (`PCSC` / `PCSC.Iso7816`) working over WinSCard on Windows, PC/SC-lite on Linux and the PC/SC of the system on macOS. Tested with real documents **on Windows only**: Linux and macOS are supported through PC/SC but have not been tested yet, and [reports](https://github.com/spallaro/nMRTD/issues) are welcome.
- **Access-control and secure-messaging protocols**:
  - **BAC** (Basic Access Control), keyed from the MRZ.
  - **PACE** (Password Authenticated Connection Establishment), keyed either from the **MRZ** or from the document's **CAN** (Card Access Number).
  - **EAC** (Extended Access Control): Chip Authentication and Terminal Authentication (BSI TR-03110), including Card Verifiable (CV) certificate parsing/building.
  - **Active Authentication**.
  - **Secure Messaging** (DESede and AES) wrapping every subsequent APDU exchange.
- **LDS (Logical Data Structure) parsing** — EF.COM, EF.SOD, and data groups DG1 to DG7 and DG11 to DG16 (MRZ, facial/fingerprint/iris images, additional personal/document details, security infos, and more), plus the values for Passive Authentication: the data group hashes, the CMS/PKCS#7 signature and the Document Signer certificate of EF.SOD.
- **Document verification** (`nMRTD.Verification`, not part of JMRTD): **Passive Authentication** with the hashes, the signature of EF.SOD, the trusted CSCA certificates that the application gives (certificates and master lists) and their CRLs, and the proof of Chip Authentication, of PACE with Chip Authentication Mapping and of Active Authentication.
- **Biometric data models** for both **ISO/IEC 19794** (face/finger/iris, the common case) and the newer **ISO/IEC 39794** standard, wrapped per **CBEFF** (ISO/IEC 7816-11).
- **Native AOT and trimming friendly**, with no reflection-based dispatch or serialization — built to publish as a self-contained native executable on any of the supported platforms.

## Architecture

![nMRTD architecture: applications on top of PassportService, which uses the access control protocols, the LDS data model and the cryptography, over the card access layer, PC/SC, the contactless reader and the chip](docs/architecture.svg)

`PassportService` is the entry point: it opens the chip, runs the access control protocols and
reads the files of the document, which the LDS classes then parse and verify. The card access layer
(`nMRTD.SmartCards`, the port of SCUBA) exchanges the commands with the chip through PC/SC.
[DOCUMENTATION.md](DOCUMENTATION.md) describes the layers.

## Installation

Add the package to your .NET project:

```bash
dotnet add package nMRTD
```

or reference it directly in your `.csproj`:

```xml
<ItemGroup>
  <PackageReference Include="nMRTD" />
</ItemGroup>
```

nMRTD targets **.NET 6/8/10** and **.NET Framework 4.6.2/4.7.2** and depends on the following transitive dependencies:
- [`BouncyCastle.Cryptography`](https://www.nuget.org/packages/BouncyCastle.Cryptography) (crypto/ASN.1)
- [`PCSC`](https://www.nuget.org/packages/PCSC)
- [`PCSC.Iso7816`](https://www.nuget.org/packages/PCSC.Iso7816) (smart card access)

On .NET Framework it also depends on [`System.Memory`](https://www.nuget.org/packages/System.Memory),
[`Microsoft.Bcl.HashCode`](https://www.nuget.org/packages/Microsoft.Bcl.HashCode) and
[`Portable.System.DateTimeOnly`](https://www.nuget.org/packages/Portable.System.DateTimeOnly) (the `DateOnly`
type of the MRZ and certificate dates). Both builds are tested on the .NET Framework 4.8.1 runtime, which runs
them in place of 4.6.2 and 4.7.2. The command-line tool targets .NET 6/8/10 only.

## Quick start

### Reading a document with BAC

`PcscDocumentReader` waits for a document, keeps the other programs away from it while it is read, and says what
it is doing:

```csharp
using nMRTD;
using nMRTD.Lds.Icao;

var reader = new PcscDocumentReader(new PcscDocumentReaderOptions { AccessTimeout = TimeSpan.FromSeconds(30) });
reader.StateChanged += status => Console.WriteLine(status.State); // WaitingForDocument, InUse, DocumentDetected, Reading...
reader.Progress += progress => Console.WriteLine($"{progress.CurrentBytes} of {progress.TotalBytes} bytes");

var files = reader.Read(session =>
{
    // Authenticate with Basic Access Control, keyed from the printed MRZ (dates as yyMMdd).
    session.Service.SendSelectApplet(false);
    session.Service.DoBAC(new BacKey("L898902C3", "740812", "120415"));
    return session.ReadFiles(PassportService.EF_DG1, PassportService.EF_DG2);
});

var mrz = new DG1File(new MemoryStream(files[PassportService.EF_DG1])).GetMRZInfo();
Console.WriteLine($"Document number: {mrz.GetDocumentNumber()}");
```

The same one step at a time, with the classes under it:

```csharp
using nMRTD;
using nMRTD.Lds.Icao;
using nMRTD.SmartCards;

// Wait for a document on a PC/SC reader (or use new PcscCardService() for the first reader, without waiting).
string readerName = PcscReaders.WaitForCard(
    onStateChanged: state => Console.WriteLine(state == ReaderWaitState.NoReader
        ? "Connect a reader..."
        : "Place the document on the reader..."));
var cardService = new PcscCardService(readerName);
var passportService = new PassportService(
    cardService,
    PassportService.NormalMaxTransceiveLength,
    PassportService.DefaultMaxBlocksize,
    isSfiEnabled: true,
    shouldCheckMac: true);

passportService.Open();

// Authenticate with Basic Access Control, keyed from the printed MRZ.
var bacKey = new BacKey(
    documentNumber: "L898902C3",
    dateOfBirth: "740812",   // yyMMdd
    dateOfExpiry: "120415"); // yyMMdd

passportService.SendSelectApplet(false);
passportService.DoBAC(bacKey);

// Read and parse EF.DG1 (the MRZ).
using Stream dg1Stream = passportService.GetInputStream(PassportService.EF_DG1, PassportService.DefaultMaxBlocksize);
var dg1 = new DG1File(dg1Stream);
Console.WriteLine($"Document number: {dg1.GetMRZInfo().GetDocumentNumber()}");

// Read and parse EF.DG2 (the facial image).
using Stream dg2Stream = passportService.GetInputStream(PassportService.EF_DG2, PassportService.DefaultMaxBlocksize);
var dg2 = new DG2File(dg2Stream);

passportService.Close();
```

### Authenticating with PACE, via MRZ or CAN

Most current documents advertise PACE support in `EF.CardAccess`; prefer it over BAC when available:

```csharp
using nMRTD;
using nMRTD.Lds;
using nMRTD.SmartCards;

using Stream cardAccessStream = passportService.GetInputStream(PassportService.EF_CARD_ACCESS, PassportService.DefaultMaxBlocksize);
var cardAccessFile = new CardAccessFile(cardAccessStream);
PACEInfo paceInfo = cardAccessFile.GetSecurityInfos().OfType<PACEInfo>().First();

var parameterId = paceInfo.GetParameterId()!;
object staticParameters = PACEInfo.ToParameterSpec(parameterId);

// Option A -- derive the PACE key from the MRZ, same details as for BAC:
IAccessKeySpec paceKey = PaceKeySpec.CreateMrzKey(
    new BacKey("L898902C3", "740812", "120415"));

// Option B -- derive the PACE key from the Card Access Number printed on the
// document instead. A CAN can *only* be used for PACE, never for BAC.
// IAccessKeySpec paceKey = PaceKeySpec.CreateCanKey("500540");

passportService.DoPace(paceKey, paceInfo.GetObjectIdentifier(), staticParameters, parameterId);
passportService.SendSelectApplet(true);

// From here on, read DG1/DG2/... exactly as in the BAC example above.
```

For a complete, runnable example covering reader selection, PACE-with-BAC-fallback, DG1/DG2 parsing, full Passive Authentication (EF.SOD hash and signature verification) and Chip Authentication, see the [command-line tool](#command-line-tool-nmrtdcli) and its reading flow, [`nMRTD.Cli/DocumentReader.cs`](https://github.com/spallaro/nMRTD/blob/main/nMRTD.Cli/DocumentReader.cs).

## Documentation

The guide is in the [wiki](https://github.com/spallaro/nMRTD/wiki):

1. [Electronic documents](https://github.com/spallaro/nMRTD/wiki/Electronic-documents): what is in the chip, and what each check proves.
2. [Readers and documents](https://github.com/spallaro/nMRTD/wiki/Readers-and-documents): listing the readers, waiting for a document, opening it.
3. [Access control](https://github.com/spallaro/nMRTD/wiki/Access-control): PACE and BAC, with the MRZ or the CAN.
4. [Reading files](https://github.com/spallaro/nMRTD/wiki/Reading-files): the data groups, the ones that are absent, the files outside the passport application.
5. [The MRZ](https://github.com/spallaro/nMRTD/wiki/The-MRZ): DG1, names, dates, other ways to get an `MRZInfo`.
6. [Images and biometrics](https://github.com/spallaro/nMRTD/wiki/Images-and-biometrics): the face in DG2, the displayed images, fingerprints and irises.
7. [Other data groups](https://github.com/spallaro/nMRTD/wiki/Other-data-groups): additional details, security information, persons to notify.
8. [Passive Authentication](https://github.com/spallaro/nMRTD/wiki/Passive-Authentication): the hashes, the signature of EF.SOD, the country's certificate.
9. [Chip and Active Authentication](https://github.com/spallaro/nMRTD/wiki/Chip-and-Active-Authentication): proving that the chip is not a copy.
10. [Terminal Authentication](https://github.com/spallaro/nMRTD/wiki/Terminal-Authentication): CV certificates, and reading the fingerprints.
11. [Errors and untrusted data](https://github.com/spallaro/nMRTD/wiki/Errors-and-untrusted-data): the exceptions, and what to do with each.
12. [Logging](https://github.com/spallaro/nMRTD/wiki/Logging): following the protocols and the APDUs.
13. [Other channels and tests](https://github.com/spallaro/nMRTD/wiki/Other-channels-and-tests): a document reached without PC/SC, or a simulated one.
14. [Platforms, AOT and trimming](https://github.com/spallaro/nMRTD/wiki/Platforms,-AOT-and-trimming): the frameworks, the operating systems, Native AOT.

And also:

- [API Reference](https://github.com/spallaro/nMRTD/wiki/API-Reference): the main classes and their members, in tables.
- [Coming from JMRTD](https://github.com/spallaro/nMRTD/wiki/Coming-from-JMRTD): what has another name, and what is different.
- [Command-line tool](https://github.com/spallaro/nMRTD/wiki/Command-line-tool): `nMRTD.Cli`, which reads and checks a document.
- [Building and testing](https://github.com/spallaro/nMRTD/wiki/Building-and-testing): the projects and the tests.

The wiki describes the latest version; the changes of each version are in the [release notes](RELEASENOTES.md).
For those who work on the library, [DOCUMENTATION.md](DOCUMENTATION.md) describes how it is built and how it was
ported from JMRTD. To report a security problem, see [SECURITY.md](SECURITY.md).

## Command-line tool (nMRTD.Cli)

The repository includes `nMRTD.Cli`, a console application that reads a document end to end with
nMRTD, through a **contactless (NFC) PC/SC reader**, to test the library and to verify documents. It
is not part of the NuGet package. It authenticates with PACE (falling back to BAC), reads the data
groups, and runs Passive Authentication (optionally checking the Document Signer against trusted CSCA
certificates), Chip Authentication and Active Authentication. The result is text, JSON or XML, with
the parsed data groups and their images on request, and the exit code is negative for each kind of
problem (a failed check, a rejected access key, no reader...).

```bash
dotnet run --project nMRTD.Cli -f net10.0 -- --ask-can
dotnet run --project nMRTD.Cli -f net10.0 -- --doc L898902C3 --dob 740812 --doe 120415 --csca ./csca --output-json > result.json
dotnet run --project nMRTD.Cli -f net10.0 -- --can 123456 --include-information --share --output-json
```

**[CLI.md](CLI.md)** documents the options, each step, the exit codes, the text, JSON and XML outputs,
Native AOT publishing and troubleshooting.

> **Personal data:** with `--include-information` or `--include-raw` the result contains the holder's
> personal data and photo, and so does the `--verbose` trace. Use `--share` for a result to share.
> The shell saves an access key given with `--can`, `--doc`, `--dob` and `--doe` in its history: `--ask-can` and
> `--ask-mrz` ask for it instead.

## Tested documents

Results of reading real documents with `nMRTD.Cli` (Windows 11, REINER SCT cyberJack RFID basis
reader), as a JIT build and as a Native AOT executable. The first identity card and the passport were
first read with nMRTD 0.8.0-alpha and read again with later versions, with the same results. All the
documents were read with the code of nMRTD 0.14.0, with PACE. The first identity card was also read
with the .NET Framework 4.6.2 and 4.7.2 builds of the library, through a small test program (PACE,
Passive Authentication and Chip Authentication).

| Document | BAC | PACE | Passive Authentication | Chip Authentication | Active Authentication | LDS |
|---|---|---|---|---|---|---|
| Italian identity card (CIE 3.0), three cards | ✅ MRZ (one card; not tried on the other two) | ✅ CAN; DH 2048-bit (parameter id 2), Generic Mapping, 3DES (`id-PACE-DH-GM-3DES-CBC-CBC`) | ✅ SHA-512 hashes; RSASSA-PSS SHA-512 signature; Document Signer issued by the Italian CSCA | ✅ DH 2048-bit, 3DES (`id-CA-DH-3DES-CBC-CBC`) | n.a. | 1.8 |
| Italian passport | ✅ MRZ | ✅ MRZ; DH 2048-bit (parameter id 2), Generic Mapping, 3DES (`id-PACE-DH-GM-3DES-CBC-CBC`) | ✅ SHA-1 hashes; SHA1withRSA signature; Document Signer issued by the Italian CSCA | ✅ DH 1024-bit, 3DES (`id-CA-DH-3DES-CBC-CBC`) | n.a. | 1.7 |

The three identity cards use the same algorithms, but their chips differ in two ways that matter to an
application:

- the encrypted nonce of PACE is 8 bytes long on two cards and 16 bytes long on the third;
- the chip of one card is much slower: about 7 seconds for the key agreement of PACE, 4 seconds for Chip
  Authentication and 15 seconds for the whole reading, against 2 to 4 seconds for the other two. A time
  limit in the application has to allow for it.

These documents do not cover:

- PACE and Chip Authentication with elliptic curves or AES;
- Active Authentication (none of them has DG15);
- Terminal Authentication, which needs terminal certificates issued by a national document
  verifier to read the fingerprints (DG3).

Passive Authentication here is complete: the data group hashes and the EF.SOD signature are checked,
and with `--csca` the Document Signer certificate was found to be issued by a CSCA certificate
published by the Italian Ministry of the Interior. With the CSCA's CRL, none of the four Document
Signers is revoked; the passport's was issued under the CSCA's earlier name, which the link certificates
connect to the one in the current CRL.

> ***Please help extend this table.*** *If you read another document with `nMRTD.Cli` (another country,
> another document type, or the same document with a different access method), please
> [open an issue](https://github.com/spallaro/nMRTD/issues) with the output of these two runs, which
> has all that is needed (document type and issuing state, LDS version, reader, operating system,
> protocols and key sizes, the outcome of every check) and leaves out names, document numbers, dates
> and photos:*
>
> ```bash
> nMRTD.Cli --ask-can --share
> nMRTD.Cli --ask-mrz --bac --share
> ```

## Tests

```
dotnet test nMRTD.sln
dotnet test nMRTD.sln --collect:"XPlat Code Coverage"
```

The tests run on all five target frameworks (the CLI tests on .NET 6/8/10 only). With `--collect`, coverlet writes a
`coverage.opencover.xml` for each framework under `nMRTD.Tests/TestResults/` (the format is set in
[`nMRTD.Tests/coverage.runsettings`](https://github.com/spallaro/nMRTD/blob/main/nMRTD.Tests/coverage.runsettings)).

## License

nMRTD is a derivative work: a from-scratch C# port of [**JMRTD**](https://jmrtd.org/), originally written in Java by [**the JMRTD team**](https://jmrtd.org/about.shtml). All credit for the original design, protocol implementation, and years of ICAO 9303 domain expertise belongs to them; this project would not exist without their work. nMRTD is not affiliated with or endorsed by the JMRTD project.

Like its upstream, nMRTD is distributed under the terms of the **GNU Lesser General Public License v3 (LGPL-3.0)**. See the [`LICENSE`](https://github.com/spallaro/nMRTD/blob/main/LICENSE) file for the full license text.

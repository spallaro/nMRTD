# Release Notes

nMRTD has its own version numbers, independent of JMRTD's; each release says which JMRTD and SCUBA
code it is based on.

## Unreleased

Based on JMRTD 0.8.12-SNAPSHOT (`157b0f1b`) and SCUBA 0.1.2.

### Changed

- **`FaceImageInformation2DBlock.GetImageDataFormatCode()` returns a nullable value** (breaking change): `null` if the
  format code is unknown or there is none, where it threw an `InvalidOperationException`. From JMRTD `ad2ae19b`.
- The comments in the code refer to Doc 9303, 8th edition, and to Release 14 of its Supplement.
- The NuGet package declares its license as `LGPL-3.0-or-later`, which tools can read, and has the text of the LGPL with
  the GPL it refers to. The license does not change.

### Fixed

- **`MRZInfo.CreateTD2MRZInfo` accepts document code `PU`**, a single-sheet emergency travel document. Reading such an
  MRZ already worked. From JMRTD `89678caf`.
- **ISO/IEC 39794: an unknown scoring error no longer makes the biometric data unreadable.** `ScoreOrError.IsError()` is
  true and `GetErrorCode()` is `null`, and the same code is encoded again. From JMRTD `f22ed6a7`.
- **ISO/IEC 39794: optional numbers that are absent are -1, and stay absent when encoding again.** They were 0, and the 0
  was added: the risk level in `PADDataBlock`, the height in `FaceImageIdentityMetadataBlock`, and the coordinates and
  diameters in `IrisImageLocalisationBlock`. From JMRTD `3cd65b64`.
- **ISO/IEC 39794: a face, finger or iris image with an unknown format code can be encoded again**, with the same code.
  For a face the MIME type is now `image/raw`, where it threw an exception. From JMRTD `ad2ae19b`.

## 0.15.0 (2027-01-02)

Based on JMRTD 0.8.12-SNAPSHOT (`5222fa15`) and SCUBA 0.1.2, as 0.14.0.

### Added

- **`PcscDocumentReader`: the whole reading of a document with a PC/SC reader.** It waits for a document, connects to
  it, reads it and releases it, and `WaitForRemoval` prepares for the next one. The existing classes do not change:
  - no other program can use the document while it is read. If one is using it, the connection is tried again until it
    succeeds, and a document taken away meanwhile is waited for again;
  - `StateChanged` says what is happening: no reader, waiting for the document, not responding, in use by another
    program, detected, reading, completed or failed, with the error;
  - `ReadFiles` reads several files, and `Progress` gives the current and the total bytes of each file and of all;
  - `PcscDocumentReaderOptions` has the choice of the reader, the intervals, the time limits, shared access and the
    parameters of `PassportService`. All have a default.
- **`PcscCardService(readerName, isExclusive)`**, for exclusive access without `PcscDocumentReader`.
- **CLI: `--shared`**, for the shared access of the earlier versions.
- **CLI: `--ask-can` and `--ask-mrz`** ask for the access key and do not show it. With `--can`, `--doc`, `--dob` and `--doe`,
  which do not change, the shell saves it in its history.

### Changed

- **CLI: the tool waits for a reader and a document**, as it did with `--wait`, which is still accepted. A script that
  relies on the exit codes `-10` and `-11` needs the new `--no-wait`.
- **CLI: the document is read with exclusive access.** If another program is using it, the tool says so on stderr and
  tries again until it is free. A program that never releases it has to be closed, or use `--shared`.

### Fixed

- **`PcscReaders.WaitForCard`, `WaitForCardMatching` and `WaitForRemoval` no longer ask the smart card service
  continuously while they wait.** The service took each request for a change and answered at once, instead of after
  half a second.
- **CLI: a document taken away during Chip or Active Authentication ends with exit code `-30`**, a communication error,
  and the new status `interrupted`. It was `-43` or `-50`, as if the chip could be a copy. What was read and checked
  before stays in the result.
- **`PassportService.DoAA` and `ActiveAuthentication.Perform`: a lost connection is recognized.** The exception did not
  have its cause, so `IsConnectionLost` was false and the result was `Failed`, as if the chip had refused to sign.

## 0.14.0 (2026-12-29)

Based on JMRTD 0.8.12-SNAPSHOT (`5222fa15`) and SCUBA 0.1.2, as 0.13.0.

### Changed

- **CLI: three cases that a copied or altered chip could use now fail**, where the tool only reported them and
  ended with exit code 0. A program that reads the exit code can see the new codes:
  - `-49`: the chip does not give a data group that EF.SOD lists (not DG3 and DG4, which need Terminal
    Authentication). A copy can hide DG14 or DG15 to avoid Chip or Active Authentication.
  - `-50`: the document offers Chip or Active Authentication, but none could be completed and verified. This
    includes a DG14 or DG15 whose key cannot be read, which looked like a document without the protocol.
  - `-51`: the chip gives a data group that EF.SOD does not list, so nobody signed it. Its content is still
    shown, with a `warning`.

  `--skip-passive-authentication` leaves these checks out.
- **Explicit PACE domain parameters are accepted only if they are those of a published group.** EF.CardAccess is not
  signed: with a weak group a false chip could find the access key from one attempt. `PaceParameters.Resolve` throws an
  `ArgumentException` for the others; the tool ends with exit code `-21`, and does not go on with BAC unless `--bac` is
  given. The standardized parameters (0 to 31) do not change.
- **`CscaTrustStore.CheckDocumentSigner` does not trust a certificate that the CSCA issued for another purpose**, such as
  one that signs master lists, deviation lists or bar codes (ICAO Doc 9303-12, 7.1).
- **`CscaTrustStore.CheckRevocation`: a delta or partial CRL, or one with an unknown critical extension, does not prove
  that a certificate is not revoked.** It still counts if it lists the certificate. Without a complete CRL the outcome is
  `CrlInvalid`.
- `BacKey.ToString()` and `PaceKeySpec.ToString()` no longer print the access key, which could end up in a log, and
  `PaceKeySpec.GetKey()` returns a copy.

### Fixed

- **PACE: an empty nonce is refused.** With it a false chip could complete PACE without knowing
  the access key.
- **Malformed content of a data group, EF.COM or EF.SOD is always an `IOException`** or another exception that the
  documentation names. Some altered biometric data gave a `KeyNotFoundException`, an `IndexOutOfRangeException` or a
  `NullReferenceException`.
- **The signature of an EF.SOD that names its algorithm as `rsaEncryption`** is verified with the digest algorithm of the
  signer info. It was always reported as invalid. An EF.SOD whose signer info has an unknown digest algorithm is now
  `NotVerifiable` (exit code `-48`) instead of invalid (`-41`).
- **CLI: a card that does not answer while EF.CardAccess is read** ends with exit code `-30`, and is no longer reported
  as a document without PACE (`-20`) or read with BAC. The same goes for a card that stops answering in the middle of
  EF.CardAccess or EF.SOD, which was an unexpected error (`-31`), and during PACE or BAC, which was a failed access
  control (`-21`, `-22`) with the advice to check the access key.
- **`PcscCardService.IsConnectionLost` is true for the communication errors of the reader** (`SCARD_E_COMM_DATA_LOST`,
  `SCARD_F_COMM_ERROR`). `ChipAuthentication` and `ActiveAuthentication` now throw for them, as they document. They
  returned `Failed`, as for the copy of a chip.
- **CLI: a notice when the reader does not answer.** After 15 seconds without an answer, or without opening the card, a
  line on stderr says so, also without `--verbose`: the tool seemed to hang until the driver of the reader gave up.
- **CLI: text from the chip cannot change the look of the result.** Control characters, for example in the name of a
  certificate, are written as `\uXXXX` in the text output and in the `--verbose` trace: they could add false lines or
  hide the true ones. In the XML, a character that XML does not allow no longer stops the tool.

## 0.13.0 (2026-12-24)

Based on JMRTD 0.8.12-SNAPSHOT (`5222fa15`) and SCUBA 0.1.2, as 0.12.0.

### Added

- **`CscaTrustStore` and `--csca` read PKCS #7 files in PEM** (`-----BEGIN PKCS7-----`), with the certificates
  or the CRLs in them. Until now only the DER form was read.
- **`Asn1TooDeepException`**, an `IOException`, for ASN.1 nested more than 64 levels deep.

### Fixed

- **Security: a chip could end the application with deeply nested ASN.1**
  ([GHSA-h523-2rjf-26rh](https://github.com/spallaro/nMRTD/security/advisories/GHSA-h523-2rjf-26rh)).
  The decoder is recursive, and in .NET
  the exhaustion of the stack cannot be caught. This includes EF.CardAccess, which is read before PACE, so
  without knowing the access key. The nesting depth is now checked before decoding: in the files of the chip,
  and in the public key, the extension values and the DSA or ECDSA signature inside a certificate or a security
  object, which are decoded only later. All the earlier versions are affected.
- **The same check for the files of `CscaTrustStore` and `--csca`:** master lists, certificates and CRLs. A file
  that is nested too deeply, empty or malformed is skipped with a warning, and the others are still loaded.
  `ReadMasterList` throws an `IOException` for a malformed list.
- **The content of an ASN.1 object is read as the bytes arrive**, and no longer into a buffer of the declared
  length, when a file is decoded directly from a stream.

## 0.12.0 (2026-12-22)

Based on JMRTD 0.8.12-SNAPSHOT (`5222fa15`) and SCUBA 0.1.2, as 0.11.0.

### Added

- **The proof of PACE with Chip Authentication Mapping (PACE-CAM)**, until now decrypted but not checked.
  `PaceChipAuthentication.Verify` checks that the chip has the private key of a public key in EF.CardSecurity,
  the signature of that file and who signed it; `IsChipOf` says whether it is the original chip of an authentic
  document. Tested with the worked example of ICAO Doc 9303-11 and a simulated chip, not yet with a real document.
- The command-line tool uses it, with the new `paceChipAuthentication` in the result and the exit codes of the
  same checks on EF.SOD and Chip Authentication. Nothing changes for documents without PACE-CAM.

### Changed

- **The command-line tool chooses PACE-CAM when the document offers it**, and no longer the first protocol in
  EF.CardAccess.
- **After a CSCA name change, the CRL of the new name is also used for the certificates issued under the old
  one**, as ICAO Doc 9303-12 says (RFC 5280, followed until now, doesn't allow it). `CscaTrustStore` wants proof
  that it is the same CSCA: trusted link certificates from the old name to the new one, or the old name in the
  CRL's issuer alternative name. The same country is not enough, as China, Hong Kong and Macao share theirs.
  Older Italian documents, for example, are now `NotRevoked` or `Revoked` and no longer `NoCrl`, and with
  `Revoked` `IsAuthentic` is `false` (exit code `-46` in the command-line tool).

### Fixed

- **The command-line tool no longer exits with 0 when EF.SOD cannot be verified.** With a digest algorithm
  that is not known it skipped the hashes, and with a signature that cannot be verified it reported `error`:
  in both cases the exit code was 0, unless Chip or Active Authentication had succeeded (`-45`). Such a document is now not verified, with the new exit code `-48`, also
  when, with `--csca`, the Document Signer certificate cannot be checked. The hashes are then
  `not-verifiable`. With a digest algorithm known but not supported, the tool no longer stops with `-31`: it
  goes on with the other checks and also exits with `-48`. In the library `IsAuthentic` was already `false`.

## 0.11.0 (2026-12-15)

Based on JMRTD 0.8.12-SNAPSHOT (`5222fa15`) and SCUBA 0.1.2, as 0.10.1.

### Added

- **`nMRTD.Verification`: the checks on the document**, until now only in the command-line tool. They are not
  part of JMRTD, and are kept apart from the ported code:
  - `PassiveAuthentication.Verify` checks the hashes of the data groups, the signature of EF.SOD, the
    Document Signer certificate and its revocation, and that the CSCA is of the issuing state in DG1, so that
    a trusted country cannot sign documents of another one. `IsAuthentic` is the answer, and the result has the
    outcome of each step.
  - `CscaTrustStore` has the CSCA certificates that the application trusts, from certificates, master lists
    and CRLs. None is included.
  - `ChipAuthentication.Perform` chooses the key and runs the protocol, and then has the chip answer with the
    new session keys, also if EF.COM had already been read.
  - `ActiveAuthentication.Perform` sends a random challenge and verifies the signature (RSA and ECDSA).
- **The command-line tool reports the data groups that EF.SOD lists and the chip did not give**
  (`signedNotRead`), and which of them are unexpectedly `missing`: a copied chip can hide DG14 or DG15 to avoid
  Chip or Active Authentication. The exit code doesn't change.
- **With `--csca`, the command-line tool checks that the CSCA is of the issuing state** (`issuingStateCheck`,
  exit code `-47`).

### Changed

- The command-line tool uses `nMRTD.Verification`. If the content of EF.SOD is not the one that was signed
  (exit code unchanged), the Document Signer certificate is now reported and checked too. An Active
  Authentication answer that is not a signature at all, such as one longer than the key, is now a failed
  check and no longer an unexpected error. So is an EF.SOD whose signer or certificate cannot be read, with
  exit code `-41`.

## 0.10.1 (2026-12-15)

Based on JMRTD 0.8.12-SNAPSHOT (`5222fa15`) and SCUBA 0.1.2.

### Fixed

- **Public keys with integers that have superfluous leading zeros are read**, as some documents write the
  prime and the order in the explicit domain parameters of a P-521 key. Bouncy Castle rejects them:
  `DG14File` and `CardAccessFile` threw, so that nothing in the file could be used, as did
  `CardSecurityFile`, and `DG15File.GetPublicKey()` returned `null`. The files are still decoded strictly
  first, and the bytes that Passive Authentication checks don't change. From JMRTD 0.8.12-SNAPSHOT, whose
  remedy is a Bouncy Castle setting for the current thread; in .NET it would be for the whole process, so
  here the integers are rewritten and decoded again.
- **The command-line tool no longer reports as not present a data group whose reading failed**, for example
  because the document was moved (exit code `-30`). The text says `read failed`; `present` is `null` in JSON
  and left out of the XML, where it was `false`.

## 0.10.0 (2026-12-04)

Based on JMRTD 0.8.11 (`80dbf335`) and SCUBA 0.1.2.

The first version without a pre-release suffix: from now on the versions are plain `MAJOR.MINOR.PATCH`.

### Added

- **`PcscReaders` waits for the document**: `WaitForCard()` waits for a reader to be connected and a
  document to be placed on it, and returns the name of the reader, to pass to `PcscCardService`;
  `WaitForCardMatching()` chooses the readers with a filter, `WaitForRemoval()` waits for the document to
  be taken away, and `List()` lists the readers. A callback reports whether it is waiting for a reader or
  for a document, and a `CancellationToken` stops the wait. The same API as nNIS.
- **The command-line tool waits for the document with `--wait`**, instead of ending with `-10` (no
  reader) or `-11` (no card). Ctrl+C stops the wait with the new exit code `-12`.

## 0.9.0-alpha.2 (2026-12-04)

Based on JMRTD 0.8.11 (`80dbf335`) and SCUBA 0.1.2.

### Added

- **The command-line tool reports what the ATR and the reader say about the card** (`card`): whether
  it is contactless, its ISO/IEC 14443 type (A or B) and UID, the historical bytes of the ATR, the
  data objects in them and the card capabilities (command chaining, extended length APDUs, logical
  channels). `--share` leaves out the UID.
- **EF.ATR/INFO**: `ATRInfoFile` and `PassportService.ReadATRInfo()`, what the chip announces about
  itself in the master file (Doc 9303 Part 10, 3.11.1), such as the maximum APDU lengths.
- **EF.DIR**: `EFDIRFile` and `PassportService.ReadEFDIR()`, the applications on the chip (Doc 9303
  Part 10, 3.11.2), with the identifiers of the LDS1 and LDS2 applications. **`EFDIRInfo`**
  (`id-EFDIR`), the signed copy of EF.DIR in EF.CardSecurity, is recognized instead of being
  skipped as unknown; compare it with the EF.DIR read from the master file.
- **`PassportService.ReadMasterFileBytes(fid)`** reads any file of the master file, such as
  EF.CardSecurity after PACE, and returns `null` if the chip doesn't have it or doesn't allow
  reading it. It throws `InvalidOperationException` once the eMRTD application is selected, where
  the same file identifier `011D` is EF.SOD.
- **`DG13File`** (optional details, kept as the issuer-defined bytes) and **`DG16File`** (persons
  to notify, with `PersonToNotify`). `LDSFileUtil.GetLDSFile()` returns them instead of throwing
  `NotSupportedException`; new `GetDG13File()` and `GetDG16File()`.
- In `nMRTD.SmartCards` (SCUBA 0.1.2): **`ApplicationTemplate`** and **`ApplicationDirectory`**
  (ISO/IEC 7816-4, 12.2.1), `TlvUtil.GetTag()`, `GetTagNumber()`, `GetTagClass()` and
  `IsPrimitive()`, and more `Iso7816` tag and status word constants.

### Changed

- **The secure messaging set up by access control also protects the commands on the master
  file**: `PassportService` gives the wrapper to the file system of the master file too, as JMRTD
  0.8.11 does. Before, files of the master file read after BAC or PACE were read in plain.
- Files without an outer tag (EF.ATR/INFO, EF.DIR) are read until the end of the file, as the
  Supplement to Doc 9303 describes: a short block, `6CXX` (read again with the length the chip
  gives), or at a block boundary an empty block, `6282`, `6BXX` or `6A86`.

### Fixed

- **Chip Authentication with DH failed, or used a needlessly short private value, when the chip's
  parameters have a private value length `l` that can't be used for the terminal's key** (JMRTD
  0.8.11). `l` describes the chip's private key, not the terminal's: Italian DG14s have `l = 1024`
  and `l = 152`, and some documents encode the X9.42 `q` where `l` goes. The terminal's key pair is
  now generated without `l`; the shared secret is the same.
- **Chip Authentication with ECDH failed when the chip's explicit EC domain parameters leave out
  the optional cofactor** (found by the tests of JMRTD 0.8.11; Bouncy Castle for .NET leaves it
  empty, Java's does not). The cofactor is now computed from the curve. A cofactor of 0, not valid
  X9.62, is rejected, as by JMRTD.

- **`PcscCardService` takes a card for Type B only if its pseudo-ATR has the 8 historical bytes of a
  Type B card** (SCUBA 0.1.2). A REINER SCT cyberJack reports that it cannot return the historical
  bytes of the ATS (`6A81`) for Type A cards too, so their type is now unknown instead of B; the
  Italian identity card and passport read with it were reported as Type B. Their historical bytes
  are returned, as SCUBA 0.1.2 now does too (JMRTD bug #94, closed).

## 0.9.0-alpha.1 (2026-11-29)

Based on JMRTD 0.8.11-SNAPSHOT (`bb62243e`) and SCUBA 0.1.1.

This brings in the additions of SCUBA 0.1.1 (no fixes: JMRTD does not use them yet), in
`nMRTD.SmartCards`.

### Added

- **`Atr`**: parses an ISO/IEC 7816-3 Answer-to-Reset or the pseudo-ATR that a PC/SC reader returns
  for a contactless card (historical bytes, protocols, TCK check), and builds the pseudo-ATRs of
  Type A and Type B cards.
- **`AtrInfo`** and the interindustry data objects **`CardServiceData`**, **`CardCapabilities`**
  and **`ExtendedLengthInfo`** (ISO/IEC 7816-4): what a card announces about itself in EF.ATR/INFO
  or in the historical bytes of its ATR, such as support for command chaining and extended length
  APDUs and the maximum APDU lengths. They can be encoded back, for test cards.
- **`CardService.GetHistoricalBytes()`, `GetUid()` and `GetIso14443Type()`**, with the new
  `Iso14443Type` enum. `PcscCardService` reads the UID and the type (A or B) with the PC/SC GET
  DATA pseudo-APDUs, only for contactless cards, once per session and without notifying the APDU
  listeners; `PassportService` delegates them to the card service it wraps. Classes that derive
  from `CardService` get default implementations, so they keep compiling.
- **Unlike SCUBA 0.1.1, the historical bytes of a Type B card are kept unless they are the 8 bytes
  of ATQB fields.** SCUBA reports none for every Type B card, but the REINER SCT cyberJack RFID
  basis puts 15 bytes of data objects in the pseudo-ATR of the Italian identity card and passport
  (both Type B), with the passport's card capabilities (command chaining and extended length).
  Reported upstream as [JMRTD bug #94](https://sourceforge.net/p/jmrtd/bugs/94/).
- `Iso7816` gets the constants these use: the tags `43`, `47`, `4F` and `7F66`, EF.DIR and
  EF.ATR/INFO, GET DATA and the status word `6A81`.

SCUBA's `ATRTest`, `ATRInfoTest` and `CardServiceATRTest` and the GET DATA cases of
`TerminalCardServiceTest` are ported.

## 0.8.12-alpha.1 (2026-11-28)

Based on JMRTD 0.8.11-SNAPSHOT (`bb62243e`) and SCUBA 0.1.0.

The library is the same as in 0.8.11-alpha; only the package README changes. From this release, versions
are numbered `X.Y.Z-alpha.N` and tagged `vX.Y.Z-alpha.N`.

### Changed

- **The package has its own, shorter README** (`README-NUGET.md`), without badges or images: an
  overview, the features and links to the full README and documentation on GitHub.

## 0.8.11-alpha (2026-11-28)

Based on JMRTD 0.8.11-SNAPSHOT (`bb62243e`) and SCUBA 0.1.0.

### Added

- **`CardFileInputStream.Skip`**, a forward skip that only moves the position: the skipped bytes are
  not read from the card. It stops at the end of the file, and a negative count skips nothing, as
  SCUBA 0.1.0's `skip`. `TlvInputStream.Skip` uses it when it wraps a card file, so skipping a value
  no longer reads it with READ BINARY. SCUBA's `CardFileInputStreamTest` skip cases are ported.

### Changed

- **`TlvInputStream` rejects nested data objects that do not fit in their parent**, as SCUBA 0.1.0's
  `TLVInputState` does: a tag, length bytes or value that would end after the value of the enclosing
  object is an `IOException`, raised before the value is read or allocated. nMRTD's decoders read
  values directly from the wrapped stream, or with other readers over it, so the check works with
  the position of the wrapped stream rather than with a count of the bytes read; it is skipped for
  a stream that does not report its position. With this, SCUBA's `TLVInputStreamTest` is ported
  except `skipToTag_carrierSkipsNothing_stillFindsTag`, which does not apply: nMRTD
  does not depend on a skip of the wrapped stream that can skip nothing.

## 0.8.10-alpha (2026-11-28)

Based on JMRTD 0.8.11-SNAPSHOT (`bb62243e`) and SCUBA 0.1.0.

### Added

- **.NET Framework 4.6.2 and 4.7.2 targets** (`net462`, `net472`), for applications that cannot move
  to .NET 6 or later. The API is the same, except that the constants are only on the new static
  classes below, and that a class implementing `IApduLevelEacCACapable` must implement the
  two-argument `SendGeneralAuthenticate` itself (there are no default interface implementations on
  .NET Framework). On these targets the package also depends on `System.Memory`,
  `Microsoft.Bcl.HashCode` and `Portable.System.DateTimeOnly` (which supplies `DateOnly`). The tests
  run on the .NET Framework 4.8.1 runtime; the command-line tool stays on .NET 6/8/10.

### Changed

- **Constants and static methods moved out of interfaces**, so that the library can target .NET
  Framework, which does not allow static members in interfaces. On .NET 6, 8 and 10 the old members
  remain, as `[Obsolete]` forwarders with the same values (still constants, so `switch` statements
  compile):

  | Before | Now |
  |---|---|
  | `LDSFile.EF_COM_TAG`, `LDSFile.EF_DG1_TAG` ... `LDSFile.EF_SOD_TAG` | `LDSFileTags.EF_COM_TAG` ... |
  | `ImageInfo.JPEG_MIME_TYPE`, `ImageInfo.TYPE_PORTRAIT` ... | `ImageInfoTypes.JPEG_MIME_TYPE` ... |
  | `CBEFFInfo<BiometricDataBlock>.BIOMETRIC_TYPE_...` | `CBEFFBiometricTypes.BIOMETRIC_TYPE_...` |
  | `FaceImageLandmarkCoordinates.DecodeLandmarkCoordinates`, `EncodeLandmarkCoordinates` | `FaceImageLandmarkCoordinatesCodec.DecodeLandmarkCoordinates` ... |

## 0.8.9-alpha (2026-11-27)

Based on JMRTD 0.8.11-SNAPSHOT (`bb62243e`) and SCUBA 0.1.0.

This release brings nMRTD up to date with JMRTD 0.8.10 and 0.8.11-SNAPSHOT (upstream commit
`bb62243e`) and SCUBA 0.1.0: the fixes of the upstream bugs #90, #91, #92 and #93, malformed chip
data rejected with checked exceptions (with JMRTD's regression inputs), and the changes below.

### Changed

- **PACE errors say which side failed.** A chip that refuses MSE:Set AT (step 0) is reported as
  "PICC side error in MSE:Set AT step" (it was "static PACE key derivation step"), a chip that
  refuses the terminal's token in step 4 as a PICC side exception (it was "PCD side"), and a wrong
  chip token as a PICC side `CardServiceProtocolException` (it was a `CryptographicException` inside
  a PCD side one).
- **EAC Chip Authentication sends GENERAL AUTHENTICATE as a single command**, with extended length
  when the key data needs it (Doc 9303-11, 9.3.1), without retry or fallback to command chaining.
  The fallback wrapped each segment in its own `7C` data object, and under secure messaging neither
  the retry nor the fallback could work. New `IApduLevelEacCACapable.SendGeneralAuthenticate(wrapper,
  data)` (a default interface method) and `EACCAAPDUSender.SendGeneralAuthenticate(wrapper, data)`;
  the variants with `isLast` (and `le`) are `[Obsolete]`. A reader without extended length support
  cannot perform Chip Authentication with keys whose GENERAL AUTHENTICATE data exceeds 255 bytes
  (such as DH 2048). From JMRTD 0.8.11.

### Fixed

- **Security: PACE succeeded without checking the chip's authentication token when the last
  response could not be parsed.** A chip (or a man in the middle) answering the last GENERAL
  AUTHENTICATE with no token, or a truncated one, was accepted: the parse error was skipped and the
  token comparison never ran. PACE now fails with a `CardServiceProtocolException` (step 4), as for a
  wrong token. PACE-CAM without encrypted Chip Authentication data no longer throws. JMRTD bug #91,
  fixed in JMRTD 0.8.10.
- **Security: a chip could exhaust the memory of the application by declaring a huge file length**
  ([GHSA-7496-hrxc-7rg8](https://github.com/spallaro/nMRTD/security/advisories/GHSA-7496-hrxc-7rg8)).
  The buffer had the declared length, up to about 2 GiB, also for files read before BAC or PACE. A file
  whose declared length cannot be parsed, or is more than 16 MiB, is now a `CardServiceException`.
  All the earlier versions are affected. Reported by [Eginn-33](https://github.com/Eginn-33). From JMRTD 0.8.10.
- **INTERNAL AUTHENTICATE answered with an error status word and no data throws a
  `CardServiceException`;** it returned an empty response, which callers took for a signature. A
  signature with a warning status word is still returned. JMRTD bug #90, fixed in JMRTD 0.8.10.
- **Files of more than 64 KB were read wrongly from 64 KB on.** READ BINARY with an offset data
  object (odd INS, used from offset 32768) encoded the offset in 2 bytes, so from 65536 it wrapped
  around to the start of the file. It now uses 3 bytes from 65536 on (ISO/IEC 7816-4). From JMRTD
  0.8.10.
- **PACE with integrated mapping and AES-192 failed.** The terminal's nonce t had the length of the
  chip's nonce s (256 bits) instead of the key length (192 bits, Doc 9303-11, 4.4.3.3.2). New
  overloads of `PaceProtocol.DoPaceStep2` and `DoPaceStep2Im` take the key length; the old ones are
  `[Obsolete]`. From JMRTD 0.8.10.
- **Chip Authentication public keys with standardized domain parameters** (Doc 9303-11, 9.5.1: the
  algorithm `0.4.0.127.0.7.1.2` with a parameter id, as in the PACE-CAM worked example) are decoded;
  `ChipAuthenticationPublicKeyInfo` threw and `Util.ToPublicKey` returned `null`. A statically
  protected biometric information template without a plain value throws an `IOException`. From
  JMRTD 0.8.10.
- **An EF.CVCA that ends before the length of a CA reference throws an `EndOfStreamException`** (an
  `IOException`), not an `OverflowException`. From JMRTD 0.8.11.
- **An EF.SOD whose LDS security object is malformed throws an `IOException` when it is read**; the
  getters (`GetDataGroupHashes`, `GetDigestAlgorithm`, ...) threw later. From JMRTD 0.8.11.
- **TLV decoding of malformed and multi byte tag data** (`TlvInputStream`, `TlvUtil`): a length of more
  than 4 significant bytes, or more than `int.MaxValue`, and a tag of more than 4 bytes throw an
  `IOException` (they overflowed, giving a negative length or a wrong tag); a value is not allocated
  from its declared length up front; 4 byte context specific and private tags (such as `9F818101`)
  are encoded correctly. `SkipToTag` descends into constructed objects, as in SCUBA, so it finds a tag
  nested in a constructed sibling, and the end of the stream before the tag is an
  `EndOfStreamException`. From SCUBA 0.1.0.
- **`TlvOutputStream.WriteLength` declares the length of the open object**, as in SCUBA: an object
  completes when its value reaches that length, and an object of length 0 at the next tag or
  `WriteValueEnd`, so its siblings no longer end up inside it. It used to be ignored. From SCUBA
  0.1.0.
- **`CardFileInputStream` ignores data beyond the requested length**, which a file system could
  return past the end of the file; its error messages give the file and the offset. From SCUBA 0.1.0.
- **An APDU listener that throws no longer changes the outcome of a command.** Listeners are notified
  from a `finally` block, so an exception replaced the response or the exception of `Transmit` (and,
  for instance, prevented the fallback to short reads after a 6700). It is now logged as a warning.
  From JMRTD 0.8.10.
- **Truncated biometric data no longer makes a decoder loop forever or overflow.** Skipping the MAC
  or signature data object of a biometric information template, and positioning a split stream, looped
  forever when the stream ended early; an image length larger than the data threw an
  `OverflowException`. They now end with an `EndOfStreamException` (an `IOException`), and the image
  bytes are allocated as they arrive, not from the declared length. From JMRTD 0.8.10.
- **A malformed EF.CardAccess, EF.CardSecurity or EF.SOD throws an `IOException`.** The
  BouncyCastle exceptions for malformed ASN.1 (`Asn1ParsingException`, `InvalidCastException`, ...)
  escaped from `CardAccessFile`, `CardSecurityFile`, `SODFile` and `SignedDataUtil.ReadSignedData`;
  signed data is now parsed completely when read, so a malformed nested structure is found at once.
  `SignedDataUtil.GetContent` returns `null` when the content is not an octet string. From JMRTD
  0.8.10.
- **A DG15 whose key cannot be decoded, or an empty DG15, can be encoded again.** The bytes read are
  kept and written back; two such files are equal when their bytes are. A data group of length 0 read
  from the input no longer recomputes its length by encoding itself. From JMRTD 0.8.10.
- **A TD1 MRZ whose optional data starts with a filler no longer throws** when the document number
  check digit is a filler (extended document number); the fields stay as read. From JMRTD 0.8.10.
- **A malformed card verifiable certificate throws an `IOException`** (`CardVerifiableCertificate.Parse`,
  `CVCertificateFactorySpi`), not an `ArgumentException` or `InvalidOperationException`; a malformed
  or truncated PACE response from the chip is a `CardServiceException`. From JMRTD 0.8.10.
- **`new MRZInfo(string)` checks the text.** Whitespace anywhere (not only line breaks) is ignored;
  the rest must be exactly 90 (TD1), 72 (TD2, MRV-B) or 88 (TD3, MRV-A) MRZ characters (`A-Z`, `0-9`,
  `<`), otherwise an `ArgumentException` is thrown. Such text used to be accepted but could not be
  written back. **Extended document numbers (TD1, TD2) are read and written consistently:** a
  remainder that fills the optional data field no longer throws "Argument too wide", optional data
  after the extension is kept, a single character after a filler check digit is optional data, and
  the 9 principal characters keep their fillers. From JMRTD 0.8.10.
- **An empty or malformed DG14 and a DG1 whose MRZ is not 90, 72 or 88 characters throw an
  `IOException`** (an empty DG14 threw a `NullReferenceException`; an MRZ of another length was read
  beyond its declared length and could not be encoded again). PACE with integrated mapping fails with
  a `CardServiceProtocolException` on a chip nonce that is not 128, 192 or 256 bits. From JMRTD 0.8.10.
- **A protected 6700 under secure messaging put the terminal out of step with the chip.** When a chip
  processed a long READ BINARY under secure messaging and answered with a protected 6700 (both send
  sequence counters move on, ICAO Doc 9303-11, 9.8.3), the response was not unwrapped and the file
  system then restored a copy of the wrapper from before the command: the next command had the wrong
  send sequence counter and the chip ended the session. Now, as in JMRTD 0.8.11, the secure messaging
  sender takes back only a command answered with a plain 67xx (`SecureMessagingWrapper.UndoWrap`), a
  protected 67xx is unwrapped and its MAC checked, and the file system keeps its wrapper and only
  switches to short reads. `PassportService.GetWrapper` returns the session's wrapper. This replaces the
  fix of 0.8.1-alpha for JMRTD bug #92, which upstream has now fixed the same way. A plain 6Fxx is no
  longer taken for a wrong length.

### Command-line tool

- A failed PACE says in which step and with which status word: a refused MSE:Set AT suggests that
  the document does not take this kind of access key (an Italian passport refuses a CAN), a failed
  last step that the access key is wrong. `explicitPaceParameters` is `null`, and left out of the
  text and XML output, when PACE was not used.
- **Revocation of the Document Signer certificate:** certificate revocation lists (`.crl`) in the
  `--csca` path are read and checked (signed by a trusted CSCA of the same name, the most recent one
  used); a revoked Document Signer fails with the new exit code **-46**, and `passiveAuthentication`
  has `revocation` and `revocationDetail`. CRLs are not downloaded.
- **A data group that cannot be read is no longer reported as not present.** Only an error status
  word from the chip (6A82, file not found) means not present; a read that fails otherwise (no
  answer, a wrong MAC, the card removed, also in the middle of the file) ends with exit code -30. Such
  a document used to be reported as valid, without that data group.
- The CSCA check ignores a key identifier extension it cannot decode (two Lithuanian CSCAs in the
  Italian master list have one) and matches on the name and the signature.
- In the DG14 information, `keyId` and `parameterId` are JSON numbers, as `paceParameterId`; they
  were strings.

The options and the output of the tool are reorganized, to make it a tool to verify documents as well
as to test the library. **The options are not compatible with 0.8.8-alpha.**

- **Output:** the result goes to stdout as human readable text (default), JSON (**`--output-json`**) or
  XML (**`--output-xml`**), with the same content in the three formats, also when reading stops early.
  Nothing else is printed unless **`--verbose`** is given, which writes the progress and the APDU trace
  to stderr.
- The result includes what is needed to report a document: the nMRTD version, the operating system and
  the reader; the card's **ATR**; the document code and issuing state (DG1) and the LDS and Unicode
  versions (EF.COM); the PACE and Chip Authentication protocol names next to their object identifiers,
  the PACE parameter id, and the Chip and Active Authentication key algorithms and sizes.
- **`--include-information`** adds the parsed information of each data group: the MRZ (DG1), the
  face records (DG2, ISO/IEC 19794-5 or 39794-5), the displayed images (DG5 to DG7), the additional
  personal and document details (DG11, DG12), the security infos (DG14) and the Active Authentication
  key (DG15). Images are in Base64 with their MIME type.
- **`--include-raw`** adds each data group's bytes in Base64.
- **`--share`** leaves out everything that identifies the holder or the document (names, numbers,
  dates, images, certificate names) and keeps what is useful to understand the result (environment,
  document type, protocols, algorithms, data group presence and hash checks, the outcome of every
  check): two runs with `--share`, one with PACE and one with BAC, are enough to report a document.
- **`--pace`** uses PACE only; **`--bac`** uses BAC only; without them the tool uses PACE and falls
  back to BAC as before.
- **`--skip-passive-authentication`** does not read EF.SOD.
- **Exit codes:** `0` when the document was read and every check passed, and a negative code for each
  problem: invalid arguments (`-1`), missing access key (`-2`), CSCA certificates not loaded (`-3`),
  reader not found (`-10`), card not connected (`-11`), PACE not available (`-20`), PACE failed
  (`-21`), BAC failed (`-22`), communication error (`-30`), unexpected error (`-31`), and the failed
  security checks: data group hash mismatch (`-40`), invalid EF.SOD signature (`-41`), Document Signer
  not trusted (`-42`), Chip Authentication failed (`-43`), Active Authentication failed (`-44`), key not
  covered by EF.SOD (`-45`). The result lists every failed check with its code.
- **Removed:** `--json` (now `--output-json`), `--out` (the images are in the result with
  `--include-information`), the interactive prompts for the access key, and the hex dumps of the data
  groups.
- An EF.SOD whose content does not match its signed message digest is now reported as an invalid
  signature, not as an error, and so is an EF.SOD that cannot be parsed (exit code -41, with the
  reason). A malformed EF.CardAccess counts as no PACE (BAC with the MRZ access key).

### Documentation

- **CLI.md:** complete documentation of the command-line tool (options, each step, the failed checks,
  exit codes, every output field, `--share`, Native AOT, troubleshooting). The README keeps a short
  introduction.

## 0.8.8-alpha (2026-11-23)

### Fixed

- **`Util.ToSubjectPublicKeyInfo` lost the subgroup order q of DH keys.** It wrote PKCS #3 parameters
  (p, g, l) under the X9.42 `dhpublicnumber` identifier. It now writes an X9.42 key (p, g, q) when the key
  has q and a PKCS #3 `dhKeyAgreement` key otherwise, as `ChipAuthenticationPublicKeyInfo` already did
  since 0.8.3-alpha; both now share this code.
- **`Util.DeriveKey` with the cipher name `3DES`, or a cipher name in lower case, always threw.** It
  accepts these names, but the digest choice compared the names exactly (as in JMRTD) and rejected them.

### Command-line tool

- **`--csca <path>`** checks that the Document Signer certificate of EF.SOD was issued by a trusted
  Country Signing CA, from certificate files (`.cer`/`.crt`/`.der`/`.pem`), an ICAO CSCA master list
  (`.ml`) or a folder of them. Candidates are matched by issuer name and authority key identifier, and
  each CSCA key with that name is tried. Validity dates are reported, not enforced; master list
  signatures and revocation are not checked.
- **Active Authentication**: when DG15 is present the tool sends a random challenge as its last step
  and verifies the signature with the DG15 key (RSA ISO/IEC 9796-2 with implicit SHA-1 or an explicit
  trailer, ECDSA with the hash named in DG14).
- **`--json`** writes the results as JSON to stdout (access protocol, MRZ, data groups and hash checks,
  saved files, Passive, Chip and Active Authentication); all other output goes to stderr. It works in
  the Native AOT build. For Chip and Active Authentication, `keyAuthenticated` tells whether the key is
  covered by a valid EF.SOD signature, and an Active Authentication that could not be completed is
  reported as `error`, apart from a wrong signature (`failed`). Errors before the card is read are
  reported in the JSON too, and an unexpected error ends with exit code 3 instead of a crash.
- DG2 face images in the ISO/IEC 39794-5 format are now saved too; only ISO/IEC 19794-5 faces were.
- The reading flow moved into `DocumentReader`, which the tests run on the simulated chip.

### Documentation

- **README:** the command-line tool section covers `--csca`, `--json` and Active Authentication, and
  the tested documents table has an Active Authentication column.

## 0.8.7-alpha (2026-11-23)

### Fixed

- **An ISO/IEC 19794-5 face image with feature points never equalled a decoded copy of itself.**
  `FaceImageInfo.FeaturePoint` had no `Equals`/`GetHashCode` (as in JMRTD), so the feature points were
  compared by identity. They are now compared by value.
- **The right writer's palm** (ISO/IEC 19794-4 finger position 22) mapped to a CBEFF biometric subtype
  without the "right" bit, unlike every other right-hand position (a slip copied from JMRTD).

### Documentation

- **README:** the .NET and Native AOT badges link to the .NET support policy and to the Native AOT
  documentation. The `<picture>` wrapping of 0.8.6-alpha showed as raw HTML on nuget.org, which does
  not render HTML in package READMEs.
- **Package description** reworded: reading with contactless PC/SC readers, ISO/IEC 19794 and 39794
  biometrics, Native AOT compatible.

## 0.8.6-alpha (2026-11-23)

### Added

- **`PaceParameters.Resolve(paceInfo, securityInfos)`** finds the static domain parameters to pass to
  `DoPace` for a `PACEInfo` from EF.CardAccess: standardized parameters for parameter ids 0 to 31, or
  the explicit parameters of the matching `PACEDomainParameterInfo` for a proprietary parameter id
  (32 and up) or none (ICAO Doc 9303-11, BSI TR-03110-3). An nMRTD addition, not part of JMRTD.
- **CLI:** PACE now also works with documents whose EF.CardAccess carries explicit domain
  parameters. Before, the CLI fell back to BAC when the `PACEInfo` had no parameter id, and stopped with
  an error on a proprietary parameter id.

### Fixed

- **Equal `PADDataBlock`s and `StandardBiometricHeader`s could have different hash codes.** Their
  `GetHashCode()` hashed the PAD challenges and the header values (byte arrays) by array identity, as
  JMRTD does in Java, while `Equals` compares them by content; hash-based collections (`HashSet`,
  `Dictionary`) could then hold or miss equal blocks, including the face, finger and iris data blocks
  that contain them. The byte arrays are now hashed by content.
- **Equal `FaceImageCaptureDeviceBlock`s and DG5/DG6/DG7 files could have different hash codes** (a
  porting error, not in JMRTD): their `GetHashCode()` used the hash of a .NET `List`, which is per
  instance, while Java's `List.hashCode()` is content-based. This also affected `FaceImageDataBlock`
  and `DG2File` hash codes for ISO/IEC 39794 faces with a capture device. Lists are now hashed by
  content.
- **Explicit EC domain parameters** built in memory (rather than read from bytes) are now accepted by
  `PACEDomainParameterInfo.GetParameters()`; the parser cast the ASN.1 elements instead of converting
  them.

### Documentation

- **README:** a table of contents, a link to [DOCUMENTATION.md](DOCUMENTATION.md), an updated status
  note on testing, and the .NET and Native AOT badges no longer link to their own image.

## 0.8.5-alpha (2026-11-22)

### Fixed

- **`PACEDomainParameterInfo.GetParameters()` always threw.** It compared the PACE protocol identifier
  with the key algorithm identifiers (`ecPublicKey`, `dhpublicnumber`), which can never match, so
  explicit PACE domain parameters from EF.CardAccess could not be used. It now looks at the algorithm
  identifier of the domain parameters: explicit EC parameters become `ECDomainParameters`, and X9.42
  DH parameters (p, g, q), which were not implemented, become `DHParameters`.

## 0.8.4-alpha (2026-11-22)

### Packaging

- **Debugging support in the NuGet package.** The DLLs now embed their PDB (symbols and compiler
  flags) and Source Link information pointing at the exact GitHub commit, so a debugger can step into
  nMRTD's sources. Release builds are deterministic CI builds (normalized source paths). This clears
  the "Source Link", "Deterministic" and "Compiler Flags" warnings of NuGet Package Explorer.

## 0.8.3-alpha (2026-11-22)

### Fixed

- **DH Chip Authentication keys in DG14 kept their subgroup order q only until re-encoded.** A DH
  public key whose domain parameters include q is now written as an X9.42 `dhpublicnumber` key (RFC
  3279: p, g, q and the optional j and validation parameters), the form TR-03110 and ICAO Doc 9303-11
  refer to. Before, `ChipAuthenticationPublicKeyInfo` always wrote PKCS #3 parameters (p, g, l):
  q was dropped, so the decoded key no longer equalled the original, and a DG14 read from
  an X9.42 encoding was written back with the `dhpublicnumber` identifier but PKCS #3 parameters, which
  did not decode to the same key. DH keys without q are still written as PKCS #3 `dhKeyAgreement`.

## 0.8.2-alpha (2026-11-22)

### Changed

- **SCUBA's test countries are recognized.** `Country.GetInstance` and `Country.GetInstanceByAlpha2`
  now resolve `UTO`/`UT` (Utopia), `XBP`/`BP` and `XDV`/`DV`, like SCUBA's `TestCountry`, which JMRTD
  looks up after the ISO codes. A CV certificate reference such as `UTDVCS00001` now yields Utopia
  instead of the unknown-country placeholder, and MRZ data with `UTO` (the ICAO specimen country)
  resolves too.
- **Taiwan is named "Taiwan"**, the name SCUBA's `Country.getInstance` returns for `TWN`/`TW`.
- **`SecurityInfo.GetInstance` wraps every parse failure** as `ArgumentException("Malformed input
  stream.")`, as JMRTD does; Bouncy Castle's own `ArgumentException` used to pass through unwrapped.
  The original exception is kept as `InnerException`.

### Fixed

- **DG2, DG3 and DG4 files can be decoded on several threads at once.** Each data group shared one
  static `ISO781611Decoder` (as in JMRTD), which keeps the encoding type of the last biometric data
  block it read; two concurrent decodes of ISO 19794 and ISO 39794 files could report each other's
  encoding type. `GetDecoder()` now returns a new decoder on every call (the stateless per-tag block
  decoders are still shared).

## 0.8.1-alpha (2026-11-22)

### Fixed

- **Secure messaging was lost after the short-read fallback with short file identifiers** *(upstream
  JMRTD bug, fixed in nMRTD)*. When a card rejects a long READ BINARY with a wrong-length status,
  `DefaultFileSystem` retries with shorter reads and restores the secure messaging wrapper saved before
  the failed command. Only the file identifier path saved it (JMRTD `DefaultFileSystem.java:403`, not
  `:421`), so with short file identifiers, which `PassportService` enables by default, the wrapper
  restored after BAC or PACE was the one from before authentication (`null`) and the next READ BINARY
  was sent without secure messaging; the card then ended the session. Both paths now save it.
  Reported upstream as [JMRTD bug #92](https://sourceforge.net/p/jmrtd/bugs/92/).
- **PACE with AES over an existing secure channel kept the old send sequence counter** *(upstream
  JMRTD bug, fixed in nMRTD)*. After PACE, secure messaging restarts with the new keys and a send
  sequence counter of 0 (TR-SAC 4.6, Doc 9303-11), as the 3DES branch and Chip Authentication already
  did; the AES branch kept the previous channel's counter (JMRTD `PACEProtocol.java:338`), so PACE run
  after BAC failed on the next command. A first PACE, with no previous channel, was not affected.
  Reported upstream as [JMRTD bug #93](https://sourceforge.net/p/jmrtd/bugs/93/).

### Documentation

- **README:** a section on the command-line tool (what it does, options, examples, personal data
  warning, Native AOT publishing) and a table of the documents tested so far (Italian CIE 3.0 and
  Italian passport) with the BAC, PACE, Passive Authentication and Chip Authentication results. The
  target framework badge now shows .NET 6 | 8 | 10.

## 0.8.0-alpha (2026-11-21)

### Changed

- **Target `net6.0`, `net8.0` and `net10.0`.** `net8.0` is back (it was dropped in 0.6.0-alpha) so that
  .NET 8 and 9 apps get an AOT-compatible build: the `net8.0` and `net10.0` builds are marked
  `IsAotCompatible` and checked by the AOT and single-file analyzers, with no warnings, and the CLI
  publishes as a Native AOT executable on both. The `net6.0` build is unchanged and still covers
  .NET 6 and 7 apps. .NET 8 is out of support; the target is kept for AOT consumers. The tests run
  on all three frameworks, and the Native AOT CLI (`net8.0`) was checked on an Italian CIE 3.0.
- **Chip Authentication takes the key ID type used by DG14.** `ChipAuthenticationInfo.GetKeyId()` and
  `ChipAuthenticationPublicKeyInfo.GetKeyId()` return `Org.BouncyCastle.Math.BigInteger`, like
  `PACEInfo.GetParameterId()` and `DoPace`, but `DoEACCA` took a `System.Numerics.BigInteger`, so
  callers had to convert. `AbstractMRTDCardService`/`PassportService.DoEACCA`, `EACCAProtocol.DoCA`
  and `SendPublicKey`, `IApduLevelEacCACapable.SendMseSetAtIntAuth` and `EACCAResult.KeyId` now use
  `Org.BouncyCastle.Math.BigInteger`, and the key ID is encoded with `Util.I2os`, as in JMRTD. An
  `[Obsolete]` `DoEACCA` overload still accepts a (non-nullable) `System.Numerics.BigInteger`; code that
  passes a nullable `System.Numerics.BigInteger?` or implements `IApduLevelEacCACapable` needs updating.

### Fixed

- **"No response APDU" now keeps its cause.** When sending a READ BINARY failed (for example the
  reader stopped getting answers from the card), `ReadBinaryAPDUSender` discarded the exception, as
  JMRTD does, and only reported "No response APDU". The original exception is now its inner
  exception and part of its message. The status word stays unset, so `DefaultFileSystem` reacts to
  it as before.

### CLI

- **RSASSA-PSS EF.SOD signatures are verified**, using the hash, MGF1 hash and salt length from the
  signer info (`SODFile.GetDigestEncryptionAlgorithm()` only gives the generic "SSAwithRSA/PSS").
  Verified on an Italian CIE 3.0 (RSASSA-PSS, SHA-512).
- **Chip Authentication** runs after Passive Authentication when DG14 offers it, and is checked by
  reading EF.COM with the new session keys. Verified with DH keys on an Italian CIE 3.0 (2048 bit)
  and an Italian passport (1024 bit).
- **`--bac`** skips PACE and uses BAC with the MRZ access key.

## 0.7.1-alpha (2026-11-21)

### Fixed

- **Links in the package readme.** The README, which is also the NuGet package readme, linked to the
  CLI sample, the coverage settings and the license with paths relative to the repository, which do
  not resolve on nuget.org. They now point to the files on GitHub.

### Internal

- **More tests** (79 in total): a signed EF.SOD that reads back and whose signature verifies, with a
  tampered data group hash detected; EF.CardAccess read from a simulated card through
  `PassportService`; an extended READ BINARY response (DO'53' with a long-form length); errors in
  `CardFileInputStream`; invalid CV certificate dates; and round trips of `CardSecurityFile`, DG11
  and `DisplayedImageInfo`.

## 0.7.0-alpha (2026-11-21)

This release comes from a file-by-file review of nMRTD against JMRTD (at upstream commit
`2c08440a`) and SCUBA. The core protocols (secure messaging, BAC, PACE, EAC, AA) were confirmed
against the ICAO Doc 9303-11 worked examples; the problems below were found elsewhere, and most of
them date back to the initial port.

### Fixed

- **`DG14File` read from a document was always empty.** The stream constructor reset the set of
  security infos after the base constructor had parsed it, so no Chip Authentication, Terminal
  Authentication or Active Authentication info was ever returned.
- **CV certificate dates used the wrong encoding.** TR-03110-3 encodes the effective and expiration
  dates (tags `5F25`, `5F24`) as 6 bytes of unpacked BCD; the port used 3 bytes of packed BCD.
  Parsing any real CVCA, DV or IS certificate failed, so Terminal Authentication was unusable, and
  certificates built by `CVCertificateBuilder` were malformed. Verified with the EJBCA-generated
  certificates in the JMRTD repository: they parse, re-encode byte for byte, and the chain
  (including a link certificate) verifies. **Certificates built with nMRTD 0.6.1-alpha or earlier
  have 3-byte dates and no longer parse.**
- **A `DG12File` built from data was encoded with the DG11 tag.** `DG11File`/`DG12File` hid
  `GetTag()` instead of overriding it; JMRTD overrides it and writes `6C`. The comment and
  `DOCUMENTATION.md`, which described the wrong tag as inherited from JMRTD, are corrected.
- **`CardFileInputStream` truncated files and could read the wrong file.** When a card rejected a
  long READ BINARY, `DefaultFileSystem` lowered its read length and returned no bytes so that the
  read would be retried; the stream treated that as the end of the file. The stream also used
  whatever file was selected when it first read. It now binds to the selected file when it is
  created (path and length), re-selects it before reading if needed, retries empty reads, and runs
  select-and-read under a lock on the file system, as SCUBA does. It can now throw
  `CardServiceException` at creation if no file is selected.
- **`DG15File.GetEncoded()` threw `NullReferenceException` for RSA keys**, and a DG15 with a named EC
  curve did not re-encode to the bytes read. A DG15 read from a document now writes back the bytes it
  read; one built from a key uses BouncyCastle's `SubjectPublicKeyInfoFactory`.
- **`PaceProtocol.DoPace` with a plain `BacKey` failed** before sending any APDU (key reference 0).
  As in JMRTD, a key without a PACE key reference now uses the MRZ reference.
- **Wrapped `CardServiceException`s lost the card's status word.** `CardServiceException(message,
  cause)` now takes the status word from the cause, as SCUBA does, so the
  `CardServiceProtocolException`s thrown by PACE, BAC and EAC carry it (for example `63Cx` for a
  wrong CAN).

### Changed

- **The ISO/IEC 39794 block types are public, as in JMRTD.** A DG2, DG3 or DG4 encoded per ISO/IEC
  39794 could be read, but its images and metadata could not be reached from outside the library.
  The block types, their nested types, `FingerImagePositionCode`, `FaceImageLandmarkCoordinates`,
  `GetRepresentationBlocks()`, `GetVersionBlock()`, the build-from-parts constructors of the face
  and finger data blocks, and the decoding constructors that are public in JMRTD are now public.
  The other decoding constructors, the decoders, `ISO39794Util` and the encoding methods stay
  internal, as they are package-private in JMRTD.

### Internal

- Internal callers no longer use obsolete APIs: the BouncyCastle 2.x names (`Issuer`,
  `SignatureAlgorithm`, `SignedAttrs`, `Signature`) replace the obsolete ones, internal callers of
  the obsolete `SecurityInfo.GetDERObject()` and `PACEDomainParameterInfo.ToECDomainParameters()` go
  through internal helpers, and the explicit EC parameters parser builds `FpCurve` with order and
  cofactor.
- `AbstractImageInfo` no longer ports JMRTD's `SplittableInputStream` path, which is dead upstream
  (its setup code is commented out).
- Smaller cleanups: unambiguous and resolvable `cref`s, an explicit unsigned byte in the READ BINARY
  length parser, `new` on `DG11File.TAG_LIST_TAG`, and awaited error output in the CLI.
- **New `nMRTD.Tests` project** (xUnit, `net6.0` and `net10.0`): 65 tests for secure messaging, BAC,
  AA, PACE, MRZ, utilities, LDS round trips, CV certificates (including the EJBCA chains from the
  JMRTD repository), `CardFileInputStream` and ISO/IEC 39794, with a regression test for each fix
  above. Code coverage is collected with coverlet in OpenCover format. The library grants the test
  assembly access to its internals (`InternalsVisibleTo`) in unsigned builds only; the signed
  release build does not.

## 0.6.1-alpha (2026-11-21)

### Fixed

- **Document all parameters of the `SODFile` constructors.** Four constructors documented only some
  of their parameters (compiler warning CS1573); the descriptions follow the upstream JMRTD javadoc.

## 0.6.0-alpha (2026-11-21)

### Changed

- **Target `net6.0` and `net10.0` (instead of `net6.0` and `net8.0`).** .NET 8 reached end of
  support on November 10, 2026; .NET 10 is the current LTS release. Apps on .NET 6, 7, 8, and 9
  keep working: NuGet picks the `net6.0` build for them. Apps on .NET 10 and later get the
  `net10.0` build, which is the one marked AOT-compatible (`IsAotCompatible`, AOT and single-file
  analyzers); the CLI is published as a Native AOT executable from `net10.0`. Building nMRTD now
  requires the .NET 10 SDK (or later).

## 0.5.0-alpha (2026-11-21)

**JMRTD upstream alignment status:** nMRTD has been reviewed against upstream JMRTD up to commit
`2c08440a` ("Fixed trivial bugs and spelling errors", 2026-10-22 17:16), the latest commit on the
upstream `jmrtd-jmrtd` repository as of this review. All 15 commits after `277cd364` have been
evaluated for applicability to nMRTD. The applicable changes were verified with a throwaway
harness that ports the tests upstream added in these commits (secure messaging unwrap hardening
for 3DES and AES, BAC, PACE DH/ECDH mapping and public key validation, the PACE public key data
object, AA, TD2 MRZ, `Util`), plus the ICAO Doc 9303 Part 11 Appendix D BAC vectors.

### Security

- **Secure messaging: check the MAC before decrypting the response** *(ported from JMRTD)*.
  `SecureMessagingWrapper.Unwrap` used to decrypt DO'87/DO'85 while parsing, and only then check
  the MAC. It now parses all data objects first, checks the MAC (also failing when DO'8E is
  missing), and decrypts last. Unknown data objects are now skipped by their length (their value
  used to be parsed as further data objects), DO'8E must be the last data object, the MAC input is
  computed from the actual MAC length (8 or 16 bytes) instead of a hard-coded 8, and the MAC is
  compared in constant time (`CryptographicOperations.FixedTimeEquals`). Lengths are bounds-checked
  and long-form lengths are limited to 1 to 3 length bytes. Ported from upstream JMRTD commits
  `5329b2506a4c36f85a2acf0c7b26666622727486`, "Secure messaging: check the MAC before decrypting
  the response, ...", and (the length checks) `73c7c92f5b1ff4130d40dd433ffcce2f564ef2c7`; the tests
  of `3f79496b78be8b10baa574fbd51da9e105685e5a` (AES unwrap hardening) were used for verification.

- **BAC: verify the PICC's `EXTERNAL AUTHENTICATE` response** *(ported from JMRTD)*.
  `BACAPDUSender.SendMutualAuth` now checks the checksum M_IC on the PICC's cryptogram before
  decrypting it, and checks that the PICC returned RND.IFD (Doc 9303 Part 11, 4.3.1, step 4), both
  in constant time. The retry with Le = 0 now also null-checks its response. Ported from upstream
  JMRTD commit `f2eaee4541a67894fec824c1fcd50fc1c2091ac0`.

- **PACE with DH: validate the PICC's public values and the mapped generator** *(ported from
  JMRTD)*. The PICC's DH public values (mapping and ephemeral) are now validated as in RFC 2631,
  2.1.5 (in `[2, p - 1]` and, when q is known, in the subgroup of order q). PACE-GM
  (`MapNonceGMWithDH`) now rejects a mapped generator of 0 or 1 and keeps q in the mapped
  parameters (needed for that validation in the key agreement step). PACE-IM (`MapNonceImWithDH`)
  now requires q (with the previous fallback q = 1 the mapped generator was always 1), rejects a
  mapped generator of 1, and keeps q. PACE-GM with ECDH (`MapNonceGMWithECDH`) now throws when the
  mapped generator is the point at infinity or not a valid point (it used to be silently
  accepted). Ported from upstream JMRTD commits `242e89c4e5be8ae32c90c4a15ed0aff008655b7a`,
  `a199a6fcf967e1662084106ed4480b8a9b3a5b12`, and `73c7c92f5b1ff4130d40dd433ffcce2f564ef2c7`. The
  other half of `a199a6fc` (the PACE-IM ECDH cofactor multiplication, whose result upstream
  discarded) did not apply: nMRTD's `IcartPointEncode` already used the multiplied point.

### Fixed

- **PACE public key data object with domain parameters** *(ported from JMRTD)*.
  `PaceProtocol.EncodePublicKeyDataObject(..., isContextKnown: false)` now writes q (not the
  private value length l) in DH tag 82, and the EC base point in tag 84 as an uncompressed point
  (Doc 9303 Part 11, 9.4.1) instead of the bare concatenation of its coordinates. Unsupported keys
  and DH keys without q are rejected before anything is written. Ported from upstream JMRTD commit
  `7f476b2172c254152fe9be3dead4bc311e811062`.

- **TD2 composite check digit** *(ported from JMRTD)*. It is now computed over the fields as
  printed: a document number shorter than 9 characters is padded with fillers, and a document
  number longer than 9 characters continues in the optional data field (as TD1 already did).
  Ported from upstream JMRTD commit `bd0633f55c73bfd0fa29d5d0535399318f3ceaf6`.

- **Active Authentication: choose short or extended Le from the secure messaging pad length**
  *(ported from JMRTD)*. The largest signature that still fits a short response APDU is now 223
  bytes with AES secure messaging (231 with 3DES, as before). Ported from upstream JMRTD commit
  `bd0633f55c73bfd0fa29d5d0535399318f3ceaf6`.

- **`SELECT MF` without file identifier** *(ported from JMRTD)*. `SendSelectMf` now sends
  `00 A4 00 0C` without the `3F00` data field. Ported from upstream JMRTD commit
  `4b9bb6309f11e9d22aabf70f8f2afccd4c04e718`.

- **Biometric data fixes** *(ported from JMRTD)*. `FaceInfo` now copies only the bytes actually
  read when reconstructing a bare JPEG 2000 face image (it used to copy the whole 2048-byte buffer,
  padding the image with zeros), `FingerImageRepresentationBlock.GetMimeType()` now returns the
  MIME type of the image data format (it always returned `null`), and
  `IrisImageRepresentationBlock.ToString()` now prints the image data length (its null check was
  inverted). Ported from upstream JMRTD commit `2c08440a1df68b4b8f8d957165e580937f44e74f`.

- **Robustness** *(ported from JMRTD)*. `Util.Unpad` now throws a `CryptographicException` for
  input that is all zero bytes (it used to throw `IndexOutOfRangeException`), `Util.Os2ECPoint`
  rejects input that is not of odd length, and the random filler in an empty CBEFF data group now
  comes from `RandomNumberGenerator`. Ported from upstream JMRTD commit
  `73c7c92f5b1ff4130d40dd433ffcce2f564ef2c7`.

### Changed

- **"Tranceive" is now spelled "transceive"** *(ported from JMRTD)*. The old public names are kept
  as `[Obsolete]` aliases, as upstream did with `@Deprecated`:
  `PassportService.NormalMaxTranceiveLength`, `PassportService.ExtendedMaxTranceiveLength`,
  `PassportService.GetMaxTranceiveLength()`, and `SecureMessagingWrapper.MaxTranceiveLength`. The
  misspelled `GeImageData()` of `FingerImageRepresentationBlock` and
  `IrisImageRepresentationBlock` is now `GetImageData()`, also with an `[Obsolete]` alias.
  Constructor and method parameter names were renamed too, which only affects callers using named
  arguments. Ported from upstream JMRTD commit `2c08440a1df68b4b8f8d957165e580937f44e74f`.

### Not applicable

- `3b64745a4f834a19d79e6ec3cc21d642fa7cca76`, "Bump BC to 1.86": a Maven dependency of the Java
  BouncyCastle provider; nMRTD uses BouncyCastle.Cryptography for .NET, versioned independently.
- `20841a132e5c4d4c3abaeb30d0ab373e94ff8f2c`, "Version 0.8.9": a Maven version bump.
- `ef635cfd147458ef3552fe9e05bc012733b4c11c`, "Use spdx.org compliant license identifier": a
  `pom.xml` change; nMRTD's source files already carry `SPDX-License-Identifier: LGPL-3.0-or-later`.
- `4da6e5945da0a99aa4564d1c5b535c68159447e9`, "DG12: date and time of personalization in 24 hour
  format": `DG12File` already used `yyyyMMddHHmmss`; the `BACKey` `synchronized` removal has no
  counterpart.
- `ab97c153510a82405a26ffa5479e3e0499e31ebc`, "Try-with-resources instead of closing in finally.
  StandardCharsets instead of charset names.": Java resource handling and named charsets only;
  nMRTD already uses `using` and explicit `Encoding` instances.
- From `73c7c92f`, the locale and charset changes did not apply: nMRTD already uses
  `ToUpperInvariant()` and explicit encodings, and builds with `InvariantGlobalization`. From
  `2c08440a`, the `FaceImageCaptureDeviceSpectral2DBlock.equals` fix (boxed `Boolean` compared by
  reference) did not apply: C# compares `bool?` by value.

## 0.4.1-alpha (2026-09-01)

### Added

- **Set the NuGet package icon.** The `nMRTD` package now carries `nMRTD.png` as its icon
  (`PackageIcon`), packed alongside the existing `LICENSE` and `README.md`.

## 0.4.0-alpha (2026-09-01)

**JMRTD upstream alignment status:** nMRTD has been reviewed against upstream JMRTD up to commit
`277cd364` ("Version 0.8.8", 2026-08-26 16:53), the latest commit on the upstream `jmrtd-jmrtd`
repository as of this review. Every commit up to and including that one has been evaluated for
applicability to nMRTD.

### Internal

- **Align `Util.Pad`, `Util.Os2i`, `Util.I2os`, and `SecureMessagingWrapper.CheckMac` with upstream
  performance improvements** *(ported from JMRTD)*. No functional/behavioral change: verified via a
  randomized cross-check (1300+ cases, including zero, power-of-256 boundaries, and both
  under-and-over-sized fixed lengths) confirming the new implementations are byte-for-byte identical
  to the previous ones.
  - `Util.Pad`: precomputes the padded length and does a single `Array.Copy`, instead of appending
    to a `MemoryStream` byte-by-byte.
  - `Util.Os2i`: builds the result directly via `new BigInteger(1, bytes)`, instead of an explicit
    `Multiply`/`Add` loop over each input byte.
  - `Util.I2os(BigInteger, int)`: derives the output from `val.ToByteArray()` via `Array.Copy`,
    instead of an explicit `Mod`/`Divide` loop over each output byte.
  - `Util.I2os(BigInteger)`: sizes the output from `val.BitLength`, instead of
    `val.ToString(16).Length` (mathematically equivalent for non-negative integers, but avoids a
    string allocation).
  - `SecureMessagingWrapper.CheckMac`: feeds the send sequence counter and the padded response data
    to the MAC via two consecutive `BlockUpdate` calls, instead of concatenating them into an
    intermediate buffer first.

  Ported from upstream JMRTD commit `de36540c58bd3badacc095639c32325acb934f80`, "Prefer arraycopy
  over ByteArrayOutputStream writing and other minor perf improvements", and commit
  `e5a69adc20b8217b05859855d7ef2bac9dd86f5e`, "Use bitLength()-based sizing instead of toString(16)
  in i2os".

  Two further upstream commits in this range were reviewed and found not applicable. Commit
  `4559ee00541d3c9ce9894b5272b3b6ad4b0a4444`, "Correct logger names", only renames
  `java.util.logging` logger categories (e.g. `"org.jmrtd"` to `"org.jmrtd.cert"`); nMRTD's
  `LogSource` (`nMRTD/Logging/LogSource.cs`) is deliberately independent of any such static,
  per-class logger registry -- every log call already takes an explicit `category` string, so this
  class of bug cannot occur by construction. Commit `277cd36445d63e037498dae2463cb44bd155f897`,
  "Version 0.8.8", is only a Maven `pom.xml` version bump; nMRTD has its own independent versioning.

## 0.3.0-alpha (2026-08-26)

This release was prompted by a review of six commits pushed to the upstream
[JMRTD](https://jmrtd.org/) Java project (the reference implementation nMRTD is ported from)
between August 25 and August 26, 2026. Two of the three changes below are direct ports of
upstream bug fixes; the third addresses the same underlying issue as an upstream fix but required
a different design due to platform differences between Java's JCA and BouncyCastle.Cryptography
(see below for details). The two upstream commits about improving Java's built-in object
serialization (`readObject`/`writeObject`, `transient` fields) were reviewed but found not
applicable: nMRTD does not implement any binary object-serialization mechanism, by design.

### Fixed

- **Fix personal number check digit generation in TD3 MRZ/DG1** *(ported from JMRTD)*.
  `'<'` is now used in place of a computed `'0'` for the TD3 personal-number check digit only
  when the personal number field itself is empty, per ICAO Doc 9303 Part 4 — not whenever the
  7-3-1 weighted checksum happens to come out to 0. Ported from upstream JMRTD commit
  `c3f29f195b9e89a9aadd28c14c280e225ef8c6c8`, "Fix preference of '<' over '0' when generating
  MRZ/DG1, which should be only for empty string"
  ([Bug #85](https://sourceforge.net/p/jmrtd/bugs/85/)); nMRTD carried the same defect (and the
  same `FIXME` comment) since the initial port.

- **Fix `Equals()`/`GetHashCode()` for `ActiveAuthenticationInfo`, `PACEDomainParameterInfo`, and
  `TerminalAuthenticationInfo`** *(ported from JMRTD)*.
  Their `Equals()` overrides previously re-encoded both sides to DER and compared the encoded
  bytes; they now compare the relevant fields directly, matching the pattern already used by
  `ChipAuthenticationInfo`, `ChipAuthenticationPublicKeyInfo`, and `PACEInfo`. Ported from upstream
  JMRTD commit `fd0be4826309b4b83e2a48a51e36ad4f5ee20067`, "Improve equals(), hashCode() for
  SecurityInfo and other data classes". This is not just a style cleanup: these three types are
  stored in `HashSet<SecurityInfo>` while parsing `EF.CardAccess`, `EF.CardSecurity`, and
  `EF.DG14`, so a fragile, encoding-based equality could cause incorrect deduplication of the
  security infos advertised by the chip.

### Added

- **Add a `TerminalKeySigner` extension point for EAC Terminal Authentication (EAC-TA), to
  support terminal keys backed by an HSM or smart card** *(adapted from JMRTD)*.
  Until now, `PassportService.DoEACTA`/`DoTA` required the terminal private key to always be
  supplied as an in-memory BouncyCastle `AsymmetricKeyParameter` — a type that inherently carries
  the raw private key material. There was no way to perform EAC-TA with a terminal key that lives
  on external, non-extractable key storage (an HSM, a smart card, a PKCS#11 token). Upstream JMRTD
  addresses the equivalent problem in commits `fedf00757aab1672d60ae8dd4572975701e2ca05` and
  `f6aa31ff16a04853c0d27ecb7e9e5063afedb668`, "Fix EAC-TA with HSM backed private key"
  ([Bug #45](https://sourceforge.net/p/jmrtd/bugs/45/)), by avoiding an unnecessary extraction of
  the private key's raw scalar and adding an optional JCA `Provider` parameter so signing can be
  delegated to a provider backed by external key material. BouncyCastle.Cryptography has no
  equivalent pluggable-provider abstraction, so this fix could not be ported as-is: nMRTD closes
  the same gap with a different, .NET-idiomatic design. `DoEACTA`/`DoTA` now accept two new
  optional parameters, `TerminalKeySigner? terminalKeySigner` and `ECDomainParameters?
  terminalKeyEcDomainParameters`. When `terminalKeySigner` is supplied, it is invoked to produce
  the raw signature over the EAC-TA challenge instead of using an in-memory BouncyCastle key — for
  example, backed by .NET's own `ECDsa`/`RSA` types, which can themselves be CNG- or PKCS#11-backed
  and never export the private key. For an ECDSA terminal certificate,
  `terminalKeyEcDomainParameters` supplies the terminal key's *public* curve parameters (never the
  private scalar) so the raw ECDSA signature length can still be computed. Both parameters are
  optional and appended at the end of the existing parameter lists, so this change is fully
  backward compatible with existing callers that pass an in-memory `terminalKey`.


## 0.2.0-alpha (2026-08-23)

First released version of the porting of [JMRTD](https://jmrtd.org/).
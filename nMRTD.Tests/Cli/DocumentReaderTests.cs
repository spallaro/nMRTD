using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Icao;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;
using nMRTD.SmartCards;
using nMRTD.Cli;
using nMRTD.Lds;
using nMRTD.Lds.Icao;
using nMRTD.Tests.Helpers;
using nMRTD.Verification;
using static nMRTD.Tests.EndToEnd.EndToEnd;

namespace nMRTD.Tests.Cli;

/// <summary>The command-line tool's reading flow (<see cref="DocumentReader"/>) on the simulated chip, and the
/// exit code each outcome gives.</summary>
public sealed class DocumentReaderTests
{
    private static readonly AccessCredentials Mrz =
        new(AccessKeyMode.Mrz, new BacKey(SimulatedDocument.DocumentNumber, SimulatedDocument.DateOfBirth, SimulatedDocument.DateOfExpiry), null);

    private static readonly AccessCredentials WrongMrz =
        new(AccessKeyMode.Mrz, new BacKey(SimulatedDocument.DocumentNumber, SimulatedDocument.DateOfBirth, "301231"), null);

    private static readonly AccessCredentials Can = new(AccessKeyMode.Can, null, SimulatedDocument.Can);

    /// <summary>Reads the chip as the tool does, catching a <see cref="ReadFailure"/> into the report.</summary>
    internal static (ReadReport Report, StringWriter Log) Run(SimulatedChip chip, AccessCredentials credentials,
        AccessMode mode = AccessMode.Auto, bool skipPassiveAuthentication = false, CscaTrustStore? trustStore = null)
    {
        var log = new StringWriter();
        var reader = new DocumentReader(Open(chip, isSfiEnabled: true), log) { TrustStore = trustStore };
        try
        {
            reader.Read(credentials, mode, skipPassiveAuthentication);
        }
        catch (ReadFailure e)
        {
            reader.Report.FailureExitCode = e.ExitCode;
            reader.Report.Error = e.Message;
        }
        return (reader.Report, log);
    }

    private static SimulatedDocument WithPace()
    {
        var document = new SimulatedDocument();
        document.Pace.Add(new SimulatedChip.PaceSupport(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 13));
        return document;
    }

    [Fact]
    public void BacDocumentIsReadAndPassesEveryCheck()
    {
        (ReadReport report, StringWriter log) = Run(new SimulatedDocument().Build(), Mrz);

        Assert.Equal("BAC", report.AccessProtocol);
        Assert.Equal("3B80800101", report.Atr);
        Assert.Equal([1, 2], report.DataGroups.Where(d => d.Present == true).Select(d => d.Number));
        Assert.All(report.DataGroups.Where(d => d.Present == true), d => Assert.Equal("match", d.Hash));
        Assert.DoesNotContain(report.DataGroups, d => d.Number is 3 or 4); // need Terminal Authentication
        Assert.Equal("valid", report.PassiveAuthentication.Signature);
        Assert.Equal("not-checked", report.PassiveAuthentication.Csca);
        Assert.Equal("not-available", report.ChipAuthentication.Status);
        Assert.Equal("not-available", report.ActiveAuthentication.Status);
        // Without Chip Authentication EF.COM is read on its own.
        Assert.Equal("P", report.Document.DocumentCode);
        Assert.Equal("UTO", report.Document.IssuingState);
        Assert.NotNull(report.Document.LdsVersion);
        Assert.NotNull(report.Document.UnicodeVersion);
        Assert.Null(report.PaceProtocolName);
        Assert.Empty(report.FailedChecks());
        Assert.Equal(ExitCodes.Success, report.ExitCode());
        Assert.Contains("BAC completed.", log.ToString());
    }

    [Fact]
    public void PaceAndChipAuthentication()
    {
        SimulatedDocument document = WithPace();
        document.ChipAuthenticationKeys.Add(new SimulatedChip.CaKey(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128, SimulatedDocument.GenerateEc(13), 1));

        (ReadReport report, _) = Run(document.Build(), Can);

        Assert.Equal("PACE", report.AccessProtocol);
        Assert.Equal(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, report.PaceProtocol);
        Assert.Equal("id-PACE-ECDH-GM-AES-CBC-CMAC-128", report.PaceProtocolName);
        Assert.Equal(13, report.PaceParameterId);
        Assert.Equal("succeeded", report.ChipAuthentication.Status);
        Assert.Equal("id-CA-ECDH-AES-CBC-CMAC-128", report.ChipAuthentication.ProtocolName);
        Assert.StartsWith("EC", report.ChipAuthentication.PublicKey);
        Assert.NotNull(report.Document.LdsVersion); // EF.COM, read by Chip Authentication
        Assert.True(report.ChipAuthentication.KeyAuthenticated);
        Assert.Equal(ExitCodes.Success, report.ExitCode());
    }

    [Fact]
    public void BacModeSkipsPace()
    {
        (ReadReport report, _) = Run(WithPace().Build(), Mrz, AccessMode.Bac);

        Assert.Equal("BAC", report.AccessProtocol);
    }

    [Fact]
    public void AutoModeFallsBackToBacWithTheMrz()
    {
        (ReadReport report, StringWriter log) = Run(new SimulatedDocument().Build(), Mrz);

        Assert.Equal("BAC", report.AccessProtocol);
        Assert.Contains("falling back to BAC", log.ToString());
    }

    [Fact]
    public void PaceModeOnADocumentWithoutPaceFails()
    {
        (ReadReport report, _) = Run(new SimulatedDocument().Build(), Mrz, AccessMode.Pace);

        Assert.Equal(ExitCodes.PaceNotAvailable, report.ExitCode());
        Assert.Null(report.AccessProtocol);
    }

    [Fact]
    public void CanOnADocumentWithoutPaceFails() =>
        Assert.Equal(ExitCodes.PaceNotAvailable, Run(new SimulatedDocument().Build(), Can).Report.ExitCode());

    /// <summary>A wrong access key: the chip refuses the terminal's token in the last step of PACE.</summary>
    [Fact]
    public void WrongKeyFailsPace()
    {
        ReadReport report = Run(WithPace().Build(), new AccessCredentials(AccessKeyMode.Can, null, "654321")).Report;

        Assert.Equal(ExitCodes.PaceFailed, report.ExitCode());
        Assert.Contains("did not authenticate each other, status word 6300 (check the access key)", report.Error);
        Assert.Contains("PICC side exception in authentication token step", report.Error);
    }

    /// <summary>A refused MSE:Set AT (as an Italian passport answers to a CAN) suggests the kind of access key.</summary>
    [Fact]
    public void RefusedMseSetAtSuggestsTheKindOfAccessKey()
    {
        var refused = new CardServiceProtocolException("PICC side error in MSE:Set AT step", 0,
            new CardServiceException("Sending MSE:Set AT failed", 0x6A80));

        string message = DocumentReader.DescribePaceFailure(refused);

        Assert.StartsWith("PACE failed: the document refused MSE:Set AT, status word 6A80 (it may not accept this kind of access key", message);
        Assert.Equal("PACE failed (check the access key): no", DocumentReader.DescribePaceFailure(new CardServiceException("no")));
    }

    [Fact]
    public void WrongKeyFailsBac() =>
        Assert.Equal(ExitCodes.BacFailed, Run(new SimulatedDocument().Build(), WrongMrz).Report.ExitCode());

    [Fact]
    public void ChangedDataGroupIsAHashMismatch()
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.ApplicationFiles[PassportService.EF_DG2][^1] ^= 0x01;

        (ReadReport report, _) = Run(chip, Mrz);

        Assert.Equal("mismatch", report.DataGroups.Single(d => d.Number == 2).Hash);
        Assert.Equal([new FailedCheck(ExitCodes.HashMismatch, "DG2 hash does not match EF.SOD")], report.FailedChecks());
        Assert.Equal(ExitCodes.HashMismatch, report.ExitCode());
    }

    [Fact]
    public void SkippedPassiveAuthenticationChecksNothingAgainstEfSod()
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.ApplicationFiles[PassportService.EF_DG2][^1] ^= 0x01;

        (ReadReport report, _) = Run(chip, Mrz, skipPassiveAuthentication: true);

        Assert.Equal("skipped", report.PassiveAuthentication.Signature);
        Assert.All(report.DataGroups, d => Assert.Null(d.Hash));
        Assert.Equal(ExitCodes.Success, report.ExitCode());
    }

    [Theory]
    [InlineData("RSA-1024", false, "SHA-1")]
    [InlineData("RSA-2048", true, "SHA-256")]
    [InlineData("ECDSA", false, "SHA256withECDSA")]
    public void ActiveAuthenticationIsVerified(string keyKind, bool rsaSha256, string algorithm)
    {
        var document = new SimulatedDocument
        {
            ActiveAuthenticationKey = keyKind switch
            {
                "RSA-1024" => SimulatedDocument.RsaKey1024,
                "RSA-2048" => SimulatedDocument.RsaKey2048,
                _ => SimulatedDocument.GenerateEc(12),
            },
        };
        SimulatedChip chip = document.Build();
        chip.ActiveAuthenticationRsaSha256 = rsaSha256;

        (ReadReport report, _) = Run(chip, Mrz);

        Assert.Equal("succeeded", report.ActiveAuthentication.Status);
        Assert.True(report.ActiveAuthentication.KeyAuthenticated);
        Assert.Contains(algorithm, report.ActiveAuthentication.Protocol);
        Assert.StartsWith(keyKind == "ECDSA" ? "EC" : "RSA", report.ActiveAuthentication.PublicKey);
        Assert.Equal(ExitCodes.Success, report.ExitCode());
    }

    [Theory]
    [InlineData("RSA-1024")]
    [InlineData("ECDSA")]
    public void WrongActiveAuthenticationSignatureFails(string keyKind)
    {
        SimulatedChip chip = new SimulatedDocument
        {
            ActiveAuthenticationKey = keyKind == "ECDSA" ? SimulatedDocument.GenerateEc(12) : SimulatedDocument.RsaKey1024,
        }.Build();
        chip.Fault = SimulatedChip.ChipFault.ActiveAuthenticationSignature;

        (ReadReport report, _) = Run(chip, Mrz);

        Assert.Equal("failed", report.ActiveAuthentication.Status);
        Assert.Equal(ExitCodes.ActiveAuthenticationFailed, report.ExitCode());
    }

    /// <summary>A chip that answers Active Authentication with a key that is not the one in EF.SOD.</summary>
    [Fact]
    public void ActiveAuthenticationWithAKeyNotCoveredByTheSodFails()
    {
        SimulatedChip chip = new SimulatedDocument { ActiveAuthenticationKey = SimulatedDocument.RsaKey1024 }.Build();
        var hashes = new Dictionary<int, byte[]>
        {
            [1] = Org.BouncyCastle.Security.DigestUtilities.CalculateDigest("SHA-256", chip.ApplicationFiles[PassportService.EF_DG1]),
            [2] = Org.BouncyCastle.Security.DigestUtilities.CalculateDigest("SHA-256", chip.ApplicationFiles[PassportService.EF_DG2]),
            [15] = Org.BouncyCastle.Security.DigestUtilities.CalculateDigest("SHA-256", new byte[] { 0x42 }),
        };
        chip.ApplicationFiles[PassportService.EF_SOD] = new SODFile("SHA-256", "SHA256withRSA", hashes,
            SigningFixtures.KeyPair.Private, SigningFixtures.Certificate).GetEncoded()!;

        (ReadReport report, _) = Run(chip, Mrz);

        Assert.Equal("succeeded", report.ActiveAuthentication.Status);
        Assert.False(report.ActiveAuthentication.KeyAuthenticated);
        // The DG15 hash mismatch comes first in the order of the exit codes.
        Assert.Equal([ExitCodes.HashMismatch, ExitCodes.KeyNotAuthenticated], report.FailedChecks().Select(c => c.Code));
        Assert.Equal(ExitCodes.HashMismatch, report.ExitCode());
    }

    /// <summary>Only a document that does not offer Active Authentication passes without it.</summary>
    [Theory]
    [InlineData("error", ExitCodes.ChipNotVerified)]
    [InlineData("unverifiable", ExitCodes.ChipNotVerified)]
    [InlineData("not-available", ExitCodes.Success)]
    public void InconclusiveActiveAuthenticationIsNotAPass(string status, int exitCode)
    {
        var report = new ReadReport();
        report.ActiveAuthentication.Status = status;

        Assert.Equal(exitCode, report.ExitCode());
    }

    /// <summary>A copy with the genuine DG15 but not its private key refuses to answer.</summary>
    [Theory]
    [InlineData(false, ExitCodes.ChipNotVerified)]
    [InlineData(true, ExitCodes.Success)] // nothing is checked against EF.SOD
    public void CopyThatCannotSignIsNotAPass(bool skipPassiveAuthentication, int exitCode)
    {
        SimulatedChip chip = new SimulatedDocument { ActiveAuthenticationKey = SimulatedDocument.RsaKey1024 }.Build();
        chip.ActiveAuthenticationKey = null;

        ReadReport report = Run(chip, Mrz, skipPassiveAuthentication: skipPassiveAuthentication).Report;

        Assert.Equal("error", report.ActiveAuthentication.Status);
        Assert.Equal(exitCode, report.ExitCode());
    }

    /// <summary>One proof that the chip is genuine is enough.</summary>
    [Fact]
    public void ChipAuthenticationMakesUpForActiveAuthentication()
    {
        var document = new SimulatedDocument { ActiveAuthenticationKey = SimulatedDocument.RsaKey1024 };
        document.ChipAuthenticationKeys.Add(new SimulatedChip.CaKey(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128, SimulatedDocument.GenerateEc(13), 1));
        SimulatedChip chip = document.Build();
        chip.ActiveAuthenticationKey = null;

        ReadReport report = Run(chip, Mrz).Report;

        Assert.Equal("succeeded", report.ChipAuthentication.Status);
        Assert.Equal("error", report.ActiveAuthentication.Status);
        Assert.Empty(report.FailedChecks());
    }

    /// <summary>A signed DG14 or DG15 whose key cannot be read does not look like a document without the
    /// protocol.</summary>
    [Theory]
    [InlineData(14)]
    [InlineData(15)]
    public void UnreadableChipKeyIsNotAPass(int dataGroup)
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.ApplicationFiles[(short)(0x0100 + dataGroup)] = dataGroup == 14
            ? new DG14File([new ChipAuthenticationInfo(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128, 1, null)]).GetEncoded()!
            : Tlv.Encode(0x6F, [0x30, 0x03, 0x02, 0x01, 0x05]);
        chip.ApplicationFiles[PassportService.EF_SOD] = SignedSod(chip, NistObjectIdentifiers.IdSha256.Id);

        ReadReport report = Run(chip, Mrz).Report;

        Assert.Equal("match", report.DataGroups.Single(d => d.Number == dataGroup).Hash);
        Assert.Equal("error", (dataGroup == 14 ? report.ChipAuthentication : report.ActiveAuthentication).Status);
        Assert.Equal([ExitCodes.ChipNotVerified], report.FailedChecks().Select(c => c.Code));
    }

    /// <summary>A forged data group added to a genuine document, whose EF.SOD does not list it.</summary>
    [Fact]
    public void DataGroupWithoutAHashInTheSodIsNotAPass()
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.ApplicationFiles[PassportService.EF_DG11] = new DG11File("MALLORY<<ATTACKER", null, "FAKE-ID-999", "19700101",
            null, null, null, null, null, null, null, null, null).GetEncoded()!;

        (ReadReport report, StringWriter log) = Run(chip, Mrz);

        Assert.Equal([new FailedCheck(ExitCodes.DataGroupNotSigned, "DG11 is not signed: EF.SOD does not list it")], report.FailedChecks());
        Assert.Contains("DG11: NOT SIGNED", log.ToString());

        chip.ApplicationFiles.Remove(PassportService.EF_DG1);
        report = Run(chip, Mrz).Report;
        Assert.Equal([ExitCodes.DataGroupMissing, ExitCodes.DataGroupNotSigned], report.FailedChecks().Select(c => c.Code));
        Assert.Equal(ExitCodes.DataGroupMissing, report.ExitCode());
    }

    /// <summary>What is wrong with the document comes first, what could not be checked last.</summary>
    [Fact]
    public void FailedChecksAreInTheDocumentedOrder()
    {
        var report = new ReadReport();
        report.PassiveAuthentication.Signature = "error";
        report.PassiveAuthentication.Missing = "DG15";
        report.ActiveAuthentication.Status = "error";
        report.DataGroups.Add(new DataGroupResult(11) { Present = true, Hash = "not-in-sod" });
        report.DataGroups.Add(new DataGroupResult(2) { Present = true, Hash = "mismatch" });

        Assert.Equal([ExitCodes.HashMismatch, ExitCodes.DataGroupMissing, ExitCodes.DataGroupNotSigned, ExitCodes.ChipNotVerified,
            ExitCodes.PassiveAuthenticationNotVerifiable], report.FailedChecks().Select(c => c.Code));
    }

    /// <summary>DG3 needs Terminal Authentication, so not reading it is normal.</summary>
    [Fact]
    public void ProtectedDataGroupIsNotMissing()
    {
        (ReadReport report, _) = Run(new SimulatedDocument().Build(), Mrz);

        Assert.Equal("DG3", report.PassiveAuthentication.SignedNotRead);
        Assert.Null(report.PassiveAuthentication.Missing);
    }

    /// <summary>A copy that hides DG15, to avoid Active Authentication, is not a pass.</summary>
    [Fact]
    public void HiddenDataGroupIsReportedAsMissing()
    {
        SimulatedChip chip = new SimulatedDocument { ActiveAuthenticationKey = SimulatedDocument.RsaKey1024 }.Build();
        chip.ApplicationFiles.Remove(PassportService.EF_DG15);

        (ReadReport report, StringWriter log) = Run(chip, Mrz);

        Assert.Equal("DG3 DG15", report.PassiveAuthentication.SignedNotRead);
        Assert.Equal("DG15", report.PassiveAuthentication.Missing);
        Assert.Contains("WARNING: EF.SOD lists DG15", log.ToString());
        Assert.Equal("not-available", report.ActiveAuthentication.Status);
        Assert.Equal([new FailedCheck(ExitCodes.DataGroupMissing, "EF.SOD lists DG15, but the chip did not give it")], report.FailedChecks());
        Assert.Equal(ExitCodes.DataGroupMissing, report.ExitCode());
        var output = new MemoryStream();
        ReportOutput.Write(report, new OutputOptions(false, false, true), OutputFormat.Text, output);
        string text = System.Text.Encoding.UTF8.GetString(output.ToArray());
        Assert.Contains("  Signed not read: DG3 DG15", text);
        Assert.Contains("  Missing: DG15", text);
    }

    [Fact]
    public void ProblemThatStoppedReadingWinsOverFailedChecks()
    {
        var report = new ReadReport { FailureExitCode = ExitCodes.CommunicationError };
        report.DataGroups.Add(new DataGroupResult(1) { Present = true, Hash = "mismatch" });

        Assert.Equal(ExitCodes.CommunicationError, report.ExitCode());
    }

    /// <summary>A malformed EF.CardAccess offers no PACE: with the MRZ the tool falls back to BAC, a CAN cannot be
    /// used.</summary>
    [Fact]
    public void MalformedCardAccessFallsBackToBac()
    {
        SimulatedChip chip = WithPace().Build();
        chip.MasterFiles[PassportService.EF_CARD_ACCESS] = [0x31, 0x03, 0x30, 0x01, 0x06];

        (ReadReport report, StringWriter log) = Run(chip, Mrz);

        Assert.Equal("BAC", report.AccessProtocol);
        Assert.Contains("EF.CardAccess is malformed", log.ToString());
        Assert.Equal(ExitCodes.PaceNotAvailable, Run(chip, Can).Report.ExitCode());
    }

    /// <summary>A malformed EF.SOD fails Passive Authentication; the other protocols still run.</summary>
    [Fact]
    public void MalformedSodFailsPassiveAuthentication()
    {
        SimulatedChip chip = new SimulatedDocument { ActiveAuthenticationKey = SimulatedDocument.RsaKey1024 }.Build();
        chip.ApplicationFiles[PassportService.EF_SOD] = [0x77, 0x03, 0x30, 0x01, 0x05];

        (ReadReport report, _) = Run(chip, Mrz);

        Assert.Equal("invalid", report.PassiveAuthentication.Signature);
        Assert.Contains("EF.SOD is malformed", report.PassiveAuthentication.Error);
        Assert.Equal("succeeded", report.ActiveAuthentication.Status);
        Assert.Equal(ExitCodes.SodSignatureInvalid, report.ExitCode());
        Assert.Null(report.FailureExitCode);
    }

    /// <summary>A data group read that fails without an error status word (here a wrong MAC) stops reading with a
    /// communication error; it used to be reported as not present, and the document as valid.</summary>
    [Fact]
    public void FailedDataGroupReadIsACommunicationError()
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.CorruptNextResponseMac = true; // the first protected response is the read of DG1

        ReadReport report = Run(chip, Mrz).Report;

        Assert.Equal(ExitCodes.CommunicationError, report.ExitCode());
        Assert.StartsWith("DG1 could not be read", report.Error);
    }

    /// <summary>A reader whose card has been reset by another program: no command gets an answer.</summary>
    private sealed class ResetCardService : CardService
    {
        public override bool IsOpen => true;
        public override void Open() { }
        public override void Close() { }
        public override byte[] GetAtr() => [0x3B, 0x80, 0x80, 0x01, 0x01];
        public override ResponseApdu Transmit(CommandApdu commandApdu) => throw new CardServiceException("The smart card has been reset");
        public override bool IsConnectionLost(Exception exception) => true;
    }

    /// <summary>It was reported as a document without PACE, or went on with BAC.</summary>
    [Theory]
    [InlineData(AccessKeyMode.Can)]
    [InlineData(AccessKeyMode.Mrz)]
    public void CardAccessWithoutAnAnswerIsACommunicationError(AccessKeyMode mode)
    {
        var service = new PassportService(new ResetCardService(), PassportService.NormalMaxTransceiveLength,
            PassportService.DefaultMaxBlocksize, isSfiEnabled: true, shouldCheckMac: true);
        var reader = new DocumentReader(service, TextWriter.Null);

        ReadFailure failure = Assert.Throws<ReadFailure>(() => reader.Read(mode == AccessKeyMode.Can ? Can : Mrz, AccessMode.Auto, false));

        Assert.Equal(ExitCodes.CommunicationError, failure.ExitCode);
        Assert.Contains("has been reset", failure.Message);
    }

    /// <summary>A reader that gets no more answers from the chip, from the first command that meets a condition.</summary>
    private sealed class SilentCardService(CardService chip, Func<CommandApdu, bool> isLast) : CardService
    {
        private bool _silent;
        public override bool IsOpen => chip.IsOpen;
        public override void Open() => chip.Open();
        public override void Close() => chip.Close();
        public override byte[] GetAtr() => chip.GetAtr();
        private readonly CardServiceException _noAnswer = new("no answer from the card");

        /// <summary>As with PC/SC, only from the cause of the exception: each layer has to keep it.</summary>
        public override bool IsConnectionLost(Exception exception)
        {
            Exception? current = exception;
            while (current != null && current != _noAnswer)
            {
                current = current.InnerException;
            }
            return current != null;
        }

        public override ResponseApdu Transmit(CommandApdu commandApdu)
        {
            _silent |= isLast(commandApdu);
            return _silent ? throw _noAnswer : chip.Transmit(commandApdu);
        }
    }

    /// <summary>Runs the tool with a chip that stops answering at the second READ BINARY of a file: the first one has the
    /// short file identifier, or offset 0 in the master file.</summary>
    private static (Exception? Error, ReadReport Report, string Log) RunUntilSilentIn(SimulatedChip chip, int firstP1)
    {
        bool started = false;
        return RunUntilSilent(chip, apdu =>
            {
                bool isLast = started && apdu.Ins == Iso7816.InsReadBinary;
                started |= apdu.Ins == Iso7816.InsReadBinary && apdu.P1 == firstP1;
                return isLast;
            });
    }

    private static (Exception? Error, ReadReport Report, string Log) RunUntilSilent(SimulatedChip chip, Func<CommandApdu, bool> isLast)
    {
        var service = new PassportService(new SilentCardService(chip, isLast), PassportService.NormalMaxTransceiveLength, PassportService.DefaultMaxBlocksize, isSfiEnabled: true, shouldCheckMac: true);
        service.Open();
        var log = new StringWriter();
        var reader = new DocumentReader(service, log);
        Exception? error = Record.Exception(() => reader.Read(Mrz, AccessMode.Auto, false));
        return (error, reader.Report, log.ToString());
    }

    /// <summary>It was an unexpected error (-31) when the start of the file had been read.</summary>
    [Theory]
    [InlineData(0x00, "EF.CardAccess")]
    [InlineData(0x81, "DG1")]
    [InlineData(0x9D, "EF.SOD")]
    public void NoAnswerInTheMiddleOfAFileIsACommunicationError(int firstP1, string file)
    {
        (Exception? error, _, _) = RunUntilSilentIn(WithPace().Build(), firstP1);

        var failure = Assert.IsType<ReadFailure>(error);
        Assert.Equal(ExitCodes.CommunicationError, failure.ExitCode);
        Assert.StartsWith(file + " could not be read", failure.Message);
        Assert.Contains("no answer from the card", failure.Message);
    }

    /// <summary>It was a failed PACE or BAC, with the advice to check the access key.</summary>
    [Theory]
    [InlineData(true, 0x86, "PACE")] // GENERAL AUTHENTICATE
    [InlineData(true, 0x22, "PACE")] // MSE:Set AT
    [InlineData(false, 0x82, "BAC")] // EXTERNAL AUTHENTICATE
    public void NoAnswerDuringAccessControlIsACommunicationError(bool pace, int instruction, string protocol)
    {
        (Exception? error, _, _) = RunUntilSilent((pace ? WithPace() : new SimulatedDocument()).Build(), apdu => apdu.Ins == instruction);

        var failure = Assert.IsType<ReadFailure>(error);
        Assert.Equal(ExitCodes.CommunicationError, failure.ExitCode);
        Assert.StartsWith(protocol + " was interrupted", failure.Message);
        Assert.Contains("no answer from the card", failure.Message);
        Assert.DoesNotContain("access key", failure.Message);
    }

    /// <summary>It was a failed Chip Authentication (-43), as if the chip were a copy. The document is taken away at the
    /// key agreement, or at the proof with the new session keys, which reads EF.COM.</summary>
    [Theory]
    [InlineData(0x86, -1)] // GENERAL AUTHENTICATE
    [InlineData(0xB0, 0x9E)] // READ BINARY of EF.COM, by short file identifier
    public void NoAnswerDuringChipAuthenticationIsACommunicationError(int instruction, int p1)
    {
        (Exception? error, ReadReport report, _) = RunUntilSilent(WithChipAuthentication().Build(),
            apdu => apdu.Ins == instruction && (p1 < 0 || apdu.P1 == p1));

        AssertInterrupted(error, report, report.ChipAuthentication, "Chip Authentication");
    }

    /// <summary>It was an Active Authentication that could not be completed (-50): the chip may be a copy.</summary>
    [Fact]
    public void NoAnswerDuringActiveAuthenticationIsACommunicationError()
    {
        SimulatedChip chip = new SimulatedDocument { ActiveAuthenticationKey = SimulatedDocument.RsaKey1024 }.Build();

        (Exception? error, ReadReport report, _) = RunUntilSilent(chip, apdu => apdu.Ins == 0x88); // INTERNAL AUTHENTICATE

        AssertInterrupted(error, report, report.ActiveAuthentication, "Active Authentication");
    }

    /// <summary>What was read and checked before stays in the result, and no check has failed.</summary>
    private static void AssertInterrupted(Exception? error, ReadReport report, ProtocolResult result, string protocol)
    {
        var failure = Assert.IsType<ReadFailure>(error);
        Assert.Equal(ExitCodes.CommunicationError, failure.ExitCode);
        Assert.StartsWith(protocol + " was interrupted", failure.Message);
        Assert.Contains("no answer from the card", failure.Message);
        Assert.Equal("interrupted", result.Status);
        Assert.Contains("no answer from the card", result.Error);
        Assert.True(result.KeyAuthenticated);
        Assert.Equal("valid", report.PassiveAuthentication.Signature);
        Assert.Empty(report.FailedChecks());
    }

    /// <summary>A chip that answers, but not with the session keys of Chip Authentication, still fails it.</summary>
    [Fact]
    public void WrongAnswerAfterChipAuthenticationFailsIt()
    {
        SimulatedChip chip = WithChipAuthentication().Build();

        (Exception? error, ReadReport report, _) = RunUntilSilent(chip, apdu =>
            {
                chip.CorruptNextResponseMac |= apdu.Ins == Iso7816.InsReadBinary && apdu.P1 == 0x9E;
                return false;
            });

        Assert.Null(error);
        Assert.Equal("failed", report.ChipAuthentication.Status);
        Assert.Equal(ExitCodes.ChipAuthenticationFailed, report.ExitCode());
    }

    /// <summary>After the proof EF.COM only gives the LDS version: the chip has already passed.</summary>
    [Fact]
    public void NoAnswerAfterTheProofKeepsChipAuthentication()
    {
        SimulatedChip chip = WithChipAuthentication().Build();
        // Longer than a block: the rest of it is still to be read after the proof.
        chip.ApplicationFiles[PassportService.EF_COM] = [0x60, 0x82, 0x04, 0x00, .. new byte[1024]];
        bool isComRead = false;
        bool isProved = false;

        (Exception? error, ReadReport report, string log) = RunUntilSilent(chip, apdu =>
            {
                // EF.COM is read by short file identifier, and then, for the proof, at offset 0.
                bool isLast = isProved;
                isProved |= isComRead && apdu.Ins == Iso7816.InsReadBinary && apdu.P1 == 0;
                isComRead |= apdu.Ins == Iso7816.InsReadBinary && apdu.P1 == 0x9E;
                return isLast;
            });

        Assert.Null(error);
        Assert.Equal("succeeded", report.ChipAuthentication.Status);
        Assert.Contains("EF.COM could not be read", log);
        Assert.Equal(ExitCodes.Success, report.ExitCode());
    }

    private static SimulatedDocument WithChipAuthentication()
    {
        var document = new SimulatedDocument();
        document.ChipAuthenticationKeys.Add(new SimulatedChip.CaKey(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128, SimulatedDocument.GenerateEc(13), 1));
        return document;
    }

    /// <summary>EF.COM only gives the LDS version: the checks already made stay in the result.</summary>
    [Fact]
    public void NoAnswerInTheMiddleOfEfComKeepsTheResult()
    {
        (Exception? error, ReadReport report, string log) = RunUntilSilentIn(new SimulatedDocument().Build(), 0x9E);

        Assert.Null(error);
        Assert.Equal("valid", report.PassiveAuthentication.Signature);
        Assert.Contains("EF.COM could not be read", log);
    }

    /// <summary>A data group whose read failed is not reported as not present, in any format: whether the document has
    /// it is not known.</summary>
    [Fact]
    public void FailedDataGroupReadIsNotReportedAsAbsent()
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.CorruptNextResponseMac = true;

        ReadReport report = Run(chip, Mrz).Report;

        Assert.Null(Assert.Single(report.DataGroups).Present);
        string text = Format(OutputFormat.Text);
        Assert.Contains("DG1: read failed", text);
        Assert.DoesNotContain("not present", text);
        using JsonDocument json = JsonDocument.Parse(Format(OutputFormat.Json));
        JsonElement dataGroup = Assert.Single(json.RootElement.GetProperty("dataGroups").EnumerateArray());
        Assert.Equal(JsonValueKind.Null, dataGroup.GetProperty("present").ValueKind);
        string xml = Format(OutputFormat.Xml);
        Assert.Contains("<number>1</number>", xml);
        Assert.DoesNotContain("<present>", xml);

        string Format(OutputFormat format)
        {
            using var buffer = new MemoryStream();
            ReportOutput.Write(report, new OutputOptions(), format, buffer);
            return Encoding.UTF8.GetString(buffer.ToArray());
        }
    }

    /// <summary>An EF.SOD with a digest algorithm that is not known: the hashes cannot be checked, which is not a
    /// pass. Signed correctly, so that only the digest algorithm is in question.</summary>
    [Fact]
    public void UnknownDigestAlgorithmIsNotAPass()
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.ApplicationFiles[PassportService.EF_SOD] = SignedSod(chip, "1.2.3.4.5");

        (ReadReport report, StringWriter log) = Run(chip, Mrz);

        Assert.Null(report.PassiveAuthentication.DigestAlgorithm);
        Assert.All(report.DataGroups.Where(d => d.Present == true), d => Assert.Equal("not-verifiable", d.Hash));
        Assert.Equal("valid", report.PassiveAuthentication.Signature);
        Assert.Equal("DG3", report.PassiveAuthentication.SignedNotRead);
        Assert.Contains("DG1: the hash in EF.SOD CANNOT BE CHECKED (digest algorithm unknown).", log.ToString());
        Assert.Equal([ExitCodes.PassiveAuthenticationNotVerifiable], report.FailedChecks().Select(c => c.Code));
        Assert.Equal(ExitCodes.PassiveAuthenticationNotVerifiable, report.ExitCode());
        Assert.Null(report.FailureExitCode);

        foreach (OutputFormat format in new[] { OutputFormat.Text, OutputFormat.Json, OutputFormat.Xml })
        {
            var buffer = new MemoryStream();
            ReportOutput.Write(report, new OutputOptions(), format, buffer);
            Assert.Contains("not-verifiable", Encoding.UTF8.GetString(buffer.ToArray()));
        }
    }

    /// <summary>A wrong signature still comes first, before the hashes that cannot be checked.</summary>
    [Fact]
    public void UnknownDigestAlgorithmWithAWrongSignatureFailsTheSignature()
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.ApplicationFiles[PassportService.EF_SOD] = SignedSod(chip, "1.2.3.4.5", corruptSignature: true);

        ReadReport report = Run(chip, Mrz).Report;

        Assert.Equal("invalid", report.PassiveAuthentication.Signature);
        Assert.Equal([ExitCodes.SodSignatureInvalid, ExitCodes.PassiveAuthenticationNotVerifiable], report.FailedChecks().Select(c => c.Code));
        Assert.Equal(ExitCodes.SodSignatureInvalid, report.ExitCode());
    }

    /// <summary>A signature algorithm that is not known: the signature cannot be checked, which is not a pass.</summary>
    [Theory]
    [InlineData("1.2.3.4.6")]
    [InlineData("1.2.840.113549.1.1.1", "1.2.3.4.5")] // rsaEncryption, with an unknown digest in the signer info
    public void UnknownSignatureAlgorithmIsNotAPass(string signatureOid, string? signerDigestOid = null)
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        chip.ApplicationFiles[PassportService.EF_SOD] = SignedSod(chip, NistObjectIdentifiers.IdSha256.Id, signatureOid: signatureOid, signerDigestOid: signerDigestOid);

        ReadReport report = Run(chip, Mrz).Report;

        Assert.All(report.DataGroups.Where(d => d.Present == true), d => Assert.Equal("match", d.Hash));
        Assert.Equal("error", report.PassiveAuthentication.Signature);
        Assert.Equal(ExitCodes.PassiveAuthenticationNotVerifiable, report.ExitCode());
    }

    /// <summary>Chip Authentication with a key that EF.SOD does not cover keeps its own code.</summary>
    [Fact]
    public void UnknownDigestAlgorithmLeavesTheChipAuthenticationKeyNotAuthenticated()
    {
        var document = new SimulatedDocument();
        document.ChipAuthenticationKeys.Add(new SimulatedChip.CaKey(SecurityInfo.ID_CA_ECDH_AES_CBC_CMAC_128, SimulatedDocument.GenerateEc(13), 1));
        SimulatedChip chip = document.Build();
        chip.ApplicationFiles[PassportService.EF_SOD] = SignedSod(chip, "1.2.3.4.5");

        ReadReport report = Run(chip, Mrz).Report;

        Assert.Equal("succeeded", report.ChipAuthentication.Status);
        Assert.False(report.ChipAuthentication.KeyAuthenticated);
        Assert.Equal([ExitCodes.KeyNotAuthenticated, ExitCodes.PassiveAuthenticationNotVerifiable], report.FailedChecks().Select(c => c.Code));
        Assert.Equal(ExitCodes.KeyNotAuthenticated, report.ExitCode());
    }

    [Theory]
    [InlineData("signature")]
    [InlineData("csca")]
    public void PassiveAuthenticationThatCannotBeCompletedIsNotAPass(string step)
    {
        var report = new ReadReport();
        if (step == "signature")
        {
            report.PassiveAuthentication.Signature = "error";
        }
        else
        {
            report.PassiveAuthentication.Signature = "valid";
            report.PassiveAuthentication.Csca = "error";
        }

        Assert.Equal(ExitCodes.PassiveAuthenticationNotVerifiable, report.ExitCode());
    }

    /// <summary>An EF.SOD over the chip's data groups, with the digest algorithm given by its OID (unknown ones
    /// included, which <see cref="SODFile"/> cannot write) and SHA-256 hashes, signed with the test Document
    /// Signer; optionally with a wrong signature, or with another signature algorithm OID in the signer info.</summary>
    private static byte[] SignedSod(SimulatedChip chip, string digestOid, bool corruptSignature = false, string? signatureOid = null, string? signerDigestOid = null)
    {
        const string ldsSecurityObjectOid = "2.23.136.1.1.1";
        DataGroupHash[] hashes = Enumerable.Range(1, 16)
            .Where(number => chip.ApplicationFiles.ContainsKey((short)(0x0100 + number)))
            .Select(number => new DataGroupHash(number, new DerOctetString(
                Org.BouncyCastle.Security.DigestUtilities.CalculateDigest("SHA-256", chip.ApplicationFiles[(short)(0x0100 + number)]))))
            .ToArray();
        var securityObject = new LdsSecurityObject(new AlgorithmIdentifier(new DerObjectIdentifier(digestOid)), hashes);
        var content = new ContentInfo(new DerObjectIdentifier(ldsSecurityObjectOid), new DerOctetString(securityObject.GetEncoded(Asn1Encodable.Der)));

        byte[] signature = SignedDataUtil.SignData("SHA-256", "SHA256withRSA", ldsSecurityObjectOid, content, SigningFixtures.KeyPair.Private)!;
        if (corruptSignature)
        {
            signature[^1] ^= 0x01;
        }
        SignedData signedData = SignedDataUtil.CreateSignedData("SHA-256", "SHA256withRSA", ldsSecurityObjectOid, content, signature, SigningFixtures.Certificate);
        if (signatureOid != null)
        {
            SignerInfo signer = SignerInfo.GetInstance(signedData.SignerInfos[0]);
            signer = new SignerInfo(signer.SignerID, signerDigestOid == null ? signer.DigestAlgorithm : new AlgorithmIdentifier(new DerObjectIdentifier(signerDigestOid)), signer.AuthenticatedAttributes,
                new AlgorithmIdentifier(new DerObjectIdentifier(signatureOid)), signer.EncryptedDigest, signer.UnauthenticatedAttributes);
            signedData = new SignedData(signedData.DigestAlgorithms, signedData.EncapContentInfo, signedData.Certificates, signedData.CRLs, new DerSet(signer));
        }
        var buffer = new MemoryStream();
        SignedDataUtil.WriteData(signedData, buffer);
        return Tlv.Encode(0x77, buffer.ToArray());
    }
}

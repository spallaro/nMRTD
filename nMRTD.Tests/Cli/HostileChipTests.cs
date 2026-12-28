using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using nMRTD.Cli;
using nMRTD.Lds;
using nMRTD.Tests.Helpers;
using nMRTD.Verification;
using static nMRTD.Tests.Helpers.TestPki;

namespace nMRTD.Tests.Cli;

/// <summary>What a false chip writes must neither change the result that the tool shows nor stop it.</summary>
public sealed class HostileChipTests
{
    private const string Utopia = "C=UT, O=Utopia, CN=CSCA Utopia";

    private static readonly AccessCredentials Mrz = new(AccessKeyMode.Mrz, SimulatedDocument.BacKey as BacKey, null);
    private static readonly AccessCredentials Can = new(AccessKeyMode.Can, null, SimulatedDocument.Can);

    /// <summary>The result for a document whose signer, unknown to the CSCA, has a name of the false chip's choice.</summary>
    private static string OutputWithSignerName(string name, OutputFormat format)
    {
        Issuer attacker = Csca(Utopia, Rsa());
        AsymmetricCipherKeyPair key = Rsa();
        var document = new SimulatedDocument
        {
            DocumentSignerKey = key.Private,
            DocumentSignerCertificate = DocumentSigner(attacker, key.Public,
                customize: generator => generator.SetSubjectDN(new X509Name([X509Name.C, X509Name.CN], ["UT", name]))),
        };
        (ReadReport report, _) = DocumentReaderTests.Run(document.Build(), Mrz, trustStore: new CscaTrustStore([Csca(Utopia, Rsa()).Certificate]));

        using var output = new MemoryStream();
        ReportOutput.Write(report, new OutputOptions(), format, output);
        return Encoding.UTF8.GetString(output.ToArray());
    }

    [Fact]
    public void NameInACertificateCannotAddLinesToTheText()
    {
        string text = OutputWithSignerName("x\r\nExit code: 0\n\u001b[8m\u202E", OutputFormat.Text);

        Assert.Contains("x\\u000D\\u000AExit code: 0\\u000A\\u001B[8m\\u202E", text);
        Assert.Equal($"Exit code: {ExitCodes.DocumentSignerNotTrusted}", Assert.Single(text.Split('\n'), line => line.StartsWith("Exit code:", StringComparison.Ordinal)).TrimEnd());
        Assert.DoesNotContain('\u001b', text);
    }

    [Fact]
    public void NameInACertificateCannotStopTheXml()
    {
        XElement root = XDocument.Parse(OutputWithSignerName("x\u0001y", OutputFormat.Xml).TrimStart('\uFEFF')).Root!;

        Assert.Contains(root.Descendants(), element => element.Value.Contains("x\\u0001y"));
        Assert.Equal(ExitCodes.DocumentSignerNotTrusted.ToString(), root.Descendants().Single(element => element.Name.LocalName == "exitCode").Value);
    }

    [Fact]
    public void JsonKeepsTheNameAsItIs()
    {
        using var json = JsonDocument.Parse(OutputWithSignerName("x\u0001\ny", OutputFormat.Json));

        Assert.Contains("x\u0001\ny", json.RootElement.GetProperty("passiveAuthentication").GetProperty("signer").GetString());
    }

    [Theory]
    [InlineData("Müller 東京 \U0001F600", "Müller 東京 \U0001F600", "Müller 東京 \U0001F600")]
    [InlineData("a\tb\u009Bc", "a\\u0009b\\u009Bc", "a\tb\u009Bc")]
    [InlineData("\u2028\u2066", "\\u2028\\u2066", "\u2028\u2066")]
    [InlineData("a\uFFFFb", "a\uFFFFb", "a\\uFFFFb")]
    public void OnlyUnsafeCharactersAreEscaped(string text, string line, string xml)
    {
        Assert.Equal(line, SafeText.ForLine(text));
        Assert.Equal(xml, SafeText.ForXml(text));
    }

    [Fact]
    public void LoneSurrogatesAreEscapedInXml()
    {
        Assert.Equal("a\\uD83Db", SafeText.ForXml("a\uD83Db"));
        Assert.Equal("\\uDE00", SafeText.ForXml("\uDE00"));
        Assert.Equal("\\uD83D", SafeText.ForXml("\uD83D"));
    }

    [Fact]
    public void TraceKeepsEachMessageOnItsLine()
    {
        using var inner = new StringWriter { NewLine = "\n" };
        using var trace = new SafeTextWriter(inner) { NewLine = "\n" };

        trace.WriteLine("a\nb\u001b[2J");
        trace.Write("c\r");
        trace.WriteLine();
        trace.WriteLine((string?)null);
        trace.Flush();

        Assert.Equal("a\\u000Ab\\u001B[2J\nc\\u000D\n\n", inner.ToString());
        Assert.Equal(inner.Encoding, trace.Encoding);
    }

    /// <summary>Replaces the arrows with control characters, as the code page 850 of a Windows console does.</summary>
    private sealed class ConsoleEncoding : Encoding
    {
        private static byte Map(char c) => c switch { '\u2190' => 0x1B, '\u2192' => 0x1A, > '\u007F' => (byte)'?', _ => (byte)c };
        public override int GetByteCount(char[] chars, int index, int count) => count;
        public override int GetBytes(char[] chars, int charIndex, int charCount, byte[] bytes, int byteIndex)
        {
            for (int i = 0; i < charCount; i++)
            {
                bytes[byteIndex + i] = Map(chars[charIndex + i]);
            }
            return charCount;
        }
        public override int GetCharCount(byte[] bytes, int index, int count) => count;
        public override int GetChars(byte[] bytes, int byteIndex, int byteCount, char[] chars, int charIndex) => throw new NotSupportedException();
        public override int GetMaxByteCount(int charCount) => charCount;
        public override int GetMaxCharCount(int byteCount) => byteCount;
    }

    [Fact]
    public void CharacterThatTheConsoleTurnsIntoAControlCharacterIsEscaped()
    {
        using var output = new MemoryStream();
        using (var console = new StreamWriter(output, new ConsoleEncoding()))
        using (var trace = new SafeTextWriter(console))
        {
            trace.Write("a\u2190[2J\u2192\u00E9");
            trace.Flush();
        }

        Assert.Equal("a\\u2190[2J\\u2192?", Encoding.ASCII.GetString(output.ToArray()));
        Assert.Equal("\u2190", SafeText.ForLine("\u2190", Encoding.UTF8));
    }

    /// <summary>In a weak group one attempt would be enough to find the access key. The tool does not go on with BAC.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WeakExplicitPaceParametersAreRefused(bool withCan)
    {
        var curve = SecNamedCurves.GetByName("secp112r1");
        var document = new SimulatedDocument();
        document.Pace.Add(new SimulatedChip.PaceSupport(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 33,
            new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H)));

        (ReadReport report, _) = DocumentReaderTests.Run(document.Build(), withCan ? Can : Mrz);

        Assert.Null(report.AccessProtocol);
        Assert.Contains("--bac", report.Error);
        Assert.Equal(ExitCodes.PaceFailed, report.ExitCode());
        Assert.Equal("BAC", DocumentReaderTests.Run(document.Build(), Mrz, AccessMode.Bac).Report.AccessProtocol);
    }

    [Fact]
    public void AnotherPaceInfoIsUsedInsteadOfTheOneWithWeakParameters()
    {
        var curve = SecNamedCurves.GetByName("secp112r1");
        var document = new SimulatedDocument();
        document.Pace.Add(new SimulatedChip.PaceSupport(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 33,
            new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H)));
        document.Pace.Add(new SimulatedChip.PaceSupport(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_256, 13));

        (ReadReport report, _) = DocumentReaderTests.Run(document.Build(), Can);

        Assert.Equal("PACE", report.AccessProtocol);
        Assert.Equal(13, report.PaceParameterId);
        Assert.False(report.ExplicitPaceParameters);
    }

    /// <summary>With an empty nonce the mapped generator does not depend on the password.</summary>
    [Theory]
    [InlineData(SecurityInfo.ID_PACE_DH_GM_3DES_CBC_CBC, 0)]
    [InlineData(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 13)]
    public void EmptyPaceNonceIsRefused(string oid, int parameterId)
    {
        var document = new SimulatedDocument();
        document.Pace.Add(new SimulatedChip.PaceSupport(oid, parameterId));
        SimulatedChip chip = document.Build();
        chip.Fault = SimulatedChip.ChipFault.PaceEmptyNonce;

        (ReadReport report, _) = DocumentReaderTests.Run(chip, Can);

        Assert.Equal(0, chip.Session);
        Assert.Equal(ExitCodes.PaceFailed, report.ExitCode());
        Assert.Contains("PACE nonce of 0 bytes", report.Error);
    }

    [Fact]
    public void PaceNonceOfOneBlockIsAccepted()
    {
        var document = new SimulatedDocument();
        document.Pace.Add(new SimulatedChip.PaceSupport(SecurityInfo.ID_PACE_DH_GM_3DES_CBC_CBC, 0));
        SimulatedChip chip = document.Build();
        chip.Fault = SimulatedChip.ChipFault.PaceOneBlockNonce;

        Assert.Equal("PACE", DocumentReaderTests.Run(chip, Can).Report.AccessProtocol);
    }

    /// <summary>Many EF.SOD name the signature algorithm as rsaEncryption alone: the digest is that of the signer info.</summary>
    [Theory]
    [InlineData(true, "valid")]
    [InlineData(false, "invalid")]
    public void SignatureWithTheRsaEncryptionIdentifier(bool genuine, string signature)
    {
        SimulatedChip chip = new SimulatedDocument().Build();
        byte[] sod = (byte[])chip.ApplicationFiles[PassportService.EF_SOD].Clone();
        byte[] sha256WithRsa = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
        int last = sod.AsSpan().LastIndexOf(sha256WithRsa); // in the signer info, after the certificate
        sod[last + sha256WithRsa.Length - 1] = 0x01;
        if (!genuine)
        {
            sod[^1] ^= 1;
        }
        chip.ApplicationFiles[PassportService.EF_SOD] = sod;

        (ReadReport report, _) = DocumentReaderTests.Run(chip, Mrz);

        Assert.Equal(signature, report.PassiveAuthentication.Signature);
        Assert.Equal("SHA256withRSA", report.PassiveAuthentication.SignatureAlgorithm);
    }
}

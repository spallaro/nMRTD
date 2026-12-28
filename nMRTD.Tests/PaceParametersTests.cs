using nMRTD.Lds;
using nMRTD.Tests.Helpers;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using static nMRTD.Tests.EndToEnd.EndToEnd;
using static nMRTD.Tests.Helpers.TestData;

namespace nMRTD.Tests;

/// <summary><see cref="PaceParameters.Resolve"/>: standardized or explicit PACE domain parameters for a PACEInfo.</summary>
public class PaceParametersTests
{
    private static readonly ECDomainParameters Secp256k1 = Util.GetECDomainParameters("secp256k1");

    private static PACEDomainParameterInfo EcDomainInfo(string protocol, ECDomainParameters ec, int? parameterId) =>
        new(protocol,
            new AlgorithmIdentifier(new DerObjectIdentifier(PACEDomainParameterInfo.ID_EC_PUBLIC_KEY),
                new X9ECParameters(ec.Curve, new X9ECPoint(ec.G, false), ec.N, ec.H).ToAsn1Object()),
            parameterId == null ? null : BigInteger.ValueOf(parameterId.Value));

    private static PACEInfo Pace(string oid, int? parameterId) =>
        new(oid, 2, parameterId == null ? null : BigInteger.ValueOf(parameterId.Value));

    [Fact]
    public void StandardizedParameterId()
    {
        object parameters = PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 13), []);

        Assert.Same(PACEInfo.ToParameterSpec(13), parameters);
    }

    [Fact]
    public void UnknownStandardizedParameterIdIsRejected() =>
        Assert.Throws<ArgumentException>(() => PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 5), []));

    [Fact]
    public void ProprietaryParameterIdSelectsTheMatchingDomainParameterInfo()
    {
        SecurityInfo[] infos =
        [
            EcDomainInfo(SecurityInfo.ID_PACE_ECDH_GM, BrainpoolP256r1, 33),
            EcDomainInfo(SecurityInfo.ID_PACE_ECDH_GM, Secp256k1, 32),
        ];

        var parameters = Assert.IsType<ECDomainParameters>(PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 32), infos));

        Assert.Equal(Secp256k1.Curve, parameters.Curve);
        Assert.Equal(Secp256k1.G, parameters.G);
    }

    [Fact]
    public void NoParameterIdUsesTheOnlyDomainParameterInfo()
    {
        SecurityInfo[] infos = [EcDomainInfo(SecurityInfo.ID_PACE_ECDH_IM, Secp256k1, null)];

        var parameters = Assert.IsType<ECDomainParameters>(PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_ECDH_IM_AES_CBC_CMAC_256, null), infos));

        Assert.Equal(Secp256k1.N, parameters.N);
    }

    [Fact]
    public void NoParameterIdWithSeveralDomainParameterInfosIsRejected()
    {
        SecurityInfo[] infos =
        [
            EcDomainInfo(SecurityInfo.ID_PACE_ECDH_GM, BrainpoolP256r1, null),
            EcDomainInfo(SecurityInfo.ID_PACE_ECDH_GM, Secp256k1, null),
        ];

        Assert.Throws<ArgumentException>(() => PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, null), infos));
    }

    [Fact]
    public void DomainParameterInfoOfAnotherProtocolIsIgnored()
    {
        // ECDH-IM parameters do not apply to an ECDH-GM PACEInfo.
        SecurityInfo[] infos = [EcDomainInfo(SecurityInfo.ID_PACE_ECDH_IM, Secp256k1, 32)];

        Assert.Throws<ArgumentException>(() => PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 32), infos));
    }

    [Fact]
    public void MissingDomainParameterInfoIsRejected() =>
        Assert.Throws<ArgumentException>(() => PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_DH_GM_AES_CBC_CMAC_128, 40), []));

    private static readonly DHParameters Rfc3526 = Org.BouncyCastle.Crypto.Agreement.DHStandardGroups.rfc3526_2048;

    private static object Resolve(DHParameters dh) => PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_DH_GM_AES_CBC_CMAC_128, 40),
        [new PACEDomainParameterInfo(SecurityInfo.ID_PACE_DH_GM, PaceDomainParameterInfoTests.X942DhParameters(dh), BigInteger.ValueOf(40))]);

    [Fact]
    public void PublishedDhGroupIsAccepted() =>
        Assert.Equal(Rfc3526.P, Assert.IsType<DHParameters>(Resolve(new DHParameters(Rfc3526.P, Rfc3526.G, Rfc3526.P.ShiftRight(1)))).P);

    /// <summary>EF.CardAccess is not signed: a false chip can write a group in which it finds the access key.</summary>
    [Fact]
    public void DhGroupThatIsNotPublishedIsRejected()
    {
        BigInteger q = Rfc3526.P.ShiftRight(1);

        Assert.Throws<ArgumentException>(() => Resolve(new DHParameters(Rfc3526.P.Subtract(BigInteger.ValueOf(4)), Rfc3526.G, q)));
        Assert.Throws<ArgumentException>(() => Resolve(new DHParameters(Rfc3526.P, BigInteger.ValueOf(3), q)));
        Assert.Throws<ArgumentException>(() => Resolve(new DHParameters(Rfc3526.P, Rfc3526.G, BigInteger.ValueOf(11))));
    }

    /// <summary>The cofactor is optional in explicit parameters: the published one is used.</summary>
    [Fact]
    public void CurveWithoutACofactorIsAccepted()
    {
        ECDomainParameters curve = Util.GetECDomainParameters("secp256r1");
        var encoded = new X9ECParameters(curve.Curve, new X9ECPoint(curve.G, false), curve.N).ToAsn1Object();
        var info = new PACEDomainParameterInfo(SecurityInfo.ID_PACE_ECDH_GM,
            new AlgorithmIdentifier(new DerObjectIdentifier(PACEDomainParameterInfo.ID_EC_PUBLIC_KEY), encoded), BigInteger.ValueOf(32));

        var parameters = Assert.IsType<ECDomainParameters>(PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 32), [info]));

        Assert.Equal(BigInteger.One, parameters.H);
        Assert.Equal(curve.N, parameters.N);
    }

    [Fact]
    public void DhGroupWithoutTheSubgroupOrderIsRejected()
    {
        var info = new PACEDomainParameterInfo(SecurityInfo.ID_PACE_DH_GM,
            new AlgorithmIdentifier(new DerObjectIdentifier(PACEDomainParameterInfo.ID_DH_PUBLIC_NUMBER),
                new DerSequence(new DerInteger(DhWithQ.P), new DerInteger(DhWithQ.G))), BigInteger.ValueOf(40));

        Assert.Throws<ArgumentException>(() => PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_DH_GM_AES_CBC_CMAC_128, 40), [info]));
    }

    [Fact]
    public void CurveThatIsWeakOrNotPublishedIsRejected()
    {
        ECDomainParameters weak = Util.GetECDomainParameters("secp112r1");
        var otherGenerator = new ECDomainParameters(Secp256k1.Curve, Secp256k1.G.Multiply(BigInteger.Two).Normalize(), Secp256k1.N, Secp256k1.H);

        foreach (ECDomainParameters curve in new[] { weak, otherGenerator })
        {
            var e = Assert.Throws<ArgumentException>(() => PaceParameters.Resolve(Pace(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, 32),
                [EcDomainInfo(SecurityInfo.ID_PACE_ECDH_GM, curve, 32)]));
            Assert.Contains("published group", e.Message);
        }
    }

    /// <summary>PACE end to end with domain parameters that are not standardized: EF.CardAccess advertises
    /// proprietary parameter id 32 and carries the parameters in a PACEDomainParameterInfo.</summary>
    [Theory]
    [InlineData(SecurityInfo.ID_PACE_ECDH_GM_AES_CBC_CMAC_128, "secp256k1")]
    [InlineData(SecurityInfo.ID_PACE_ECDH_IM_AES_CBC_CMAC_128, "brainpoolP256r1")] // IM's point encoding needs a != 0, which secp256k1 lacks
    [InlineData(SecurityInfo.ID_PACE_DH_GM_AES_CBC_CMAC_128, "dh")]
    public void PaceWithExplicitDomainParameters(string oid, string group)
    {
        object explicitParameters = group switch
        {
            "dh" => DhWithQ,
            "secp256k1" => Secp256k1,
            _ => BrainpoolP256r1,
        };
        var document = new SimulatedDocument();
        document.Pace.Add(new SimulatedChip.PaceSupport(oid, 32, explicitParameters));
        SimulatedChip chip = document.Build();
        PassportService service = Open(chip);

        var cardAccess = new CardAccessFile(new MemoryStream(Read(service, PassportService.EF_CARD_ACCESS)));
        PACEInfo paceInfo = cardAccess.GetSecurityInfos().OfType<PACEInfo>().Single();
        object parameters = PaceParameters.Resolve(paceInfo, cardAccess.GetSecurityInfos());
        service.DoPace(PaceKeySpec.CreateCanKey(SimulatedDocument.Can), oid, parameters, paceInfo.GetParameterId());
        service.SendSelectApplet(true);

        Assert.Equal(1, chip.Session);
        Assert.Equal(SimulatedDocument.DocumentNumber, new Lds.Icao.DG1File(new MemoryStream(Read(service, PassportService.EF_DG1))).GetMRZInfo().GetDocumentNumber());
    }
}

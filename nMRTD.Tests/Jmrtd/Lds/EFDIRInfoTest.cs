using nMRTD.Lds;
using nMRTD.Lds.Icao;
using Org.BouncyCastle.Asn1;

namespace nMRTD.Tests.Jmrtd.Lds;

/// <summary>Port of JMRTD's <c>org.jmrtd.lds.EFDIRInfoTest</c> (JMRTD 0.8.11, 4255efdd). The serialization part is not
/// ported: nMRTD has no Java serialization.</summary>
public class EFDIRInfoTest
{
    private const string EfDir = "61094F07A0000002471001" + "61094F07A0000002472001";

    /// <summary>SEQUENCE { OID 2.23.136.1.1.13, OCTET STRING EF_DIR }.</summary>
    private const string Encoded = "3020" + "060667810801010D" + "0416" + EfDir;

    private const string PaceInfo = "3012" + "060A04007F00070202040202" + "020102" + "02010D";

    [Fact]
    public void getInstance_parsesEFDIRInfo()
    {
        SecurityInfo? securityInfo = SecurityInfo.GetInstance(Asn1Object.FromByteArray(Convert.FromHexString(Encoded)));

        var efDirInfo = Assert.IsType<EFDIRInfo>(securityInfo);
        Assert.Equal(SecurityInfo.ID_EFDIR, efDirInfo.GetObjectIdentifier());
        Assert.Equal("id-EFDIR", efDirInfo.GetProtocolOIDString());
        Assert.Equal(Convert.FromHexString(EfDir), efDirInfo.GetEFDIR());
    }

    [Fact]
    public void getEncoded_roundTrip() => Assert.Equal(Encoded, Convert.ToHexString(new EFDIRInfo(Convert.FromHexString(EfDir)).GetEncoded()!));

    [Fact]
    public void getEFDIRFile_comparesWithEFDIR()
    {
        var efDirInfo = new EFDIRInfo(Convert.FromHexString(EfDir));
        var efDir = new EFDIRFile([EFDIRFile.LDS1_EMRTD_AID, EFDIRFile.TRAVEL_RECORDS_AID]);

        Assert.Equal(efDir, efDirInfo.GetEFDIRFile());
        // EF.DIR with the Travel Records application hidden.
        Assert.NotEqual(new EFDIRFile([EFDIRFile.LDS1_EMRTD_AID]), efDirInfo.GetEFDIRFile());
    }

    /// <summary>A SET (as in EF.CardSecurity) with a PACEInfo (id-PACE-ECDH-GM-AES-CBC-CMAC-128, version 2, parameter 13)
    /// and the EFDIRInfo.</summary>
    [Fact]
    public void securityInfoSet_keepsEFDIRInfo()
    {
        var file = new CardAccessFile(new MemoryStream(Convert.FromHexString("3136" + PaceInfo + Encoded)));

        IReadOnlyCollection<SecurityInfo> securityInfos = file.GetSecurityInfos();
        Assert.Equal(2, securityInfos.Count);
        Assert.Contains(new EFDIRInfo(Convert.FromHexString(EfDir)), securityInfos);
    }

    [Fact]
    public void dg14_withEFDIRInfo_keepsIt()
    {
        var dg14 = new DG14File(new MemoryStream(Convert.FromHexString("6E38" + "3136" + PaceInfo + Encoded)));

        Assert.Equal(2, dg14.GetSecurityInfos().Count);
        Assert.Contains(new EFDIRInfo(Convert.FromHexString(EfDir)), dg14.GetSecurityInfos());
    }

    /// <summary>Before EFDIRInfo was supported, an id-EFDIR SecurityInfo was skipped as unsupported; a malformed one still
    /// is (an INTEGER instead of an OCTET STRING).</summary>
    [Fact]
    public void dg14_malformedEFDIRInfo_skipped()
    {
        const string malformed = "300B" + "060667810801010D" + "020101";
        var dg14 = new DG14File(new MemoryStream(Convert.FromHexString("6E23" + "3121" + PaceInfo + malformed)));

        Assert.IsType<PACEInfo>(Assert.Single(dg14.GetSecurityInfos()));
    }

    [Fact]
    public void wrongOID_illegalArgument() => Assert.ThrowsAny<ArgumentException>(() => new EFDIRInfo(SecurityInfo.ID_AA, []));

    [Fact]
    public void getEFDIR_returnsCopy()
    {
        var efDirInfo = new EFDIRInfo(Convert.FromHexString(EfDir));
        efDirInfo.GetEFDIR()[0] = 0;

        Assert.Equal(Convert.FromHexString(EfDir), efDirInfo.GetEFDIR());
    }

    [Fact]
    public void equals()
    {
        var efDirInfo = new EFDIRInfo(Convert.FromHexString(EfDir));
        Assert.Equal(new EFDIRInfo(Convert.FromHexString(EfDir)), efDirInfo);
        Assert.Equal(new EFDIRInfo(Convert.FromHexString(EfDir)).GetHashCode(), efDirInfo.GetHashCode());
        Assert.NotEqual(new EFDIRInfo([]), efDirInfo);
        Assert.False(efDirInfo.Equals(null));
        Assert.Equal("EFDIRInfo [protocol: id-EFDIR, eFDIR: " + EfDir + "]", efDirInfo.ToString());
    }
}

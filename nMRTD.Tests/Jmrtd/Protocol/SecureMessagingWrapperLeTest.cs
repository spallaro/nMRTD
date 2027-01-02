using nMRTD.Protocol;
using nMRTD.SmartCards;
using Org.BouncyCastle.Crypto.Parameters;

namespace nMRTD.Tests.Jmrtd.Protocol;

/// <summary>
/// Port of JMRTD's <c>org.jmrtd.protocol.SecureMessagingWrapperLeTest</c> (JMRTD 0.8.11, 15420403): the Le of protected
/// command APDUs is 0x00 or 0x0000 (Doc 9303-11 (8th ed.), 9.8.4, Figure 5), whatever the maximum transceive length.
/// </summary>
public class SecureMessagingWrapperLeTest
{
    [Fact]
    public void shortCommand_le00() => Assert.Equal(256, CreateAesWrapper(65536).Wrap(ReadBinary(0xDF)).Ne);

    [Fact]
    public void largeLe_le0000() => Assert.Equal(65536, CreateAesWrapper(256).Wrap(ReadBinary(1000)).Ne);

    [Fact]
    public void largeCommandData_le0000() =>
        Assert.Equal(65536, CreateDesEdeWrapper(256).Wrap(new CommandApdu(0x00, 0x2A, 0x00, 0xBE, new byte[300])).Ne);

    private static CommandApdu ReadBinary(int le) => new(0x00, 0xB0, 0x00, 0x00, le);

    private static SecureMessagingWrapper CreateAesWrapper(int maxTransceiveLength) =>
        new AESSecureMessagingWrapper(Key(16), Key(16), maxTransceiveLength, true, 0L);

    private static SecureMessagingWrapper CreateDesEdeWrapper(int maxTransceiveLength) =>
        new DESedeSecureMessagingWrapper(Key(24), Key(24), maxTransceiveLength, true, 0L);

    private static KeyParameter Key(int length) => new(Enumerable.Range(0, length).Select(i => (byte)i).ToArray());
}

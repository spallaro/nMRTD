using nMRTD.SmartCards;

namespace nMRTD.Tests.Helpers;

/// <summary>The connection of the scripted reader, with the answers of a simulated chip.</summary>
internal sealed class ChipOnReader(CardService connection, SimulatedChip chip) : CardService
{
    public override bool IsOpen => connection.IsOpen;

    public override void Open()
    {
        connection.Open();
        chip.Open();
    }

    public override ResponseApdu Transmit(CommandApdu commandApdu) => chip.Transmit(commandApdu);

    public override byte[] GetAtr() => chip.GetAtr();

    public override bool IsConnectionLost(Exception exception) => connection.IsConnectionLost(exception);

    public override void Close()
    {
        chip.Close();
        connection.Close();
    }
}

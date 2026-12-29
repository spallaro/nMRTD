using PCSC;
using PCSC.Exceptions;

namespace nMRTD.Tests.Helpers;

/// <summary>A PC/SC context factory whose contexts follow a script, numbering the calls from 0.</summary>
internal sealed class FakePcsc : IContextFactory
{
    public Func<int, string[]?> Readers { get; init; } = _ => [];

    public Func<int, SCardError?> EstablishError { get; init; } = _ => null;

    public Func<int, SCardReaderState[], SCardError> StatusChange { get; init; } = (_, _) => SCardError.Timeout;

    public bool CancelFails { get; init; }

    /// <summary>The error of the connection to a reader, or null if it succeeds.</summary>
    public Func<int, string, SCardError?> ConnectError { get; init; } = (_, _) => null;

    public List<(string Reader, SCardShareMode Mode)> Connections { get; } = [];

    /// <summary>The connections open now.</summary>
    public int OpenConnections { get; private set; }

    public int EstablishCalls { get; private set; }

    public int ReadersCalls { get; private set; }

    public int StatusChangeCalls { get; private set; }

    public int CancelCalls { get; private set; }

    public int DisposeCalls { get; private set; }

    public string[] LastReaderNames { get; private set; } = [];

    public Dictionary<string, SCRState> LastCurrentStates { get; } = [];

    public ISCardContext Establish(SCardScope scope)
    {
        SCardError? error = EstablishError(EstablishCalls++);
        if (error is SCardError e)
        {
            throw new PCSCException(e, "Scripted failure");
        }
        return new Context(this);
    }

    private sealed class Context(FakePcsc pcsc) : ISCardContext
    {
        public IntPtr Handle => IntPtr.Zero;

        public int MaxAtrSize => 33;

        public IntPtr Infinite => new(-1);

        public string[] GetReaders() => pcsc.Readers(pcsc.ReadersCalls++)!;

        public SCardError GetStatusChange(IntPtr timeout, SCardReaderState[] readerStates)
        {
            pcsc.LastReaderNames = [.. readerStates.Select(s => s.ReaderName)];
            foreach (SCardReaderState state in readerStates)
            {
                pcsc.LastCurrentStates[state.ReaderName] = state.CurrentState;
            }
            return pcsc.StatusChange(pcsc.StatusChangeCalls++, readerStates);
        }

        public SCardError Cancel()
        {
            pcsc.CancelCalls++;
            return pcsc.CancelFails ? throw new PCSCException(SCardError.InvalidHandle, "Closing") : SCardError.Success;
        }

        public void Dispose() => pcsc.DisposeCalls++;

        public void Establish(SCardScope scope) => throw new NotSupportedException();

        public void Release() => throw new NotSupportedException();

        public SCardError CheckValidity() => throw new NotSupportedException();

        public bool IsValid() => throw new NotSupportedException();

        public string[] GetReaders(string[] groups) => throw new NotSupportedException();

        public string[] GetReaderGroups() => throw new NotSupportedException();

        public ICardHandle Connect(string readerName, SCardShareMode mode, SCardProtocol preferredProtocol) => throw new NotSupportedException();

        public ICardReader ConnectReader(string readerName, SCardShareMode mode, SCardProtocol preferredProtocol)
        {
            int call = pcsc.Connections.Count;
            pcsc.Connections.Add((readerName, mode));
            if (pcsc.ConnectError(call, readerName) is SCardError error)
            {
                throw new PCSCException(error, "Scripted failure");
            }
            return new Reader(pcsc, readerName, mode);
        }

        public SCardReaderState GetReaderStatus(string readerName) => throw new NotSupportedException();

        public SCardReaderState[] GetReaderStatus(string[] readerNames) => throw new NotSupportedException();
    }

    /// <summary>A connection that can only be closed: the tests put a simulated chip in its place.</summary>
    private sealed class Reader : ICardReader
    {
        private readonly FakePcsc _pcsc;

        public Reader(FakePcsc pcsc, string name, SCardShareMode mode)
        {
            _pcsc = pcsc;
            Name = name;
            Mode = mode;
            IsConnected = true;
            pcsc.OpenConnections++;
        }

        public string Name { get; }

        public SCardShareMode Mode { get; }

        public SCardProtocol Protocol => SCardProtocol.T1;

        public ICardHandle CardHandle => throw new NotSupportedException();

        public bool IsConnected { get; private set; }

        public void Disconnect(SCardReaderDisposition disposition)
        {
            if (IsConnected)
            {
                IsConnected = false;
                _pcsc.OpenConnections--;
            }
        }

        public void Dispose() => Disconnect(SCardReaderDisposition.Leave);

        public void Reconnect(SCardShareMode mode, SCardProtocol preferredProtocol, SCardReaderDisposition initialExecution) => throw new NotSupportedException();

        public IDisposable Transaction(SCardReaderDisposition disposition) => throw new NotSupportedException();

        public int Transmit(byte[] sendBuffer, byte[] receiveBuffer) => throw new NotSupportedException();

        public int Transmit(IntPtr sendPci, byte[] sendBuffer, byte[] receiveBuffer) => throw new NotSupportedException();

        public int Transmit(SCardPCI sendPci, byte[] sendBuffer, byte[] receiveBuffer) => throw new NotSupportedException();

        public int Transmit(IntPtr sendPci, byte[] sendBuffer, int sendBufferLength, IntPtr receivePci, byte[] receiveBuffer, int receiveBufferLength) => throw new NotSupportedException();

        public int Transmit(IntPtr sendPci, byte[] sendBuffer, int sendBufferLength, byte[] receiveBuffer, int receiveBufferLength) => throw new NotSupportedException();

        public int Transmit(IntPtr sendPci, byte[] sendBuffer, int sendBufferLength, SCardPCI receivePci, byte[] receiveBuffer, int receiveBufferLength) => throw new NotSupportedException();

        public int Transmit(SCardPCI sendPci, byte[] sendBuffer, int sendBufferLength, SCardPCI receivePci, byte[] receiveBuffer, int receiveBufferLength) => throw new NotSupportedException();

        public int Transmit(SCardPCI sendPci, byte[] sendBuffer, int sendBufferLength, byte[] receiveBuffer, int receiveBufferLength) => throw new NotSupportedException();

        public int Control(IntPtr controlCode, byte[] sendBuffer, int sendBufferLength, byte[] receiveBuffer, int receiveBufferSize) => throw new NotSupportedException();

        public int Control(IntPtr controlCode, byte[] sendBuffer, byte[] receiveBuffer) => throw new NotSupportedException();

        public ReaderStatus GetStatus() => throw new NotSupportedException();

        public int GetAttrib(IntPtr attributeId, byte[] receiveBuffer, int receiveBufferSize) => throw new NotSupportedException();

        public int GetAttrib(IntPtr attributeId, byte[] receiveBuffer) => throw new NotSupportedException();

        public int GetAttrib(SCardAttribute attributeId, byte[] receiveBuffer, int receiveBufferSize) => throw new NotSupportedException();

        public int GetAttrib(SCardAttribute attributeId, byte[] receiveBuffer) => throw new NotSupportedException();

        public byte[] GetAttrib(SCardAttribute attributeId) => throw new NotSupportedException();

        public byte[] GetAttrib(IntPtr attributeId) => throw new NotSupportedException();

        public void SetAttrib(IntPtr attributeId, byte[] sendBuffer, int sendBufferLength) => throw new NotSupportedException();

        public void SetAttrib(IntPtr attributeId, byte[] sendBuffer) => throw new NotSupportedException();

        public void SetAttrib(SCardAttribute attributeId, byte[] sendBuffer, int sendBufferLength) => throw new NotSupportedException();

        public void SetAttrib(SCardAttribute attributeId, byte[] sendBuffer) => throw new NotSupportedException();
    }
}

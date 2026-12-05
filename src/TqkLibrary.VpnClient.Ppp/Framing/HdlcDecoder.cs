namespace TqkLibrary.VpnClient.Ppp.Framing
{
    /// <summary>
    /// Streaming decoder for HDLC-async PPP (RFC 1662). Feed arbitrary byte chunks via <see cref="Push"/>;
    /// it un-stuffs, splits on 0x7E flags, verifies the FCS-16, and raises each valid frame's content.
    /// </summary>
    public sealed class HdlcDecoder
    {
        /// <summary>
        /// Largest un-stuffed frame kept (address/control + protocol + the largest PPP MRU 65535 + FCS). Bytes past it
        /// up to the next flag are discarded, so a stream that never sends 0x7E cannot grow the buffer without bound.
        /// </summary>
        internal const int MaxFrameSize = 4 + 65535 + 2;

        readonly List<byte> _buffer = new(256);
        bool _escaped;
        bool _overflow;

        /// <summary>Raised for each frame whose FCS verifies; argument is the content (without flags/FCS).</summary>
        public event Action<ReadOnlyMemory<byte>>? FrameReceived;

        /// <summary>Pushes a chunk of received bytes through the decoder.</summary>
        public void Push(ReadOnlySpan<byte> data)
        {
            foreach (byte b in data)
            {
                if (b == HdlcFramer.Flag)
                {
                    if (_buffer.Count > 0 && !_overflow)
                        TryComplete();
                    _buffer.Clear();
                    _escaped = false;
                    _overflow = false;
                    continue;
                }

                if (b == HdlcFramer.ControlEscape)
                {
                    _escaped = true;
                    continue;
                }

                if (_buffer.Count >= MaxFrameSize)
                {
                    // Oversized frame: drop what we have and ignore the rest until the next flag.
                    _overflow = true;
                    _buffer.Clear();
                }
                if (!_overflow) _buffer.Add(_escaped ? (byte)(b ^ 0x20) : b);
                _escaped = false;
            }
        }

        void TryComplete()
        {
            // Need at least the 2-byte FCS.
            if (_buffer.Count < 3) return;

            int contentLen = _buffer.Count - 2;
            byte[] raw = _buffer.ToArray();
            ReadOnlySpan<byte> content = raw.AsSpan(0, contentLen);
            ushort received = (ushort)(raw[contentLen] | (raw[contentLen + 1] << 8));
            if (Fcs16.Compute(content) != received)
                return; // bad FCS -> drop silently

            FrameReceived?.Invoke(content.ToArray());
        }
    }
}

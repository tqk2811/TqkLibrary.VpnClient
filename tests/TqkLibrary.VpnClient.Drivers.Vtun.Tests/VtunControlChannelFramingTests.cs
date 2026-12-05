using TqkLibrary.VpnClient.Vtun.Wire;
using TqkLibrary.VpnClient.Vtun.Wire.Enums;
using Xunit;

namespace TqkLibrary.VpnClient.Drivers.Vtun.Tests
{
    /// <summary>
    /// Regression: an oversized data frame (length above FRAME_SIZE + overhead) must have its body drained, otherwise
    /// those bytes are read as the next frame header and the TCP stream stays misaligned.
    /// </summary>
    public class VtunControlChannelFramingTests
    {
        [Fact]
        public async Task ReadFrame_OversizedFrame_BodyIsSkipped_NextFrameStaysAligned()
        {
            var pipe = new ByteStreamPipe();
            var channel = new VtunControlChannel(pipe.ClientSide);
            const int oversized = 0x0fff;
            byte[] bad = new byte[2 + oversized];
            bad[0] = 0x0f; bad[1] = 0xff;
            for (int i = 2; i < bad.Length; i++) bad[i] = 0x10; // would decode as CONN_CLOSE if misread as a header
            byte[] payload = { 1, 2, 3, 4 };
            await pipe.ServerSide.WriteAsync(bad, TestContext.Current.CancellationToken);
            await pipe.ServerSide.WriteAsync(VtunFrameCodec.EncodeData(payload), TestContext.Current.CancellationToken);

            VtunFrameHeader first = await channel.ReadFrameAsync(TestContext.Current.CancellationToken);
            VtunFrameHeader second = await channel.ReadFrameAsync(TestContext.Current.CancellationToken);

            Assert.Equal(VtunFrameType.BadFrame, first.Type);
            Assert.Equal(VtunFrameType.Data, second.Type);
            Assert.Equal(payload, channel.LastPayload);
        }
    }
}

using System.Text;
using Xunit;

namespace TqkLibrary.VpnClient.SoftEther.Tests
{
    /// <summary>
    /// Regression: the HTTP reader of the SoftEther control exchange must refuse an absurd <c>Content-Length</c> instead
    /// of allocating a body array of that size (client-side DoS from a hostile or broken server).
    /// </summary>
    public class SoftEtherHttpReaderTests
    {
        [Fact]
        public async Task ReadHttpPack_OversizedContentLength_IsRejectedBeforeAllocating()
        {
            (DuplexPipe client, DuplexPipe server) = DuplexPipe.CreatePair();
            byte[] header = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n");
            await server.WriteAsync(header, TestContext.Current.CancellationToken);
            await server.DisposeAsync(); // EOF after the header: no body follows

            var ex = await Assert.ThrowsAsync<SoftEtherProtocolException>(
                () => SoftEtherHandshake.ReadHttpPackAsync(client, TestContext.Current.CancellationToken).AsTask());
            Assert.Contains("cap", ex.Message);
        }
    }
}

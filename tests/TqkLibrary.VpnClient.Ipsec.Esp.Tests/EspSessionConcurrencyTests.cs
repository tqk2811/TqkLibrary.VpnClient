using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using TqkLibrary.VpnClient.Ipsec.Esp;
using Xunit;

namespace TqkLibrary.VpnClient.Ipsec.Esp.Tests
{
    /// <summary>
    /// Regression: <see cref="EspSession.Protect"/> is called from several threads (L2TP control timers + PPP data), and
    /// each call must claim a distinct sequence number — a duplicate reuses the AES-GCM nonce under the same key.
    /// </summary>
    public class EspSessionConcurrencyTests
    {
        [Fact]
        public void Protect_ConcurrentCallers_NeverReuseSequence()
        {
            byte[] key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
            EspCipherSuite suite = EspCipherSuite.AesGcm(key, new byte[] { 9, 8, 7, 6 });
            var session = new EspSession(0x01020304, suite, 0x05060708, suite);
            const int threads = 8, perThread = 20000;
            var seen = new ConcurrentDictionary<uint, byte>();
            int duplicates = 0;
            using var start = new Barrier(threads);
            Parallel.For(0, threads, new ParallelOptions { MaxDegreeOfParallelism = threads }, _ =>
            {
                start.SignalAndWait();
                for (int i = 0; i < perThread; i++)
                {
                    byte[] packet = session.Protect(new byte[1]);
                    if (!seen.TryAdd(EspConstants.ReadSequence(packet), 0)) Interlocked.Increment(ref duplicates);
                }
            });
            Assert.Equal(0, duplicates);
            Assert.Equal((uint)(threads * perThread), session.OutboundSequence);
        }
    }
}

// Tests for hysteria2-protocol.js. Run with run-tests.ps1, which loads both
// files into a headless browser page with a <pre id="out"> element.
(async () => {
  const out = [];
  let failed = 0;
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  const text = (s) => new TextEncoder().encode(s);
  const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const check = (name, cond) => {
    out.push((cond ? 'ok    ' : 'FAIL  ') + name);
    if (!cond) failed++;
  };
  const throws = (fn) => {
    try {
      fn();
      return false;
    } catch {
      return true;
    }
  };

  try {
    // --- varints: RFC 9000 appendix A.1 examples, plus size boundaries
    const vectors = [
      [37, '25'], [15293, '7bbd'], [494878333, '9d7f3e7d'], [0x401, '4401'],
      [63, '3f'], [64, '4040'], [16383, '7fff'], [16384, '80004000'],
      [1073741823, 'bfffffff'], [1073741824, 'c000000040000000'],
      [Number.MAX_SAFE_INTEGER, 'c01fffffffffffff'],
    ];
    check('varint encodes to the expected bytes', vectors.every(([v, h]) => hex(writeVarint(v)) === h));
    check('varint decodes back', vectors.every(([v]) => {
      const r = readVarint(writeVarint(v));
      return r.value === v && r.length === varintLength(v);
    }));
    check('varint decode reports a truncated value', readVarint(Uint8Array.of(0x7b)) === null);

    // --- TCP request
    const addr = 'example.com:443';
    check('TCP request bytes (no padding)', hex(encodeTcpRequest(addr, 0)) === '44010f' + hex(text(addr)) + '00');
    const req = encodeTcpRequest(addr);
    const parsedReq = decodeTcpRequest(req);
    check('TCP request round trip with random padding', parsedReq.address === addr && parsedReq.length === req.length);
    check('TCP request padding is 64 to 512 bytes', req.length - 20 >= 64 && req.length - 20 <= 512);
    let prefixesOk = true;
    for (let i = 0; i < req.length; i++) if (decodeTcpRequest(req.subarray(0, i)) !== null) prefixesOk = false;
    check('TCP request: every incomplete prefix asks for more bytes', prefixesOk);
    check('TCP request with a wrong frame type is rejected', throws(() => decodeTcpRequest(Uint8Array.of(0x44, 0x02, 0x00, 0x00))));

    // --- TCP response
    const refused = encodeTcpResponse(false, 'connection refused', 0);
    check('TCP response bytes (no padding)', hex(refused) === '0112' + hex(text('connection refused')) + '00');
    const parsedRes = decodeTcpResponse(concatBytes(encodeTcpResponse(true, 'hi', 300), text('payload')));
    check('TCP response round trip, payload offset correct', parsedRes.ok && parsedRes.message === 'hi' && parsedRes.length === 1 + 1 + 2 + 2 + 300);

    // --- UDP messages
    const dns = { sessionId: 0x01020304, packetId: 0x0506, address: '1.1.1.1:53', payload: Uint8Array.of(0xde, 0xad) };
    const dgram = encodeUdpMessage(dns);
    check('UDP message bytes', hex(dgram) === '0102030405060001' + '0a' + hex(text('1.1.1.1:53')) + 'dead');
    const back = decodeUdpMessage(dgram);
    check('UDP message round trip', back.sessionId === dns.sessionId && back.packetId === dns.packetId
      && back.fragCount === 1 && back.address === dns.address && same(back.payload, dns.payload));

    // --- UDP fragmentation
    const big = crypto.getRandomValues(new Uint8Array(3000));
    const frags = fragmentUdpMessage({ sessionId: 7, packetId: 9, address: '8.8.8.8:53', payload: big }, 1200);
    check('3000-byte payload splits into 3 datagrams of at most 1200 bytes', frags.length === 3 && frags.every((f) => f.length <= 1200));
    const defrag = new UdpDefragmenter();
    const results = [...frags].reverse().map((f) => defrag.feed(decodeUdpMessage(f)));
    check('fragments reassemble, even out of order', results[0] === null && results[1] === null && same(results[2].payload, big));

    const lossy = new UdpDefragmenter();
    lossy.feed(decodeUdpMessage(frags[0]));
    lossy.feed(decodeUdpMessage(frags[2]));
    const next = fragmentUdpMessage({ sessionId: 7, packetId: 10, address: '8.8.8.8:53', payload: big }, 1200);
    const nextResults = next.map((f) => lossy.feed(decodeUdpMessage(f)));
    check('a lost fragment drops that packet; the next packet still arrives', same(nextResults[2].payload, big)
      && lossy.feed(decodeUdpMessage(frags[1])) === null);

    // --- authentication
    const authReq = buildAuthRequest('secret', { rxBytesPerSec: 12500000 });
    check('auth request shape', authReq.method === 'POST' && authReq.authority === 'hysteria' && authReq.path === '/auth'
      && authReq.headers['hysteria-auth'] === 'secret' && authReq.headers['hysteria-cc-rx'] === '12500000'
      && authReq.headers['hysteria-padding'].length >= 256);
    const authRes = buildAuthResponse({ udpEnabled: true, rx: 0 });
    const parsedAuth = parseAuthResponse(authRes.status, authRes.headers);
    check('auth response 233 accepted', parsedAuth.ok && parsedAuth.udpEnabled && parsedAuth.serverRx === 0);
    check('auth response "auto" rate', parseAuthResponse(233, { 'hysteria-cc-rx': 'auto' }).serverRx === 'auto');
    check('any other status is a failure', parseAuthResponse(200, {}).ok === false);

    // --- openTcp against an in-memory stream pair playing the server
    const c2s = new TransformStream();
    const s2c = new TransformStream();
    let serverSaw = '';
    let serverGot = new Uint8Array(0);
    (async () => {
      const r = c2s.readable.getReader();
      const w = s2c.writable.getWriter();
      let buf = new Uint8Array(0);
      let request;
      while (!(request = decodeTcpRequest(buf))) buf = concatBytes(buf, (await r.read()).value);
      serverSaw = request.address;
      // response and the first payload bytes in a single chunk
      await w.write(concatBytes(encodeTcpResponse(true, 'connected'), text('hello ')));
      await w.write(text('world'));
      serverGot = (await r.read()).value;
      await w.close();
    })();
    const tunnel = await openTcp({ readable: s2c.readable, writable: c2s.writable }, 'example.com:80');
    const tw = tunnel.writable.getWriter();
    const sent = tw.write(text('GET / HTTP/1.1'));
    let received = new Uint8Array(0);
    const tr = tunnel.readable.getReader();
    for (;;) {
      const { value, done } = await tr.read();
      if (done) break;
      received = concatBytes(received, value);
    }
    await sent;
    check('openTcp: server saw the destination', serverSaw === 'example.com:80');
    check('openTcp: payload after the response is delivered intact', new TextDecoder().decode(received) === 'hello world');
    check('openTcp: client payload reaches the server unframed', new TextDecoder().decode(serverGot) === 'GET / HTTP/1.1');

    // --- openTcp when the proxy refuses
    const a = new TransformStream();
    const b = new TransformStream();
    (async () => {
      await a.readable.getReader().read();
      const w = b.writable.getWriter();
      await w.write(encodeTcpResponse(false, 'blocked by ACL'));
    })();
    let refusal = '';
    try {
      await openTcp({ readable: b.readable, writable: a.writable }, 'internal.example:22');
    } catch (e) {
      refusal = e.message;
    }
    check('openTcp: refusal surfaces the server message', refusal.includes('blocked by ACL'));
  } catch (e) {
    out.push('FAIL  unexpected exception: ' + (e && e.stack ? e.stack : e));
    failed++;
  }

  out.push('');
  out.push(failed ? `RESULT: ${failed} FAILED` : 'RESULT: ALL PASSED');
  document.getElementById('out').textContent = out.join('\n');
})();

// Hysteria 2 wire protocol, message layer only.
// Spec: https://v2.hysteria.network/docs/developers/Protocol/
//
// This file builds and parses every message the protocol defines. It does NOT
// include a transport: Hysteria 2 runs on raw QUIC streams and QUIC datagrams,
// and something else has to provide those. A browser page or extension cannot;
// a runtime with a raw QUIC API (for example Node's experimental node:quic) can.
//
// Not included: the optional Salamander and Gecko packet obfuscation layers.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const TCP_REQUEST_ID = 0x401; // first varint on every TCP proxy stream
export const AUTH_OK_STATUS = 233; // HTTP status that means "authenticated"

// The spec sets no size limits. These are sanity bounds so a broken or hostile
// peer cannot make a decoder buffer forever.
export const MAX_ADDRESS_LENGTH = 2048;
export const MAX_MESSAGE_LENGTH = 2048;
export const MAX_PADDING_LENGTH = 4096;

// ---------------------------------------------------------------- bytes

export function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function randomInt(min, max) {
  return min + Math.floor(Math.random() * (max - min + 1));
}

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

function randomText(n) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  return Array.from(randomBytes(n), (b) => alphabet[b % alphabet.length]).join('');
}

// ---------------------------------------------------------------- varint

// QUIC variable-length integer (RFC 9000, section 16): the top two bits of the
// first byte give the total size, 1, 2, 4 or 8 bytes.
export function varintLength(value) {
  if (value < 0x40) return 1;
  if (value < 0x4000) return 2;
  if (value < 0x40000000) return 4;
  return 8;
}

export function writeVarint(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError(`bad varint value: ${value}`);
  const size = varintLength(value);
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  if (size === 1) view.setUint8(0, value);
  else if (size === 2) view.setUint16(0, value | 0x4000);
  else if (size === 4) view.setUint32(0, (value | 0x80000000) >>> 0);
  else view.setBigUint64(0, BigInt(value) | 0xc000000000000000n);
  return out;
}

/** Returns { value, length }, or null when `buf` ends before the varint does. */
export function readVarint(buf, offset = 0) {
  if (offset >= buf.length) return null;
  const length = 1 << (buf[offset] >> 6);
  if (offset + length > buf.length) return null;
  const view = new DataView(buf.buffer, buf.byteOffset + offset, length);
  let value;
  if (length === 1) value = view.getUint8(0) & 0x3f;
  else if (length === 2) value = view.getUint16(0) & 0x3fff;
  else if (length === 4) value = view.getUint32(0) & 0x3fffffff;
  else {
    const big = view.getBigUint64(0) & 0x3fffffffffffffffn;
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError('varint too large for a JS number');
    value = Number(big);
  }
  return { value, length };
}

// ---------------------------------------------------------------- authentication

// Authentication is an ordinary HTTP/3 request, so that a server can pass for a
// web server to anyone who does not know the password.

/** The HTTP/3 request a client sends first on a new connection. */
export function buildAuthRequest(auth, { rxBytesPerSec = 0 } = {}) {
  return {
    method: 'POST',
    authority: 'hysteria',
    path: '/auth',
    headers: {
      'hysteria-auth': auth,
      // Our maximum receive rate. 0 means "unknown": the server must then use
      // a normal congestion control algorithm instead of a fixed send rate.
      'hysteria-cc-rx': String(rxBytesPerSec),
      'hysteria-padding': randomText(randomInt(256, 2047)),
    },
  };
}

/** Interpret the server's reply. `headers` is a plain object with lower-case names. */
export function parseAuthResponse(status, headers = {}) {
  if (status !== AUTH_OK_STATUS) return { ok: false };
  const rx = headers['hysteria-cc-rx'];
  return {
    ok: true,
    udpEnabled: headers['hysteria-udp'] === 'true',
    // 'auto': we must use congestion control. 0: the server sets no limit.
    serverRx: rx === 'auto' ? 'auto' : Number(rx) || 0,
  };
}

/** Server side: the reply to a correct password. */
export function buildAuthResponse({ udpEnabled = true, rx = 0 } = {}) {
  return {
    status: AUTH_OK_STATUS,
    headers: {
      'hysteria-udp': String(udpEnabled),
      'hysteria-cc-rx': String(rx),
      'hysteria-padding': randomText(randomInt(256, 2047)),
    },
  };
}

// ---------------------------------------------------------------- TCP proxying

// One proxied TCP connection = one QUIC bidirectional stream.
//
//   TCPRequest:  varint 0x401 | varint address length | address | varint padding length | padding
//   TCPResponse: uint8 status (0 ok, 1 error) | varint message length | message
//                | varint padding length | padding
//
// After an OK response the stream carries the TCP payload, unframed.

/** `address` is "host:port", for example "example.com:443" or "[2001:db8::1]:443". */
export function encodeTcpRequest(address, paddingLength = randomInt(64, 512)) {
  const addr = encoder.encode(address);
  if (addr.length === 0 || addr.length > MAX_ADDRESS_LENGTH) throw new RangeError('bad address length');
  return concatBytes(
    writeVarint(TCP_REQUEST_ID),
    writeVarint(addr.length),
    addr,
    writeVarint(paddingLength),
    randomBytes(paddingLength),
  );
}

// Reads "varint length, then that many bytes". Returns null if incomplete.
function readSized(buf, offset, max, what) {
  const len = readVarint(buf, offset);
  if (!len) return null;
  if (len.value > max) throw new RangeError(`${what} too long: ${len.value}`);
  const start = offset + len.length;
  const end = start + len.value;
  if (end > buf.length) return null;
  return { bytes: buf.subarray(start, end), end };
}

/**
 * Server side. Returns { address, length } or null if more bytes are needed.
 * `length` is how many bytes of `buf` the request used; payload starts there.
 */
export function decodeTcpRequest(buf) {
  const id = readVarint(buf, 0);
  if (!id) return null;
  if (id.value !== TCP_REQUEST_ID) throw new Error(`not a TCP request: frame type 0x${id.value.toString(16)}`);
  const addr = readSized(buf, id.length, MAX_ADDRESS_LENGTH, 'address');
  if (!addr) return null;
  if (addr.bytes.length === 0) throw new Error('empty address');
  const padding = readSized(buf, addr.end, MAX_PADDING_LENGTH, 'padding');
  if (!padding) return null;
  return { address: decoder.decode(addr.bytes), length: padding.end };
}

export function encodeTcpResponse(ok, message = '', paddingLength = randomInt(128, 1024)) {
  const msg = encoder.encode(message);
  if (msg.length > MAX_MESSAGE_LENGTH) throw new RangeError('message too long');
  return concatBytes(
    Uint8Array.of(ok ? 0x00 : 0x01),
    writeVarint(msg.length),
    msg,
    writeVarint(paddingLength),
    randomBytes(paddingLength),
  );
}

/** Client side. Returns { ok, message, length } or null if more bytes are needed. */
export function decodeTcpResponse(buf) {
  if (buf.length < 1) return null;
  if (buf[0] > 1) throw new Error(`bad TCP response status: ${buf[0]}`);
  const msg = readSized(buf, 1, MAX_MESSAGE_LENGTH, 'message');
  if (!msg) return null;
  const padding = readSized(buf, msg.end, MAX_PADDING_LENGTH, 'padding');
  if (!padding) return null;
  return { ok: buf[0] === 0, message: decoder.decode(msg.bytes), length: padding.end };
}

/**
 * Client side: run the TCP handshake on a fresh bidirectional stream.
 *
 * `stream` is { readable, writable } of Uint8Array chunks (WHATWG streams).
 * Resolves to { readable, writable } carrying the proxied TCP bytes, or
 * rejects if the proxy refused the destination.
 */
export async function openTcp(stream, address) {
  const writer = stream.writable.getWriter();
  await writer.write(encodeTcpRequest(address));
  writer.releaseLock();

  const reader = stream.readable.getReader();
  let buf = new Uint8Array(0);
  let response;
  while (!(response = decodeTcpResponse(buf))) {
    const { value, done } = await reader.read();
    if (done) throw new Error('stream closed before the proxy replied');
    buf = concatBytes(buf, value);
  }
  if (!response.ok) {
    await reader.cancel();
    throw new Error(`proxy refused ${address}: ${response.message}`);
  }

  // Payload can arrive in the same chunk as the response; hand it on first.
  const early = buf.subarray(response.length);
  const readable = new ReadableStream({
    start(controller) {
      if (early.length) controller.enqueue(early);
    },
    async pull(controller) {
      const { value, done } = await reader.read();
      if (done) controller.close();
      else controller.enqueue(value);
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
  return { readable, writable: stream.writable };
}

// ---------------------------------------------------------------- UDP proxying

// Each proxied UDP packet is one QUIC datagram (or several, if fragmented):
//
//   uint32 session ID | uint16 packet ID | uint8 fragment ID | uint8 fragment count
//   | varint address length | address | payload
//
// The session ID stands for one local UDP socket. There is no open or close
// message: the first packet with a new session ID creates the session.

const UDP_FIXED_HEADER = 8;

export function encodeUdpMessage({ sessionId, packetId = 0, fragId = 0, fragCount = 1, address, payload }) {
  const addr = encoder.encode(address);
  if (addr.length === 0 || addr.length > MAX_ADDRESS_LENGTH) throw new RangeError('bad address length');
  const head = new Uint8Array(UDP_FIXED_HEADER);
  const view = new DataView(head.buffer);
  view.setUint32(0, sessionId);
  view.setUint16(4, packetId);
  view.setUint8(6, fragId);
  view.setUint8(7, fragCount);
  return concatBytes(head, writeVarint(addr.length), addr, payload);
}

export function decodeUdpMessage(buf) {
  if (buf.length < UDP_FIXED_HEADER) throw new Error('UDP message too short');
  const view = new DataView(buf.buffer, buf.byteOffset, buf.length);
  const addr = readSized(buf, UDP_FIXED_HEADER, MAX_ADDRESS_LENGTH, 'address');
  if (!addr || addr.bytes.length === 0) throw new Error('UDP message truncated');
  return {
    sessionId: view.getUint32(0),
    packetId: view.getUint16(4),
    fragId: view.getUint8(6),
    fragCount: view.getUint8(7),
    address: decoder.decode(addr.bytes),
    payload: buf.subarray(addr.end),
  };
}

/**
 * Encode one UDP packet as one or more datagrams, none larger than
 * `maxDatagramSize` (the QUIC connection's current datagram limit).
 */
export function fragmentUdpMessage({ sessionId, packetId, address, payload }, maxDatagramSize) {
  const addrLen = encoder.encode(address).length;
  const room = maxDatagramSize - UDP_FIXED_HEADER - varintLength(addrLen) - addrLen;
  if (room <= 0) throw new RangeError('datagram size too small for the header');
  const fragCount = Math.max(1, Math.ceil(payload.length / room));
  if (fragCount > 255) throw new RangeError('payload needs more than 255 fragments');
  const out = [];
  for (let fragId = 0; fragId < fragCount; fragId++) {
    const part = payload.subarray(fragId * room, (fragId + 1) * room);
    out.push(encodeUdpMessage({ sessionId, packetId, fragId, fragCount, address, payload: part }));
  }
  return out;
}

/**
 * Reassembles fragmented UDP messages for one session. Like the reference
 * implementation it tracks one packet at a time: a fragment of a different
 * packet abandons the one in progress. Losing any fragment loses the packet.
 */
export class UdpDefragmenter {
  #packetId = -1;
  #parts = [];
  #received = 0;

  /** Feed a decoded message. Returns a complete message, or null if still waiting. */
  feed(msg) {
    if (msg.fragCount <= 1) return msg;
    if (msg.fragId >= msg.fragCount) return null;
    if (msg.packetId !== this.#packetId || msg.fragCount !== this.#parts.length) {
      this.#packetId = msg.packetId;
      this.#parts = new Array(msg.fragCount).fill(null);
      this.#received = 0;
    }
    if (this.#parts[msg.fragId] === null) {
      this.#parts[msg.fragId] = msg.payload;
      this.#received++;
    }
    if (this.#received < this.#parts.length) return null;
    const payload = concatBytes(...this.#parts);
    this.#packetId = -1;
    this.#parts = [];
    this.#received = 0;
    return { ...msg, fragId: 0, fragCount: 1, payload };
  }
}

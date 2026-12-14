'use strict';
// Zero-dependency Node app: HTTP ok + VLESS over WebSocket (/ws) + subscription (/sub).
// Secrets come from environment variables only (public repo must not contain them):
//   UUID          required in production, same value on every service
//   SUB_TOKEN     optional but recommended; /sub then needs ?token=<SUB_TOKEN>
//   NODE_US_HOST  public domain of the US West (California) service
//   NODE_SG_HOST  public domain of the Southeast Asia (Singapore) service
//   PORT          set to 8080 on Railway (target port 8080)
const http = require('http');
const net = require('net');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 8080);
const UUID = (process.env.UUID || '').trim().toLowerCase();
const SUB_TOKEN = (process.env.SUB_TOKEN || '').trim();
const NODE_US_HOST = (process.env.NODE_US_HOST || '').trim();
const NODE_SG_HOST = (process.env.NODE_SG_HOST || '').trim();

function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}
const UUID_BYTES = uuidToBytes(UUID);
if (!UUID_BYTES) {
  console.error('UUID env var missing or invalid; /ws will reject all connections.');
}

function vlessLink(host, remark) {
  const q = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    type: 'ws',
    host,
    path: '/ws',
    sni: host,
  });
  return `vless://${UUID}@${host}:443?${q.toString()}#${encodeURIComponent(remark)}`;
}

function subscriptionBody(reqHost) {
  const links = [];
  if (NODE_US_HOST) links.push(vlessLink(NODE_US_HOST, '美国加利福尼亚机房'));
  if (NODE_SG_HOST) links.push(vlessLink(NODE_SG_HOST, '新加坡机房'));
  if (links.length === 0 && reqHost) {
    // Before both domains are configured, fall back to this service's own host.
    links.push(vlessLink(reqHost, 'Railway节点'));
  }
  return Buffer.from(links.join('\n'), 'utf8').toString('base64');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/' || url.pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('ok');
    return;
  }
  if (url.pathname === '/sub') {
    if (SUB_TOKEN && url.searchParams.get('token') !== SUB_TOKEN) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
      return;
    }
    if (!UUID_BYTES) {
      res.writeHead(503, { 'Content-Type': 'text/plain' });
      res.end('UUID not configured');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(subscriptionBody(req.headers.host));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('not found');
});

// ---- Minimal WebSocket server (RFC 6455), binary frames ----
function wsAcceptKey(key) {
  return crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
}

function wsFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode; header[1] = 126; header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode; header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

// Parse complete frames out of `buf`; returns { frames, rest }.
function parseFrames(buf) {
  const frames = [];
  let off = 0;
  while (true) {
    if (buf.length - off < 2) break;
    const b0 = buf[off], b1 = buf[off + 1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let p = off + 2;
    if (len === 126) {
      if (buf.length - p < 2) break;
      len = buf.readUInt16BE(p); p += 2;
    } else if (len === 127) {
      if (buf.length - p < 8) break;
      const big = buf.readBigUInt64BE(p); p += 8;
      if (big > 64n * 1024n * 1024n) throw new Error('frame too large');
      len = Number(big);
    }
    let mask = null;
    if (masked) {
      if (buf.length - p < 4) break;
      mask = buf.subarray(p, p + 4); p += 4;
    }
    if (buf.length - p < len) break;
    let payload = Buffer.from(buf.subarray(p, p + len));
    if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
    frames.push({ fin, opcode, payload });
    off = p + len;
  }
  return { frames, rest: buf.subarray(off) };
}

// ---- VLESS header parsing ----
// Returns { version, host, port, payload } or null if incomplete, throws on invalid.
function parseVlessHeader(buf) {
  if (buf.length < 1 + 16 + 1) return null;
  const version = buf[0];
  if (version !== 0) throw new Error('bad version');
  if (!UUID_BYTES || !buf.subarray(1, 17).equals(UUID_BYTES)) throw new Error('bad uuid');
  const addonLen = buf[17];
  let p = 18 + addonLen;
  if (buf.length < p + 1 + 2 + 1) return null;
  const command = buf[p]; p += 1;
  if (command !== 1) throw new Error('only TCP command supported'); // 2=UDP, 3=MUX
  const port = buf.readUInt16BE(p); p += 2;
  const addrType = buf[p]; p += 1;
  let host;
  if (addrType === 1) {
    if (buf.length < p + 4) return null;
    host = [...buf.subarray(p, p + 4)].join('.'); p += 4;
  } else if (addrType === 2) {
    if (buf.length < p + 1) return null;
    const l = buf[p]; p += 1;
    if (buf.length < p + l) return null;
    host = buf.subarray(p, p + l).toString('utf8'); p += l;
  } else if (addrType === 3) {
    if (buf.length < p + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(p + i).toString(16));
    host = parts.join(':'); p += 16;
  } else {
    throw new Error('bad address type');
  }
  return { version, host, port, payload: buf.subarray(p) };
}

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  const key = req.headers['sec-websocket-key'];
  if (url.pathname !== '/ws' || !key) { socket.destroy(); return; }

  const headers = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${wsAcceptKey(key)}`,
  ];
  // Early-data clients pass the first chunk base64url-encoded in this header.
  let earlyData = null;
  const proto = req.headers['sec-websocket-protocol'];
  if (proto) {
    headers.push(`Sec-WebSocket-Protocol: ${proto.split(',')[0].trim()}`);
    try { earlyData = Buffer.from(proto.split(',')[0].trim(), 'base64url'); } catch { earlyData = null; }
  }
  socket.write(headers.join('\r\n') + '\r\n\r\n');
  socket.setNoDelay(true);

  let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
  let fragParts = [];
  let headerBuf = Buffer.alloc(0);
  let upstream = null;
  let upstreamReady = false;
  let pending = [];
  let closed = false;

  function closeAll() {
    if (closed) return;
    closed = true;
    try { socket.write(wsFrame(0x8, Buffer.alloc(0))); } catch {}
    socket.destroy();
    if (upstream) upstream.destroy();
  }

  function feedData(chunk) {
    if (upstream) {
      if (upstreamReady) upstream.write(chunk);
      else pending.push(chunk);
      return;
    }
    headerBuf = Buffer.concat([headerBuf, chunk]);
    let parsed;
    try { parsed = parseVlessHeader(headerBuf); } catch { closeAll(); return; }
    if (!parsed) {
      if (headerBuf.length > 8192) closeAll();
      return;
    }
    upstream = net.connect(parsed.port, parsed.host);
    upstream.setNoDelay(true);
    upstream.on('connect', () => {
      upstreamReady = true;
      // VLESS response header: version + addon length 0
      if (!closed) socket.write(wsFrame(0x2, Buffer.from([parsed.version, 0])));
      if (parsed.payload.length) upstream.write(parsed.payload);
      for (const c of pending) upstream.write(c);
      pending = [];
    });
    upstream.on('data', (d) => { if (!closed) socket.write(wsFrame(0x2, d)); });
    upstream.on('error', closeAll);
    upstream.on('close', closeAll);
  }

  if (earlyData && earlyData.length) feedData(earlyData);

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    let out;
    try { out = parseFrames(buf); } catch { closeAll(); return; }
    buf = Buffer.from(out.rest);
    for (const f of out.frames) {
      if (f.opcode === 0x8) { closeAll(); return; }
      if (f.opcode === 0x9) { socket.write(wsFrame(0xa, f.payload)); continue; }
      if (f.opcode === 0xa) continue;
      if (f.opcode === 0x1 || f.opcode === 0x2 || f.opcode === 0x0) {
        fragParts.push(f.payload);
        if (f.fin) {
          const msg = Buffer.concat(fragParts);
          fragParts = [];
          feedData(msg);
          if (closed) return;
        }
      }
    }
  });
  socket.on('error', closeAll);
  socket.on('close', closeAll);
});

server.listen(PORT, () => console.log(`listening on ${PORT}`));

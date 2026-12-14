const dgram = require("node:dgram");
const net = require("node:net");
const http = require("node:http");

const QTYPE = {
  A: 1,
  NS: 2,
  CNAME: 5,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  ANY: 255
};

const QTYPE_NAME = Object.fromEntries(Object.entries(QTYPE).map(([k, v]) => [v, k]));

function encodeDomainName(domain) {
  const clean = String(domain || "").replace(/\.$/, "");
  if (!clean) return Buffer.from([0]);
  const parts = clean.split(".");
  const buffers = [];
  for (const part of parts) {
    const len = Buffer.byteLength(part, "utf8");
    if (len > 63) throw new Error("DNS label exceeds 63 bytes: " + part);
    buffers.push(Buffer.from([len]), Buffer.from(part, "utf8"));
  }
  buffers.push(Buffer.from([0]));
  return Buffer.concat(buffers);
}

function decodeDomainName(buf, offset = 0) {
  const labels = [];
  let pos = offset;
  let jumped = false;
  let endOffset = offset;
  let hops = 0;

  while (pos < buf.length) {
    if (++hops > 64) throw new Error("DNS pointer loop detected");
    const len = buf[pos];
    if (len === 0) {
      if (!jumped) endOffset = pos + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      const ptr = ((len & 0x3f) << 8) | buf[pos + 1];
      if (!jumped) endOffset = pos + 2;
      pos = ptr;
      jumped = true;
      continue;
    }
    pos += 1;
    labels.push(buf.subarray(pos, pos + len).toString("utf8"));
    pos += len;
    if (!jumped) endOffset = pos;
  }

  return { name: labels.join("."), nextOffset: endOffset };
}

function encodeIpv4(ip) {
  const parts = String(ip).split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error("Invalid IPv4 address: " + ip);
  }
  return Buffer.from(parts);
}

function encodeIpv6(ip) {
  const halves = String(ip).split("::");
  if (halves.length > 2) throw new Error("Invalid IPv6 address: " + ip);
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) throw new Error("Invalid IPv6 address: " + ip);
  const groups = [...left, ...Array(missing).fill("0"), ...right];
  const out = Buffer.alloc(16);
  groups.forEach((g, idx) => {
    const val = parseInt(g || "0", 16);
    if (!Number.isFinite(val) || val < 0 || val > 0xffff) {
      throw new Error("Invalid IPv6 group: " + g);
    }
    out.writeUInt16BE(val, idx * 2);
  });
  return out;
}

function encodeRdata(type, value) {
  const upper = String(type).toUpperCase();
  if (upper === "A") return encodeIpv4(value);
  if (upper === "AAAA") return encodeIpv6(value);
  if (upper === "CNAME" || upper === "NS") return encodeDomainName(value);
  if (upper === "TXT") {
    const txtBuf = Buffer.from(String(value), "utf8");
    if (txtBuf.length > 255) throw new Error("TXT record exceeds 255 bytes");
    return Buffer.concat([Buffer.from([txtBuf.length]), txtBuf]);
  }
  if (upper === "MX") {
    const pref = Number(value.priority ?? 10);
    const prefBuf = Buffer.alloc(2);
    prefBuf.writeUInt16BE(pref, 0);
    return Buffer.concat([prefBuf, encodeDomainName(value.exchange || value)]);
  }
  throw new Error("Unsupported record type: " + type);
}

function parseDnsPacket(buf) {
  if (buf.length < 12) throw new Error("DNS packet too short");
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qdcount = buf.readUInt16BE(4);
  const questions = [];
  let offset = 12;

  for (let i = 0; i < qdcount; i += 1) {
    const decoded = decodeDomainName(buf, offset);
    offset = decoded.nextOffset;
    const qtype = buf.readUInt16BE(offset);
    const qclass = buf.readUInt16BE(offset + 2);
    offset += 4;
    questions.push({
      name: decoded.name.toLowerCase(),
      qtype,
      type: QTYPE_NAME[qtype] || String(qtype),
      qclass
    });
  }

  return { id, flags, questions, rawQuestionEnd: offset };
}

function buildDnsQuery(domain, type = "A", id = 0x1234) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // Standard query, recursion desired
  header.writeUInt16BE(1, 4);
  const qname = encodeDomainName(domain);
  const meta = Buffer.alloc(4);
  meta.writeUInt16BE(QTYPE[String(type).toUpperCase()] || QTYPE.A, 0);
  meta.writeUInt16BE(1, 2); // IN
  return Buffer.concat([header, qname, meta]);
}

function buildDnsResponse(queryBuf, parsedQuery, answers = [], rcode = 0) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(parsedQuery.id, 0);
  const rd = parsedQuery.flags & 0x0100;
  const respFlags = 0x8000 | 0x0400 | rd | 0x0080 | (rcode & 0x0f);
  header.writeUInt16BE(respFlags, 2);
  header.writeUInt16BE(parsedQuery.questions.length, 4);
  header.writeUInt16BE(answers.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  const questionSection = queryBuf.subarray(12, parsedQuery.rawQuestionEnd);
  const answerBuffers = answers.map((ans) => {
    const nameBuf = encodeDomainName(ans.name);
    const rdata = encodeRdata(ans.type, ans.value);
    const rrHeader = Buffer.alloc(10);
    rrHeader.writeUInt16BE(QTYPE[String(ans.type).toUpperCase()] || QTYPE.A, 0);
    rrHeader.writeUInt16BE(1, 2); // IN
    rrHeader.writeUInt32BE(Number(ans.ttl ?? 60), 4);
    rrHeader.writeUInt16BE(rdata.length, 8);
    return Buffer.concat([nameBuf, rrHeader, rdata]);
  });

  return Buffer.concat([header, questionSection, ...answerBuffers]);
}

class MockDnsServer {
  constructor(opts = {}) {
    this.dnsPort = Number(opts.dnsPort ?? 5353);
    this.httpPort = Number(opts.httpPort ?? 8230);
    this.records = [];
    this.stats = {
      udpQueries: 0,
      tcpQueries: 0,
      answered: 0,
      nxdomain: 0
    };

    for (const rec of opts.records || []) {
      this.addRecord(rec);
    }

    this.udpServer = dgram.createSocket("udp4");
    this.udpServer.on("message", (msg, rinfo) => {
      this.stats.udpQueries += 1;
      const reply = this.resolvePacket(msg);
      if (reply) this.udpServer.send(reply, rinfo.port, rinfo.address);
    });

    this.tcpServer = net.createServer((socket) => {
      let buf = Buffer.alloc(0);
      socket.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
          const frameLen = buf.readUInt16BE(0);
          if (buf.length < 2 + frameLen) break;
          const packet = buf.subarray(2, 2 + frameLen);
          buf = buf.subarray(2 + frameLen);
          this.stats.tcpQueries += 1;
          const reply = this.resolvePacket(packet);
          if (reply) {
            const prefix = Buffer.alloc(2);
            prefix.writeUInt16BE(reply.length, 0);
            socket.write(Buffer.concat([prefix, reply]));
          }
        }
      });
    });

    this.httpServer = http.createServer((req, res) => this.#handleHttp(req, res));
  }

  addRecord({ name, type = "A", value, ttl = 60 }) {
    if (!name || value === undefined) throw new Error("name and value are required");
    const rec = {
      name: String(name).toLowerCase().replace(/\.$/, ""),
      type: String(type).toUpperCase(),
      value,
      ttl: Number(ttl)
    };
    this.records.push(rec);
    return rec;
  }

  #matchesDomain(pattern, queryName) {
    if (pattern === queryName) return true;
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(1); // ".example.test"
      return queryName.endsWith(suffix) && queryName.length > suffix.length;
    }
    return false;
  }

  lookup(domain, type = "A") {
    const qName = String(domain).toLowerCase().replace(/\.$/, "");
    const qType = String(type).toUpperCase();
    return this.records
      .filter((r) => this.#matchesDomain(r.name, qName) && (qType === "ANY" || r.type === qType || r.type === "CNAME"))
      .map((r) => ({ ...r, name: qName }));
  }

  resolvePacket(queryBuf) {
    try {
      const parsed = parseDnsPacket(queryBuf);
      const q = parsed.questions[0];
      if (!q) return null;

      const domainExists = this.records.some((r) => this.#matchesDomain(r.name, q.name));
      if (!domainExists) {
        this.stats.nxdomain += 1;
        return buildDnsResponse(queryBuf, parsed, [], 3); // NXDOMAIN
      }

      const answers = this.lookup(q.name, q.type);
      this.stats.answered += 1;
      return buildDnsResponse(queryBuf, parsed, answers, 0);
    } catch {
      return null;
    }
  }

  async #handleHttp(req, res) {
    if (req.url === "/_dns/stats" && req.method === "GET") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ recordCount: this.records.length, stats: this.stats }, null, 2));
      return;
    }

    if (req.url === "/records" && req.method === "GET") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ records: this.records }, null, 2));
      return;
    }

    if (req.url === "/records" && req.method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
        const added = this.addRecord(body);
        res.writeHead(201, { "content-type": "application/json" });
        res.end(JSON.stringify(added));
      } catch (err) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: err.message }));
      }
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  }

  async start() {
    await new Promise((resolve) => this.udpServer.bind(this.dnsPort, "127.0.0.1", resolve));
    const actualDnsPort = this.udpServer.address().port;
    await new Promise((resolve) => this.tcpServer.listen(actualDnsPort, "127.0.0.1", resolve));
    await new Promise((resolve) => this.httpServer.listen(this.httpPort, "127.0.0.1", resolve));
    return {
      dnsPort: actualDnsPort,
      httpPort: this.httpServer.address().port
    };
  }

  async stop() {
    this.udpServer.close();
    this.tcpServer.closeAllConnections?.();
    this.httpServer.closeAllConnections?.();
    await Promise.all([
      new Promise((r) => this.tcpServer.close(r)),
      new Promise((r) => this.httpServer.close(r))
    ]);
  }
}

module.exports = {
  MockDnsServer,
  buildDnsQuery,
  parseDnsPacket,
  decodeDomainName,
  QTYPE
};

const test = require("node:test");
const assert = require("node:assert/strict");
const dgram = require("node:dgram");
const { Resolver } = require("node:dns").promises;
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const { MockDnsServer, buildDnsQuery } = require("../src/dns");

const execFileAsync = promisify(execFile);

test("MockDnsServer resolves A, AAAA, TXT, and wildcard records via Node dns.Resolver", async () => {
  const srv = new MockDnsServer({
    dnsPort: 0,
    httpPort: 0,
    records: [
      { name: "service.local.test", type: "A", value: "127.0.0.42" },
      { name: "*.apps.test", type: "A", value: "10.0.0.99" },
      { name: "service.local.test", type: "AAAA", value: "::1" },
      { name: "service.local.test", type: "TXT", value: "v=nano1" }
    ]
  });

  const addrs = await srv.start();
  const resolver = new Resolver();
  resolver.setServers(["127.0.0.1:" + addrs.dnsPort]);

  const ipv4 = await resolver.resolve4("service.local.test");
  assert.deepEqual(ipv4, ["127.0.0.42"]);

  const wild = await resolver.resolve4("billing.apps.test");
  assert.deepEqual(wild, ["10.0.0.99"]);

  const ipv6 = await resolver.resolve6("service.local.test");
  assert.deepEqual(ipv6, ["::1"]);

  const txt = await resolver.resolveTxt("service.local.test");
  assert.deepEqual(txt, [["v=nano1"]]);

  await assert.rejects(() => resolver.resolve4("missing.unknown.test"), /ENOTFOUND/);

  await srv.stop();
});

test("MockDnsServer adds records dynamically over HTTP POST /records", async () => {
  const srv = new MockDnsServer({ dnsPort: 0, httpPort: 0 });
  const addrs = await srv.start();
  const base = "http://127.0.0.1:" + addrs.httpPort;

  const addRes = await fetch(base + "/records", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name: "dynamic.nano", type: "A", value: "127.0.0.7" })
  });
  assert.equal(addRes.status, 201);

  const pkt = buildDnsQuery("dynamic.nano", "A", 0xabcd);
  const reply = await new Promise((resolve, reject) => {
    const sock = dgram.createSocket("udp4");
    sock.once("message", (msg) => {
      sock.close();
      resolve(msg);
    });
    sock.once("error", reject);
    sock.send(pkt, addrs.dnsPort, "127.0.0.1");
  });

  assert.equal(reply.readUInt16BE(0), 0xabcd);
  assert.equal(reply.readUInt16BE(6), 1); // 1 answer RR

  await srv.stop();
});

test("CLI --help exits 0 and prints usage", async () => {
  const { stdout } = await execFileAsync(process.execPath, ["bin/cli.js", "--help"], { encoding: "utf8" });
  assert.match(stdout, /Usage: nano-dns/);
});

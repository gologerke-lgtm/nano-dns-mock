#!/usr/bin/env node
const { parseArgs } = require("node:util");
const { MockDnsServer } = require("../src/dns");

const { values } = parseArgs({
  options: {
    port: { type: "string", short: "p", default: "5353" },
    "http-port": { type: "string", default: "8230" },
    record: { type: "string", short: "r", multiple: true, default: [] },
    help: { type: "boolean", short: "h", default: false }
  }
});

if (values.help) {
  console.log("Usage: nano-dns [options]\n\nOptions:\n  -p, --port <number>        UDP/TCP DNS listen port (default: 5353)\n      --http-port <number>   HTTP control API port (default: 8230)\n  -r, --record <spec>        Seed record as name:type:value (e.g. api.local:A:127.0.0.1)\n  -h, --help                 Show this help message");
  process.exit(0);
}

const srv = new MockDnsServer({
  dnsPort: Number(values.port),
  httpPort: Number(values["http-port"])
});

for (const spec of values.record) {
  const [name, type, ...rest] = spec.split(":");
  if (name && type && rest.length > 0) {
    srv.addRecord({ name, type, value: rest.join(":") });
  }
}

srv.start().then((addrs) => {
  console.log("nano-dns-mock UDP/TCP listening on 127.0.0.1:" + addrs.dnsPort + " (HTTP API on :" + addrs.httpPort + ")");
});

process.on("SIGINT", async () => {
  await srv.stop();
  process.exit(0);
});

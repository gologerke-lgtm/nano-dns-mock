# nano-dns-mock

Zero-dependency RFC 1035 UDP/TCP mock DNS server and binary DNS packet encoder/decoder with a live HTTP control API.

## Features
- Pure Binary RFC 1035 Engine: Encodes and decodes A, AAAA, CNAME, MX, and TXT records over both UDP and length-prefixed TCP.
- Wildcard & NXDOMAIN Support: Resolves *.domain wildcards and returns RFC-compliant NXDOMAIN responses for unknown zones.
- Runtime HTTP Control API: Seed or mutate DNS zones on the fly via GET/POST /records and inspect query stats via GET /_dns/stats.

## Usage
Start the DNS server with node bin/cli.js --port 5353 --record api.local:A:127.0.0.1 and run tests with npm test.

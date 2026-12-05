// Precompress the build so the panel never compresses at runtime: the Go
// server sends file.br / file.gz to browsers that accept them.
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, gzipSync, constants } from "node:zlib";

function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { walk(p); continue; }
    if (!/\.(js|css|svg|html)$/.test(name) || name === "index.html") continue;
    const buf = readFileSync(p);
    if (buf.length < 512) continue;
    writeFileSync(p + ".br", brotliCompressSync(buf, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }));
    // zlib stamps the build OS into the gzip header (byte 9: 0x0a on Windows,
    // 0x03 on Linux); pin it so the output is the same on every platform.
    const gz = gzipSync(buf, { level: 9 });
    gz[9] = 3;
    writeFileSync(p + ".gz", gz);
  }
}
walk("dist");

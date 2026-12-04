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
    writeFileSync(p + ".gz", gzipSync(buf, { level: 9 }));
  }
}
walk("dist");

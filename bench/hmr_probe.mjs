// Measure Vite hot-reload latency: edit a file, time until the dev server pushes the update over
// its HMR WebSocket, then fetch the updated module the way a browser would.
// usage: node hmr_probe.mjs <port> <file, relative to the project> [rounds]
import { readFileSync, writeFileSync } from "node:fs";

const [port, file, rounds = "5"] = process.argv.slice(2);
const base = `http://127.0.0.1:${port}`;
const RESULT = "@@BENCH-RESULT@@";
const original = readFileSync(file, "utf8");
const results = [];
let pending = null;

// Vite 6+ only accepts HMR connections that carry the token it embeds in /@vite/client.
const client = await (await fetch(`${base}/@vite/client`)).text();
const token = (client.match(/wsToken\s*=\s*["']([^"']+)["']/) || [])[1];
const ws = new WebSocket(`ws://127.0.0.1:${port}/${token ? `?token=${encodeURIComponent(token)}` : ""}`, "vite-hmr");
ws.onmessage = (event) => {
  const msg = JSON.parse(event.data);
  if (pending && (msg.type === "update" || msg.type === "full-reload")) {
    const resolve = pending;
    pending = null;
    resolve(msg);
  }
};
await new Promise((resolve, reject) => {
  ws.onopen = resolve;
  ws.onerror = () => reject(new Error("could not open the HMR WebSocket"));
});
await new Promise((r) => setTimeout(r, 500));

try {
  for (let i = 1; i <= Number(rounds); i++) {
    const update = new Promise((resolve, reject) => {
      pending = resolve;
      setTimeout(() => reject(new Error("no hot-reload message within 10 s")), 10_000);
    });
    const t0 = performance.now();
    writeFileSync(file, `${original}\n// hmr probe ${i} ${Date.now()}\n`);
    const msg = await update;
    const notified = performance.now() - t0;
    const path = msg.updates?.[0]?.path ?? `/${file}`;
    await (await fetch(`${base}${path}?t=${Date.now()}`)).text();
    results.push({ notified_ms: Math.round(notified), fetched_ms: Math.round(performance.now() - t0), type: msg.type });
    await new Promise((r) => setTimeout(r, 300));
  }
} catch (error) {
  results.push({ error: String(error.message || error) });
} finally {
  writeFileSync(file, original);
  ws.close();
}
console.log(RESULT + JSON.stringify(results));
process.exit(0);

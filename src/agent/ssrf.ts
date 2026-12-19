// Out-of-band SSRF detection for the exploration layer (explore.ssrf).
//
// A server-side request forgery is blind by nature: the proof is not in the HTTP
// response, it is that the SERVER itself reached out to a destination the caller
// chose. So we prove it the industry-standard way (Burp Collaborator / interactsh):
// stand up an ephemeral listener on an address the target can reach, inject a
// callback URL carrying a unique nonce into the candidate parameter, and if the
// listener is hit with that nonce, the target performed the request — proven.
// Generic, definitive, no signature for any target. If nothing calls back within
// the window it stays a lead (a firewall, no egress, or simply not vulnerable).

import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type Server } from "node:http";
import { AddressInfo, isIP } from "node:net";

export interface Callback {
  /** The URL to inject; hitting it records the nonce. */
  url: (nonce: string) => string;
  /** Nonces seen by the listener (path or Host header carried them). */
  hits: () => string[];
  close: () => Promise<void>;
  port: number;
}

/** Record what a callback request carried. The nonce may ride any path segment (structured SSRF builds
 *  /a/b/<nonce>), the query, or a subdomain label: record them all, capped to bound memory. */
function record(seen: string[], reqUrl: string | undefined, hostHeader: string | undefined): void {
  const u = new URL(reqUrl ?? "/", "http://x");
  const fromHost = (hostHeader ?? "").split(":")[0] ?? "";
  for (const v of [...u.pathname.split("/"), u.searchParams.get("t") ?? "", fromHost, ...fromHost.split(".")]) if (v) seen.push(v.slice(0, 200));
  // The newest are kept: a listener that has been up for long, or hit by other traffic, still sees the next nonce.
  if (seen.length > MAX_SEEN) seen.splice(0, seen.length - MAX_SEEN);
}
const MAX_SEEN = 5000;

/**
 * Start an OOB listener. `host` is the address to advertise in callback URLs —
 * the one the TARGET can reach back (e.g. the host's docker bridge IP for a
 * container target, or a public collaborator for a remote target). The listener
 * binds that address when it is a local IP (loopback stays loopback), and all
 * interfaces only when it is a name or an address this machine does not hold
 * (a forwarded public collaborator). It keeps the 5000 most recent tokens.
 */
export async function startCallback(host: string, fixedPort = 0): Promise<Callback> {
  const seen: string[] = [];
  const srv: Server = createServer((req, res) => {
    try {
      record(seen, req.url, req.headers.host);
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    } catch { try { res.writeHead(400); res.end(); } catch { /* socket gone */ } }
  });
  // A bad request line or an occupied fixed port must fail the validation cleanly,
  // never crash the process with an unhandled 'error'.
  const listen = (addr: string) => new Promise<number>((resolve, reject) => {
    srv.once("error", reject);
    srv.listen(fixedPort, addr, () => { srv.removeListener("error", reject); resolve((srv.address() as AddressInfo).port); });
  });
  let port: number;
  if (isIP(host)) {
    try { port = await listen(host); }
    catch (e) { if ((e as NodeJS.ErrnoException).code !== "EADDRNOTAVAIL") throw e; port = await listen("0.0.0.0"); }
  } else port = await listen("0.0.0.0");
  const authority = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host; // bracket IPv6 literals
  return {
    port,
    url: (nonce: string) => `http://${authority}:${port}/${nonce}`,
    hits: () => seen.slice(),
    close: () => new Promise<void>((r) => srv.close(() => r())),
  };
}

/** Proven iff the listener was hit with our nonce. Pure, testable. */
export function ssrfOracle(input: { nonce: string; hits: string[] }): { verdict: "proven" | "lead"; reason: string } {
  if (input.hits.includes(input.nonce)) return { verdict: "proven", reason: "the server made an outbound request to our listener (out-of-band callback received)" };
  return { verdict: "lead", reason: "no callback received: a firewall, no egress, or not vulnerable" };
}

/* ---------------- a collector on another machine ---------------- */
// The listener above only works when the target can reach the machine Crenel runs on. Often it cannot (a
// firewall between a container network and its host, a target in a cloud and Crenel on a laptop). The same
// listener then runs where the target CAN reach it (`crenel collector`), and Crenel reads its hits back over
// HTTP. Reading needs a key (CRENEL_COLLECTOR_KEY on both sides), compared in constant time, so a collector on
// a shared network does not hand one run's nonces to another reader. The collector speaks plain HTTP: when the
// path between Crenel and the collector is not private, put it behind a TLS reverse proxy and give
// ssrfCollectorUrl as https (the read goes through safeFetch, which speaks both).

export const COLLECTOR_HITS_PATH = "/__crenel/hits";
export const COLLECTOR_KEY_HEADER = "x-crenel-collector-key";
export const MIN_COLLECTOR_KEY = 16;

/** Run a collector: every request is recorded and answered "ok"; the hits are served to the key holder only. */
export async function startCollector(bind: string, port: number, key: string): Promise<{ port: number; close: () => Promise<void> }> {
  if (key.length < MIN_COLLECTOR_KEY) throw new Error(`the collector key needs ${MIN_COLLECTOR_KEY} characters or more`);
  const want = createHash("sha256").update(key).digest();
  const seen: string[] = [];
  const srv: Server = createServer((req, res) => {
    try {
      const path = new URL(req.url ?? "/", "http://x").pathname;
      if (path === COLLECTOR_HITS_PATH) {
        const got = createHash("sha256").update(String(req.headers[COLLECTOR_KEY_HEADER] ?? "")).digest();
        if (!timingSafeEqual(got, want)) { res.writeHead(403); res.end(); return; }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ hits: seen }));
        return;
      }
      record(seen, req.url, req.headers.host);
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    } catch { try { res.writeHead(400); res.end(); } catch { /* socket gone */ } }
  });
  const bound = await new Promise<number>((resolve, reject) => {
    srv.once("error", reject);
    srv.listen(port, bind, () => { srv.removeListener("error", reject); resolve((srv.address() as AddressInfo).port); });
  });
  return { port: bound, close: () => new Promise<void>((r) => srv.close(() => r())) };
}

/** A Callback whose listener is a remote collector: `host:port` is what the target reaches, `read` fetches the hits. */
/** A listener that is local (read at once) or a remote collector (asked over HTTP). */
export type AnyCallback = Omit<Callback, "hits"> & { hits: () => string[] | Promise<string[]> };

export function remoteCallback(host: string, port: number, read: () => Promise<string>): AnyCallback {
  const authority = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return {
    port,
    url: (nonce: string) => `http://${authority}:${port}/${nonce}`,
    // A collector that stops answering, or answers something else, throws: "no hit" must never mean "could not ask".
    hits: async () => {
      const hits = (JSON.parse(await read()) as { hits?: unknown }).hits;
      if (!Array.isArray(hits)) throw new Error("the collector's answer has no hits list");
      return hits.filter((h): h is string => typeof h === "string");
    },
    close: async () => {},
  };
}

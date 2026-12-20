// An API description the target serves (OpenAPI 3, Swagger 2), read as a map.
// A model shown the first kilobytes of such a document sees a fraction of the
// routes; the operations, their parameters and their body fields fit in a few
// lines each. Pure functions: nothing here sends a request, and what a
// description says is a map to explore, never a finding.
import { parse as parseYaml } from "yaml";

export interface ApiOperation { method: string; path: string; params: string[]; body: string[]; secured: boolean }

const METHODS = ["get", "post", "put", "patch", "delete"] as const;
const MAX_OPERATIONS = 300;

type Obj = Record<string, unknown>;
const obj = (x: unknown): Obj | undefined => (x && typeof x === "object" && !Array.isArray(x) ? (x as Obj) : undefined);

/** Follow a local "#/a/b" reference, a few hops at most. */
function deref(doc: Obj, node: unknown, hops = 4): Obj | undefined {
  let cur = obj(node);
  for (let i = 0; cur && typeof cur.$ref === "string" && i < hops; i++) {
    const ref = cur.$ref;
    if (!ref.startsWith("#/")) return undefined;
    let at: unknown = doc;
    for (const part of ref.slice(2).split("/")) at = obj(at)?.[part.replace(/~1/g, "/").replace(/~0/g, "~")];
    cur = obj(at);
  }
  return cur;
}

function fieldsOf(doc: Obj, schema: unknown, depth = 0): string[] {
  const s = depth > 6 ? undefined : deref(doc, schema);
  if (!s) return [];
  const out = new Set<string>(Object.keys(obj(s.properties) ?? {}));
  for (const key of ["allOf", "anyOf", "oneOf"]) if (Array.isArray(s[key])) for (const part of s[key] as unknown[]) for (const f of fieldsOf(doc, part, depth + 1)) out.add(f);
  if (s.items) for (const f of fieldsOf(doc, s.items, depth + 1)) out.add(f);
  return [...out].slice(0, 24);
}

/** The operations a served API description declares, or null when the text is not one. */
export function apiOperations(text: string): ApiOperation[] | null {
  if (text.length > 4 * 1024 * 1024 || !/paths"?\s*:/.test(text) || !/(openapi|swagger)"?\s*:/.test(text)) return null;
  let doc: Obj | undefined;
  try { doc = obj(JSON.parse(text)); } catch { try { doc = obj(parseYaml(text)); } catch { return null; } }
  const paths = obj(doc?.paths);
  if (!doc || !paths) return null;
  // Swagger 2 has a basePath; OpenAPI 3 has servers, whose first URL may carry a path ("/api/v1", "https://host/api").
  const server = obj(Array.isArray(doc.servers) ? doc.servers[0] : undefined)?.url;
  let serverPath = "";
  if (typeof server === "string") { try { serverPath = new URL(server, "http://x").pathname; } catch { serverPath = ""; } }
  const prefix = (typeof doc.basePath === "string" ? doc.basePath : serverPath).replace(/\/$/, "");
  // A requirement list protects only when none of its alternatives is the empty one ({} means: no credentials needed).
  const requires = (x: unknown) => Array.isArray(x) && x.length > 0 && x.every((alt) => Object.keys(obj(alt) ?? {}).length > 0);
  const globalSecurity = requires(doc.security);
  const ops: ApiOperation[] = [];
  for (const [path, item] of Object.entries(paths)) {
    const it = obj(item);
    if (!it || !path.startsWith("/")) continue;
    for (const m of METHODS) {
      const op = obj(it[m]);
      if (!op) continue;
      const params = [...(Array.isArray(it.parameters) ? it.parameters : []), ...(Array.isArray(op.parameters) ? op.parameters : [])]
        .map((p) => deref(doc!, p)).filter((p): p is Obj => !!p);
      const names = params.filter((p) => p.in !== "body" && typeof p.name === "string").map((p) => `${String(p.name)}${p.in === "query" ? "?" : ""}`);
      const bodyParam = params.find((p) => p.in === "body");
      const content = obj(deref(doc, op.requestBody)?.content);
      const schemas = [bodyParam?.schema, ...Object.values(content ?? {}).map((c) => obj(c)?.schema)];
      const body = [...new Set(schemas.flatMap((s) => fieldsOf(doc!, s)))].slice(0, 24);
      const secured = Array.isArray(op.security) ? requires(op.security) : globalSecurity;
      ops.push({ method: m.toUpperCase(), path: `${prefix}${path}`, params: [...new Set(names)].slice(0, 16), body, secured });
      if (ops.length >= MAX_OPERATIONS) return ops;
    }
  }
  return ops.length ? ops : null;
}

/** One line per operation, for a model: "PUT /menu/{id} [auth] params: id · body: name, price". */
export function describeOperations(ops: ApiOperation[], max = 120): string {
  const lines = ops.slice(0, max).map((o) => `${o.method} ${o.path}${o.secured ? " [auth]" : ""}${o.params.length ? ` params: ${o.params.join(", ")}` : ""}${o.body.length ? ` · body: ${o.body.join(", ")}` : ""}`);
  return lines.join("\n") + (ops.length > max ? `\n(${ops.length - max} more)` : "");
}

/** True when a requested path is an instance of a templated one ("/orders/{id}" and "/orders/42"). */
export function matchesTemplate(template: string, pathname: string): boolean {
  const norm = (p: string) => (p.length > 1 ? p.replace(/\/+$/, "") : p);
  const re = new RegExp(`^${norm(template).split(/\{[^}]*\}/).map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[^/]+")}$`);
  return re.test(norm(pathname));
}

/** The operations no sent request reached, given what was sent (method and URL). */
export function untested(ops: ApiOperation[], sent: { method: string; url: string }[]): ApiOperation[] {
  const seen = sent.map((s) => { try { return { method: s.method.toUpperCase(), path: new URL(s.url).pathname }; } catch { return null; } }).filter((x): x is { method: string; path: string } => !!x);
  const norm = (p: string) => (p.length > 1 ? p.replace(/\/+$/, "") : p);
  // A path the description names exactly ("/users/me") is that operation's alone: it does not also cover "/users/{id}".
  const exact = (s: { method: string; path: string }) => ops.some((o) => o.method === s.method && norm(o.path) === norm(s.path));
  return ops.filter((o) => !seen.some((s) => s.method === o.method && (norm(o.path) === norm(s.path) || (!exact(s) && matchesTemplate(o.path, s.path)))));
}

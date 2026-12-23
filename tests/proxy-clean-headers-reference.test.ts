import { describe, expect, test } from "bun:test";

import { cleanHeaders } from "../src/proxy.js";

/**
 * Independent model of the upstream header sanitisation contract.
 *
 * This model does not import any constant or predicate from `src/proxy.ts`:
 * the static deny list, hop-by-hop parsing, request-id grammar and prefix
 * rules are re-derived here so that a regression in the production filter
 * cannot silently drag the expectation along with it.
 */

const STATIC_HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "host",
]);

const STATIC_SENSITIVE = new Set([
  "proxy-authorization",
  "proxy-authenticate",
  "payment-signature",
  "payment-required",
  "payment-response",
  "x-payment",
  "x-payment-response",
  "x-payment-required",
  "cookie",
  "set-cookie",
  "authorization",
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
]);

const REQUEST_ID_CHARS = /^[A-Za-z0-9._~-]{1,128}$/;

function referenceCleanHeaders(
  source: Readonly<Record<string, string>>,
  authHeader: string,
): Record<string, string> {
  const connectionTokens = (source["connection"] ?? "")
    .split(",")
    .map((token) => token.trim().toLowerCase())
    .filter((token) => token.length > 0);

  const denied = new Set<string>([
    ...STATIC_HOP_BY_HOP,
    ...STATIC_SENSITIVE,
    ...connectionTokens,
    authHeader.toLowerCase(),
  ]);

  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(source)) {
    if (denied.has(key)) continue;
    if (key === "x-request-id" && !REQUEST_ID_CHARS.test(value)) continue;
    if (key.startsWith("x402-") || key.startsWith("access-control-")) continue;
    out[key] = value;
  }
  return out;
}

function snapshot(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {};
  headers.forEach((value, key) => {
    result[key] = value;
  });
  return result;
}

function compare(
  entries: ReadonlyArray<readonly [string, string]>,
  authHeader: string,
): void {
  const source = new Headers(
    entries.map(([name, value]) => [name, value] as [string, string]),
  );
  const inputSnapshot = snapshot(source);
  const expected = referenceCleanHeaders(inputSnapshot, authHeader);
  const actual = snapshot(cleanHeaders(source, authHeader));
  expect(actual).toEqual(expected);
  // Filtering must never mutate the caller's Headers object.
  expect(snapshot(source)).toEqual(inputSnapshot);
}

const STATIC_DENIED = [
  ...new Set([...STATIC_HOP_BY_HOP, ...STATIC_SENSITIVE]),
].sort();

describe("cleanHeaders independent reference model", () => {
  test("strips every statically denied header while preserving safe ones", () => {
    for (const name of STATIC_DENIED) {
      compare(
        [
          [name, "should-not-pass"],
          ["Accept-Language", "en-US"],
          ["X-Custom-Trace", "keep-me"],
        ],
        "X-Upstream-Auth",
      );
    }
    expect(STATIC_DENIED.length).toBe(23);
  });

  test("matches configured auth header case-insensitively against lowercase header keys", () => {
    for (const configured of [
      "x-api-key",
      "X-Api-Key",
      "X-API-KEY",
      "x-API-KEY",
    ]) {
      compare(
        [
          ["X-Api-Key", "caller-credential"],
          ["x-api-key", "caller-credential-2"],
          ["Accept", "application/json"],
        ],
        configured,
      );
    }
    // An empty auth header name must not deny unrelated headers.
    compare([["Accept", "application/json"]], "");
  });

  test("promotes Connection-listed tokens to hop-by-hop, with OWS and mixed case", () => {
    compare(
      [
        ["Connection", " keep-alive , X-Dynamic-Hop , , X-ANOTHER-HOP "],
        ["X-Dynamic-Hop", "secret-hop"],
        ["x-another-hop", "secret-hop-2"],
        ["X-Retained", "visible"],
      ],
      "X-Upstream-Auth",
    );
    // Listing connection or x-request-id itself must not weaken the rules.
    compare(
      [
        ["CONNECTION", "Connection, X-Request-Id"],
        ["x-request-id", "req_123"],
        ["X-Retained", "visible"],
      ],
      "X-Upstream-Auth",
    );
    // Connection: close alone does not become a denial of arbitrary headers.
    compare(
      [
        ["connection", "close"],
        ["Accept", "application/json"],
      ],
      "X-Upstream-Auth",
    );
  });

  test("validates x-request-id against the exact 1..128 ASCII grammar", () => {
    const valid = ["a", "A", "0", "._~-", "a".repeat(128), "Req-123.abc_~x"];
    for (const value of valid) {
      compare(
        [
          ["X-Request-Id", value],
          ["Accept", "application/json"],
        ],
        "X-Upstream-Auth",
      );
    }
    const invalid = [
      "",
      "a".repeat(129),
      "has space",
      "slash/ok",
      "colon:ok",
      "at@ok",
      "plus+ok",
    ];
    for (const value of invalid) {
      compare(
        [
          ["X-Request-Id", value],
          ["Accept", "application/json"],
        ],
        "X-Upstream-Auth",
      );
    }
    // Non-ASCII, control bytes and CRLF are rejected by the Headers constructor
    // before cleanHeaders sees them; the model still rejects them on raw records.
    for (const value of [
      "中文",
      "line\r\ninjection",
      "\u0000nul",
      "\u007fdel",
    ]) {
      expect(
        referenceCleanHeaders(
          { "x-request-id": value, accept: "application/json" },
          "X-Upstream-Auth",
        ),
      ).toEqual({ accept: "application/json" });
    }
  });

  test("strips x402-* and access-control-* prefixes without touching lookalikes", () => {
    compare(
      [
        ["X402-Payment", "value"],
        ["x402-VERSION", "2"],
        ["Access-Control-Allow-Origin", "*"],
        ["access-control-request-method", "GET"],
        ["X-402-Payment", "lookalike"],
        ["Access-Control", "lookalike"],
        ["X-Access-Control-Note", "lookalike"],
        ["Accept", "application/json"],
      ],
      "X-Upstream-Auth",
    );
  });

  test("returns an independent Headers instance", () => {
    const source = new Headers({ Accept: "application/json" });
    const result = cleanHeaders(source, "X-Upstream-Auth");
    expect(result).not.toBe(source);
    result.set("accept", "text/plain");
    expect(source.get("accept")).toBe("application/json");
  });

  test("agrees with the model across deterministic combinations", () => {
    const names = [
      "Accept",
      "Accept-Language",
      "Content-Type",
      "X-Trace-Id",
      "X-Request-Id",
      "X-Dynamic-Hop",
      "Connection",
      "Cookie",
      "Authorization",
      "X-Api-Key",
      "Payment-Signature",
      "X402-Payment",
      "Access-Control-Allow-Origin",
      "Forwarded",
      "Host",
    ];
    const values = [
      "plain",
      "keep-alive, X-Dynamic-Hop",
      "req_123._~-",
      "bad id",
      "a".repeat(129),
      "sensitive-value",
    ];
    const authHeaders = ["X-Api-Key", "x-api-key", "X-Upstream-Auth", ""];

    // Fixed LCG seed: exhaustive-looking matrix without nondeterminism.
    let seed = 0x5eed_1234;
    const next = (modulus: number): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed % modulus;
    };

    for (let caseIndex = 0; caseIndex < 64; caseIndex += 1) {
      const entries: [string, string][] = [];
      const count = 1 + next(9);
      for (let i = 0; i < count; i += 1) {
        entries.push([
          names[next(names.length)]!,
          values[next(values.length)]!,
        ]);
      }
      compare(entries, authHeaders[next(authHeaders.length)]!);
    }
  });
});

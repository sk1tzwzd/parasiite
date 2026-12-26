/**
 * Safe injection canaries. Pure payload construction/classification only.
 *
 * These checks evaluate arithmetic, a local XML entity, an operator-style query
 * pair or a reflection marker. They never read files, call external DTDs, run
 * commands or write data.
 */

export type SstiCanary = { payload: string; products: string[]; seed: number };

/** One payload that uses common template syntaxes; each evaluates to the same product. */
export function sstiCanary(seed = Math.floor(Math.random() * 8000) + 1000): SstiCanary {
  const product = String(seed * 7);
  return {
    seed,
    products: [product],
    payload: `{{${seed}*7}}$${'{'}${seed}*7${'}'}<%=${seed}*7%>`,
  };
}

/** True when an arithmetic result appears and the raw expression does not. */
export function sstiEvaluated(body: string, canary: SstiCanary): boolean {
  return canary.products.some((product) => body.includes(product)) && !body.includes(`${canary.seed}*7`);
}

export type XxeCanary = { xml: string; marker: string };

/** Local entity only: no external DTD, network fetch or file URL. */
export function xxeCanary(marker = `vsxxe${Math.random().toString(36).slice(2, 9)}`): XxeCanary {
  return {
    marker,
    xml: `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE parasiite [<!ENTITY vscanary "${marker}">]><parasiite><message>&vscanary;</message></parasiite>`,
  };
}

export function xxeEvaluated(body: string, canary: XxeCanary): boolean {
  return body.includes(canary.marker) && !body.includes("&vscanary;");
}

export type ProtoCanary = { marker: string; params: Array<[string, string]> };

/** Marker is only evidence of reflection/parameter parsing, not prototype mutation. */
export function protoCanary(marker = `vspp${Math.random().toString(36).slice(2, 9)}`): ProtoCanary {
  return {
    marker,
    params: [
      ["__proto__[parasiite]", marker],
      ["constructor[prototype][parasiite]", marker],
    ],
  };
}

export function protoReflected(body: string, canary: ProtoCanary, baseline: string): boolean {
  return body.includes(canary.marker) && !baseline.includes(canary.marker);
}

export type NoSqlPair = { neKey: string; eqKey: string; canary: string };

/** Operator-style parameter names; values are harmless random sentinels. */
export function noSqlPair(canary = `vsnosql${Math.random().toString(36).slice(2, 9)}`): NoSqlPair {
  return {
    canary,
    neKey: "$ne",
    eqKey: "$eq",
  };
}

/** Shape shift between $ne and $eq relative to the baseline. */
export function noSqlLikely(neLen: number, eqLen: number, baselineLen: number, neStatus: number, eqStatus: number): boolean {
  if (neStatus !== 200 || eqStatus !== 200) return false;
  const spread = Math.abs(neLen - eqLen);
  return spread > Math.max(400, baselineLen * 0.2);
}

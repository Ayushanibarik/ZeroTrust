// Polyglot Benchmark Fixture — Express API (intentionally flawed for reproducible evaluation)
import crypto from "node:crypto";

export function legacySessionHash(token) {
  return crypto.createHash("md5").update(token).digest("hex");
}

export function renderGreeting(el, name) {
  el.innerHTML = name;
}

export function computeFormula(expr) {
  return eval(expr);
}

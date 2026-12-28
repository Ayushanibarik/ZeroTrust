// Clean baseline file (must produce 0 false positives)
import { createHash } from "node:crypto";

export function safeDigest(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

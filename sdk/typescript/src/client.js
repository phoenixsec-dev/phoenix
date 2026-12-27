/**
 * Thin HTTP client for the Phoenix secrets management API.
 *
 * Supports health checks, single resolve, and batch resolve.
 * No admin operations. Under 200 lines.
 */

// Denial codes look like "ACL_DENIED" (docs/denial-codes.md); anything else
// from the server is dropped rather than echoed.
const CODE_RE = /^[A-Z0-9_]{1,64}$/;
const MAX_SERVER_TEXT = 300;

/**
 * Make server-supplied text safe to show: drop control characters (including
 * terminal escapes) and Unicode format characters (bidi overrides,
 * zero-width), and cap the length.
 * @param {unknown} text
 * @returns {string}
 */
function cleanServerText(text) {
  const chars = Array.from(String(text ?? "").replace(/[\p{Cc}\p{Cf}]/gu, ""));
  if (chars.length > MAX_SERVER_TEXT) {
    return chars.slice(0, MAX_SERVER_TEXT).join("") + "...";
  }
  return chars.join("");
}

/**
 * "[CODE] text" with cleaned text, or just the text when the code is
 * missing or malformed.
 * @param {unknown} code
 * @param {unknown} text
 * @returns {string}
 */
function denialMessage(code, text) {
  const clean = cleanServerText(text);
  return typeof code === "string" && CODE_RE.test(code) ? `[${code}] ${clean}` : clean;
}

class PhoenixError extends Error {
  /**
   * @param {string} message
   * @param {number} [status=0]
   * @param {import("./client").Denial} [denial]
   */
  constructor(message, status = 0, denial) {
    super(message);
    this.name = "PhoenixError";
    this.status = status;
    // Keep raw server text out of console.error and JSON logs.
    for (const key of ["code", "detail", "next_step", "remediation"]) {
      if (typeof denial?.[key] === "string") {
        Object.defineProperty(this, key, { value: denial[key] });
      }
    }
  }
}

class PhoenixClient {
  /**
   * @param {object} [options]
   * @param {string} [options.server] - Phoenix server URL (default: PHOENIX_SERVER env or http://127.0.0.1:9090)
   * @param {string} [options.token] - Bearer token (default: PHOENIX_TOKEN env)
   * @param {number} [options.timeout] - Request timeout in ms (default: 10000)
   * @param {string} [options.sealKeyPath] - Path to seal private key file (enables sealed mode)
   */
  constructor(options = {}) {
    this.server = (
      options.server ||
      (typeof process !== "undefined" && process.env?.PHOENIX_SERVER) ||
      "http://127.0.0.1:9090"
    ).replace(/\/+$/, "");

    this.token =
      options.token ||
      (typeof process !== "undefined" && process.env?.PHOENIX_TOKEN) ||
      "";

    this.timeout = options.timeout || 10000;
    this._sealPriv = null;
    this._sealPubB64 = null;
    this._nacl = null;

    const keyPath =
      options.sealKeyPath ||
      (typeof process !== "undefined" && process.env?.PHOENIX_SEAL_KEY);
    if (keyPath) {
      // Defer to setSealKey — errors surface on first resolve call
      this._pendingSealKey = this.setSealKey(keyPath).catch((err) => {
        this._sealKeyError = err;
      });
    }
  }

  /**
   * Load a seal private key, enabling sealed mode.
   * Requires the `tweetnacl` package.
   * @param {string} path - Path to the seal private key file
   */
  async setSealKey(path) {
    let raw;
    try {
      const fs = await import("node:fs/promises");
      raw = (await fs.readFile(path, "utf8")).trim();
    } catch (err) {
      throw new PhoenixError(`reading seal key: ${err.message}`);
    }
    const privBytes = Buffer.from(raw, "base64");
    if (privBytes.length !== 32) {
      throw new PhoenixError(
        `seal key must be 32 bytes, got ${privBytes.length}`
      );
    }

    try {
      this._nacl = (await import("tweetnacl")).default;
    } catch {
      throw new PhoenixError(
        "tweetnacl is required for sealed mode: npm install tweetnacl"
      );
    }

    this._sealPriv = privBytes;
    const keyPair = this._nacl.box.keyPair.fromSecretKey(
      new Uint8Array(privBytes)
    );
    this._sealPubB64 = Buffer.from(keyPair.publicKey).toString("base64");
    this._sealKeyError = null;
  }

  /**
   * Check server health.
   * @returns {Promise<object>} Health status
   */
  async health() {
    return this._request("GET", "/v1/health");
  }

  /**
   * Resolve a single phoenix:// reference to its secret value.
   * @param {string} ref - A phoenix:// reference
   * @returns {Promise<string>} The plaintext secret value
   */
  async resolve(ref) {
    const result = await this.resolveBatch([ref]);
    if (result.errors && Object.hasOwn(result.errors, ref)) {
      // Newer servers add a per-ref code in error_codes; older ones do not.
      const denial = result.error_codes?.[ref];
      const message = result.errors[ref];
      throw new PhoenixError(denialMessage(denial?.code, message), 0, {
        ...denial,
        detail: denial?.detail || message,
      });
    }
    if (!result.values || !(ref in result.values)) {
      throw new PhoenixError(`no value returned for ${ref}`);
    }
    return result.values[ref];
  }

  /**
   * Resolve multiple phoenix:// references in one API call.
   * When sealed mode is enabled, responses are auto-decrypted transparently.
   * @param {string[]} refs - List of phoenix:// references
   * @returns {Promise<import("./client").ResolveResult>}
   */
  async resolveBatch(refs) {
    if (!refs || refs.length === 0) {
      throw new PhoenixError("refs must not be empty");
    }
    if (this._pendingSealKey) {
      await this._pendingSealKey;
      this._pendingSealKey = null;
    }
    if (this._sealKeyError) {
      throw this._sealKeyError;
    }
    const result = await this._request("POST", "/v1/resolve", { refs });

    if (this._sealPriv && result.sealed_values) {
      result.values = {};
      for (const [ref, env] of Object.entries(result.sealed_values)) {
        if (env.ref !== ref) {
          throw new PhoenixError(
            `sealed envelope ref mismatch: map key "${cleanServerText(ref)}", envelope "${cleanServerText(env.ref)}"`
          );
        }
        result.values[ref] = this._unsealEnvelope(env);
      }
      delete result.sealed_values;
    }

    return result;
  }

  /**
   * Decrypt a sealed envelope using the loaded private key.
   * @param {object} env - Sealed envelope object
   * @returns {string} Decrypted value
   */
  _unsealEnvelope(env) {
    if (!this._nacl || !this._sealPriv) {
      throw new PhoenixError("sealed mode not configured");
    }
    if (env.version !== 1) {
      throw new PhoenixError(`unsupported seal version: ${cleanServerText(env.version)}`);
    }
    if (env.algorithm !== "x25519-xsalsa20-poly1305") {
      throw new PhoenixError(`unsupported seal algorithm: ${cleanServerText(env.algorithm)}`);
    }

    const ephPub = new Uint8Array(Buffer.from(env.ephemeral_key, "base64"));
    const nonce = new Uint8Array(Buffer.from(env.nonce, "base64"));
    const ciphertext = new Uint8Array(Buffer.from(env.ciphertext, "base64"));
    const privKey = new Uint8Array(this._sealPriv);

    const plaintext = this._nacl.box.open(ciphertext, nonce, ephPub, privKey);
    if (!plaintext) {
      throw new PhoenixError("decryption failed");
    }

    const payload = JSON.parse(new TextDecoder().decode(plaintext));
    if (payload.path !== env.path) {
      throw new PhoenixError("path mismatch in sealed envelope");
    }
    if (payload.ref !== env.ref) {
      throw new PhoenixError("ref mismatch in sealed envelope");
    }

    return payload.value;
  }

  /**
   * @param {string} method
   * @param {string} path
   * @param {object} [body]
   * @returns {Promise<object>}
   */
  async _request(method, path, body) {
    const url = `${this.server}${path}`;
    const headers = {};

    if (this.token) {
      headers["Authorization"] = `Bearer ${this.token}`;
    }
    if (this._sealPubB64) {
      headers["X-Phoenix-Seal-Key"] = this._sealPubB64;
    }

    const options = {
      method,
      headers,
      signal: AbortSignal.timeout(this.timeout),
    };

    if (body) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }

    let resp;
    try {
      resp = await fetch(url, options);
    } catch (err) {
      throw new PhoenixError(`server unreachable: ${err.message}`);
    }

    const text = await resp.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }

    if (!resp.ok) {
      // Structured denials (docs/denial-codes.md) carry code + detail.
      const msg =
        data && data.code
          ? denialMessage(data.code, data.detail || data.error || "")
          : cleanServerText((data && data.error) || `HTTP ${resp.status}`);
      throw new PhoenixError(msg, resp.status, data);
    }

    return data;
  }
}

module.exports = { PhoenixClient, PhoenixError };

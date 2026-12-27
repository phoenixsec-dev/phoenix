/** Raw fields supplied by the server. Per-ref messages are in errors[ref]. */
export interface Denial {
  readonly code?: string;
  readonly detail?: string;
  readonly next_step?: string;
  readonly remediation?: string;
}

export interface PhoenixError extends Denial {}

export class PhoenixError extends Error {
  status: number;
  constructor(message: string, status?: number, denial?: Denial);
}

export interface ResolveResult {
  values: Record<string, string>;
  errors?: Record<string, string>;
  error_codes?: Record<string, Denial>;
}

export interface PhoenixClientOptions {
  server?: string;
  token?: string;
  timeout?: number;
  sealKeyPath?: string;
}

export class PhoenixClient {
  server: string;
  token: string;
  timeout: number;

  constructor(options?: PhoenixClientOptions);

  setSealKey(path: string): Promise<void>;
  health(): Promise<Record<string, unknown>>;
  resolve(ref: string): Promise<string>;
  resolveBatch(refs: string[]): Promise<ResolveResult>;
}

export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  ISSUER: string;
  ORIGIN: string;
  RP_ID: string;
  RP_NAME: string;
  SETUP_TOKEN?: string;
  API_GROUPS: string;
  SIGNING_KEY: string;
  SIGNING_KEY_NEXT?: string;
  AUTH_LIMIT: RateLimit;
  API_LIMIT: RateLimit;
}

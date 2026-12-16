export const POLAR_ORGANIZATION_ID: string =
  "0af03771-51ce-4256-ba29-fe1d7b72fe35";
export const POLAR_VALIDATE_URL: string =
  "https://api.polar.sh/v1/customer-portal/license-keys/validate";
export const POLAR_CHECKOUT_URL: string =
  "https://buy.polar.sh/polar_cl_ASXiHBiyEUTPol55Zcqq00c0sWGUfqainZOmM1aMi2S";
export const EXTENSION_VERSION = "1.0.1";
export const FREE_PROTECTED_PROJECT_LIMIT = 1;
export const CONTEXT_WINDOW_REFERENCE = 200000;

export const LICENSE_STATE_KEY = "tokguard.licenseState";
export const QUOTA_KILLER_TOKEN_THRESHOLD = 8000;
export const HIGH_TOKEN_WARNING_THRESHOLD = 150000;
export const MAX_TEXT_READ_BYTES = 5 * 1024 * 1024;
export const LARGE_DATA_FILE_BYTES = 50 * 1024;
export const LARGE_DATA_FILE_TOKENS = 2000;
export const MAX_SCANNED_FILES = 15000;

export const AGENT_IGNORE_FILES = [
  ".cursorignore",
  ".aiignore",
  ".geminiignore",
] as const;

export type AgentIgnoreFileName = (typeof AGENT_IGNORE_FILES)[number];

export const SHIELD_BLOCK_START = "# >>> TOKGUARD MANAGED SHIELD >>>";
export const SHIELD_BLOCK_END = "# <<< TOKGUARD MANAGED SHIELD <<<";

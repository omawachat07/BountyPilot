/**
 * Centralized API error parsing and sanitization utilities.
 * Ensures raw objects (e.g. "[object Object]") and internal server paths are never rendered to users.
 */

// Regex patterns to scrub sensitive credentials and filesystem paths from displayed errors
const BEARER_PATTERN = /\bBearer\s+[a-zA-Z0-9_\-.]{12,}/gi;
const JWT_PATTERN = /\beyJ[a-zA-Z0-9_-]{8,}\.eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b/gi;
const WINDOWS_PATH_PATTERN = /\b[A-Za-z]:\\(?:[A-Za-z0-9_.\- ]+\\)+[A-Za-z0-9_.\- ]*/g;
const UNIX_PATH_PATTERN = /\/(?:home|etc|var|usr|Users|opt)\/[a-zA-Z0-9_.\-/]+/g;

export function sanitizeErrorText(text: string): string {
  if (!text) return '';
  return text
    .replace(BEARER_PATTERN, 'Bearer [REDACTED]')
    .replace(JWT_PATTERN, '[REDACTED_JWT]')
    .replace(WINDOWS_PATH_PATTERN, '[internal path]')
    .replace(UNIX_PATH_PATTERN, '[internal path]')
    .trim();
}

/**
 * Safely parse any caught error (Error, string, FastAPI 422 object, etc.) into a clean message.
 * Guaranteed to never return "[object Object]".
 */
export function formatErrorMessage(err: unknown, fallbackMessage = 'An unexpected error occurred while processing your request.'): string {
  if (!err) return fallbackMessage;

  // Case 1: String input
  if (typeof err === 'string') {
    const trimmed = err.trim();
    if (!trimmed || trimmed === '[object Object]') return fallbackMessage;
    return sanitizeErrorText(trimmed);
  }

  // Case 2: Error instance
  if (err instanceof Error) {
    if (err.message && err.message.trim() && err.message.trim() !== '[object Object]') {
      return sanitizeErrorText(err.message.trim());
    }
  }

  // Case 3: Structured API error object
  if (typeof err === 'object' && err !== null) {
    const obj = err as Record<string, unknown>;

    // FastAPI 422 RequestValidationError: detail is an array of error objects
    if (Array.isArray(obj.detail)) {
      const messages = obj.detail
        .map((item: unknown) => {
          if (typeof item === 'string') return item.trim();
          if (item && typeof item === 'object') {
            const loc = (item as any).loc;
            const field = Array.isArray(loc)
              ? loc.filter((s: unknown) => s !== 'body' && typeof s === 'string').join('.')
              : '';
            const msg = (item as any).msg || (item as any).message || 'Invalid value';
            return field ? `${field}: ${msg}` : msg;
          }
          return null;
        })
        .filter((m): m is string => Boolean(m && m !== '[object Object]'));

      if (messages.length > 0) {
        return sanitizeErrorText(messages.join('. '));
      }
    }

    // detail property is a string
    if (typeof obj.detail === 'string' && obj.detail.trim() && obj.detail.trim() !== '[object Object]') {
      return sanitizeErrorText(obj.detail.trim());
    }

    // error property is a string
    if (typeof obj.error === 'string' && obj.error.trim() && obj.error.trim() !== '[object Object]') {
      return sanitizeErrorText(obj.error.trim());
    }

    // message property is a string
    if (typeof obj.message === 'string' && obj.message.trim() && obj.message.trim() !== '[object Object]') {
      return sanitizeErrorText(obj.message.trim());
    }

    // Nested detail object
    if (obj.detail && typeof obj.detail === 'object') {
      return formatErrorMessage(obj.detail, fallbackMessage);
    }
  }

  return fallbackMessage;
}

/**
 * Parse an HTTP Fetch Response into a human-readable error string.
 */
export async function parseErrorResponse(res: Response, defaultMessage: string): Promise<string> {
  try {
    const json = await res.json();
    return formatErrorMessage(json, `${defaultMessage} (HTTP ${res.status})`);
  } catch {
    try {
      const text = await res.text();
      if (text && text.trim() && !text.startsWith('<') && text.trim() !== '[object Object]') {
        return sanitizeErrorText(text.trim());
      }
    } catch {
      // ignore
    }
  }
  return `${defaultMessage} (HTTP ${res.status}: ${res.statusText || 'Request failed'})`;
}

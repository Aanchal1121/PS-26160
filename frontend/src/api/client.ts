export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? "/api/v1";

export class ApiClientError extends Error {
  errorCode: string;
  status: number;

  constructor(message: string, errorCode = "REQUEST_FAILED", status = 500) {
    super(message);
    this.errorCode = errorCode;
    this.status = status;
  }
}

export async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, init);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    let errorCode = "REQUEST_FAILED";
    try {
      const payload = (await response.json()) as {
        message?: string;
        error_code?: string;
        detail?: string;
      };
      if (payload.message) message = payload.message;
      else if (payload.detail) message = payload.detail;
      if (payload.error_code) errorCode = payload.error_code;
    } catch {
      // Non-JSON error body
    }
    throw new ApiClientError(message, errorCode, response.status);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

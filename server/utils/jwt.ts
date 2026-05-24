import jwt from 'jsonwebtoken';
import crypto from 'crypto';

// Use a stable fallback secret so that server restarts do not invalidate active user sessions
const FALLBACK_SECRET = 'shoktinet_fallback_secure_jwt_secret_key_2026';

export interface TokenPayload {
  id: string | number;
  username: string;
  role: string;
}

/**
 * Returns the JWT secret at call-time to ensure dotenv variables have loaded correctly.
 */
function getSecret(): string {
  return process.env.JWT_SECRET || FALLBACK_SECRET;
}

/**
 * Generates a verification JWT token for a given user payload.
 */
export function generateToken(payload: TokenPayload): string {
  try {
    console.log('[JWT] Generating token for payload:', payload);
    return jwt.sign(payload, getSecret(), { expiresIn: '8h' });
  } catch (error) {
    console.error('[JWT] Error during token generation:', error);
    throw new Error('Failed to generate auth token');
  }
}

/**
 * Verifies and decodes a JWT token.
 */
export function verifyToken(token: string): TokenPayload {
  if (!token || token === 'null' || token === 'undefined' || typeof token !== 'string') {
    throw new Error('Access token is empty or malformed.');
  }
  try {
    return jwt.verify(token, getSecret()) as TokenPayload;
  } catch (error) {
    console.error('[JWT] Error verifying token:', error);
    throw error;
  }
}


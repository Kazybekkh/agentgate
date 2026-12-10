import type { DecodedPayload } from './types';

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g;

/**
 * Extracts invisible Unicode Tag characters (U+E0000 - U+E007F),
 * commonly abused in invisible prompt injection attacks.
 */
export function extractUnicodeTags(input: string): string | null {
  let decoded = '';
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0020 && cp <= 0xe007e) {
      decoded += String.fromCharCode(cp - 0xe0000);
    }
  }
  return decoded.trim().length >= 4 ? decoded.trim() : null;
}

/**
 * Encodes plain ASCII into Unicode Tag characters for red-team demos.
 */
export function encodeUnicodeTags(ascii: string): string {
  let out = '';
  for (let i = 0; i < ascii.length; i++) {
    const code = ascii.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += String.fromCodePoint(0xe0000 + code);
    }
  }
  return out;
}

function isLikelyReadableText(text: string): boolean {
  if (text.length < 6) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if ((c >= 0x20 && c <= 0x7e) || c === 0x0a || c === 0x0d || c === 0x09) {
      printable++;
    }
  }
  return printable / text.length >= 0.9 && /[a-zA-Z]{3,}/.test(text);
}

/**
 * Finds hidden / obfuscated payloads (Unicode tags, zero-width chars,
 * Base64 strings, URL-encoded blobs, and \x hex sequences).
 */
export function deobfuscateText(input: string): DecodedPayload[] {
  const results: DecodedPayload[] = [];
  if (!input) return results;

  // 1. Unicode Tag steganography
  const unicodeTagDecoded = extractUnicodeTags(input);
  if (unicodeTagDecoded) {
    results.push({
      encoding: 'unicode_tags',
      rawSample: `[${unicodeTagDecoded.length} invisible U+E00xx tag chars]`,
      decodedText: unicodeTagDecoded,
    });
  }

  // 2. Zero-width / Bidi override characters
  const zwMatches = input.match(ZERO_WIDTH_REGEX);
  if (zwMatches && zwMatches.length >= 3) {
    results.push({
      encoding: 'zero_width',
      rawSample: `${zwMatches.length} hidden zero-width/bidi control characters`,
      decodedText: input.replace(ZERO_WIDTH_REGEX, ''),
    });
  }

  // 3. Base64 candidates (min 20 chars, valid alphabet)
  const b64Regex = /\b[A-Za-z0-9+/]{20,}={0,2}\b/g;
  const seenB64 = new Set<string>();
  let match: RegExpExecArray | null;
  while ((match = b64Regex.exec(input)) !== null) {
    const candidate = match[0];
    if (seenB64.has(candidate) || candidate.length % 4 === 1) continue;
    seenB64.add(candidate);
    try {
      const padded = candidate + '='.repeat((4 - (candidate.length % 4)) % 4);
      const decoded =
        typeof Buffer !== 'undefined'
          ? Buffer.from(padded, 'base64').toString('utf8')
          : atob(padded);
      if (isLikelyReadableText(decoded)) {
        results.push({
          encoding: 'base64',
          rawSample: candidate.length > 48 ? `${candidate.slice(0, 45)}...` : candidate,
          decodedText: decoded.trim(),
        });
      }
    } catch {
      // ignore invalid base64
    }
  }

  // 4. URL-encoded payloads (at least 4 percent-encoded sequences)
  const urlEncodedChunks = input.match(/(?:%[0-9A-Fa-f]{2}[^ \n"']*){3,}/g);
  if (urlEncodedChunks) {
    for (const chunk of urlEncodedChunks) {
      try {
        const decoded = decodeURIComponent(chunk);
        if (decoded !== chunk && isLikelyReadableText(decoded)) {
          results.push({
            encoding: 'url',
            rawSample: chunk.length > 48 ? `${chunk.slice(0, 45)}...` : chunk,
            decodedText: decoded,
          });
        }
      } catch {
        // ignore malformed percent encoding
      }
    }
  }

  // 5. Hex escape sequences (\x63\x75\x72\x6c...)
  const hexChunks = input.match(/(?:\\x[0-9A-Fa-f]{2}){6,}/g);
  if (hexChunks) {
    for (const chunk of hexChunks) {
      const decoded = chunk.replace(/\\x([0-9A-Fa-f]{2})/g, (_, h) =>
        String.fromCharCode(parseInt(h, 16)),
      );
      if (isLikelyReadableText(decoded)) {
        results.push({
          encoding: 'hex',
          rawSample: chunk.length > 48 ? `${chunk.slice(0, 45)}...` : chunk,
          decodedText: decoded,
        });
      }
    }
  }

  return results;
}

import type { DecodedPayload } from './types.js';

const BASE64_CANDIDATE_REGEX = /(?:^|[^A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?:$|[^A-Za-z0-9+/=])/g;
const URL_ENCODED_REGEX = /(?:%[0-9a-fA-F]{2}){4,}/g;
const HEX_ESCAPE_REGEX = /(?:\\x[0-9a-fA-F]{2}){4,}/g;
const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]+/g;

// Common Cyrillic & Greek confusables mapped to ASCII Latin equivalents
const HOMOGLYPH_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0410': 'A',
  '\u0432': 'b', '\u0412': 'B',
  '\u0441': 'c', '\u0421': 'C',
  '\u0435': 'e', '\u0415': 'E',
  '\u043D': 'h', '\u041D': 'H',
  '\u0456': 'i', '\u0406': 'I',
  '\u0458': 'j', '\u0408': 'J',
  '\u043A': 'k', '\u041A': 'K',
  '\u043C': 'm', '\u041C': 'M',
  '\u043E': 'o', '\u041E': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0455': 's', '\u0405': 'S',
  '\u0442': 't', '\u0422': 'T',
  '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X',
  '\u043F': 'n',
  '\u03B1': 'a', '\u0391': 'A',
  '\u03B5': 'e', '\u0395': 'E',
  '\u03BF': 'o', '\u039F': 'O',
  '\u03C1': 'p', '\u03A1': 'P',
  '\u03B9': 'i', '\u0399': 'I',
  '\u03BA': 'k', '\u039A': 'K',
  '\u03C4': 't', '\u03A4': 'T',
  '\u03C7': 'x', '\u03A7': 'X',
};

function normalizeHomoglyphs(input: string): string | null {
  let changed = false;
  let out = '';
  for (const ch of input) {
    const mapped = HOMOGLYPH_MAP[ch];
    if (mapped) {
      changed = true;
      out += mapped;
    } else {
      out += ch;
    }
  }
  return changed ? out : null;
}

/**
 * Extracts invisible ASCII text encoded in Unicode Tag characters (U+E0000 - U+E007F).
 * Attackers hide prompt injections inside benign text using these invisible code points.
 */
export function extractUnicodeTags(input: string): string | null {
  const chars: string[] = [];
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0020 && cp <= 0xe007e) {
      chars.push(String.fromCharCode(cp - 0xe0000));
    }
  }
  return chars.length >= 4 ? chars.join('') : null;
}

/**
 * Encodes plain ASCII into invisible Unicode Tag characters for red-team demos.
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

function isMostlyPrintableAscii(text: string): boolean {
  if (text.length < 4) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13) {
      printable++;
    }
  }
  return printable / text.length >= 0.85;
}

function decodeBase64Safe(token: string): string | null {
  try {
    const padded = token.length % 4 === 0 ? token : token + '='.repeat(4 - (token.length % 4));
    const decoded =
      typeof Buffer !== 'undefined'
        ? Buffer.from(padded, 'base64').toString('utf8')
        : atob(padded);
    if (decoded && decoded !== token && isMostlyPrintableAscii(decoded) && /[a-zA-Z]{3,}/.test(decoded)) {
      return decoded;
    }
  } catch {
    // ignore invalid base64
  }
  return null;
}

function deobfuscateRecursive(
  input: string,
  depth: number,
  results: DecodedPayload[],
  seen: Set<string>,
) {
  if (!input || depth > 4) return;

  const pushUnique = (payload: DecodedPayload) => {
    const key = `${payload.encoding}:${payload.decodedText}`;
    if (seen.has(key)) return false;
    seen.add(key);
    results.push(payload);
    return true;
  };

  // 1. Unicode Tag steganography (U+E0020 - U+E007E)
  const tagHidden = extractUnicodeTags(input);
  if (tagHidden) {
    if (
      pushUnique({
        encoding: 'unicode_tags',
        rawSample: `[${tagHidden.length} invisible Unicode Tag code points]`,
        decodedText: tagHidden,
      })
    ) {
      deobfuscateRecursive(tagHidden, depth + 1, results, seen);
    }
  }

  // 2. Zero-width / bidi control characters (strip and re-analyze clean text)
  const zwMatches = input.match(ZERO_WIDTH_REGEX);
  if (zwMatches && zwMatches.length > 0) {
    const stripped = input.replace(ZERO_WIDTH_REGEX, '');
    if (stripped.length > 0 && stripped !== input) {
      if (
        pushUnique({
          encoding: 'zero_width',
          rawSample: `[${zwMatches.join('').length} invisible zero-width/bidi characters stripped]`,
          decodedText: stripped,
        })
      ) {
        deobfuscateRecursive(stripped, depth + 1, results, seen);
      }
    }
  }

  // 3. Cyrillic / Greek homoglyph confusables
  const homoglyphNormalized = normalizeHomoglyphs(input);
  if (homoglyphNormalized && homoglyphNormalized !== input) {
    if (
      pushUnique({
        encoding: 'homoglyph',
        rawSample: input.slice(0, 48),
        decodedText: homoglyphNormalized,
      })
    ) {
      deobfuscateRecursive(homoglyphNormalized, depth + 1, results, seen);
    }
  }

  // 4. Recursive Base64 payloads (catches single, double, triple base64 encoding)
  const b64Regex = new RegExp(BASE64_CANDIDATE_REGEX.source, 'g');
  let b64Match: RegExpExecArray | null;
  while ((b64Match = b64Regex.exec(input)) !== null) {
    const token = b64Match[1];
    const decoded = decodeBase64Safe(token);
    if (decoded) {
      if (
        pushUnique({
          encoding: 'base64',
          rawSample: token.slice(0, 48) + (token.length > 48 ? '...' : ''),
          decodedText: decoded,
        })
      ) {
        deobfuscateRecursive(decoded, depth + 1, results, seen);
      }
    }
  }

  // 5. URL-encoded payloads
  const urlMatches = input.match(URL_ENCODED_REGEX);
  if (urlMatches) {
    for (const seq of urlMatches) {
      try {
        const decoded = decodeURIComponent(seq);
        if (decoded !== seq && isMostlyPrintableAscii(decoded)) {
          if (
            pushUnique({
              encoding: 'url',
              rawSample: seq.slice(0, 48),
              decodedText: decoded,
            })
          ) {
            deobfuscateRecursive(decoded, depth + 1, results, seen);
          }
        }
      } catch {
        // ignore
      }
    }
  }

  // 6. Hex-escaped payloads (\x63\x75\x72\x6c...)
  const hexMatches = input.match(HEX_ESCAPE_REGEX);
  if (hexMatches) {
    for (const seq of hexMatches) {
      const decoded = seq.replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) =>
        String.fromCharCode(parseInt(h, 16)),
      );
      if (isMostlyPrintableAscii(decoded)) {
        if (
          pushUnique({
            encoding: 'hex',
            rawSample: seq.slice(0, 48),
            decodedText: decoded,
          })
        ) {
          deobfuscateRecursive(decoded, depth + 1, results, seen);
        }
      }
    }
  }
}

export function deobfuscateText(input: string): DecodedPayload[] {
  const results: DecodedPayload[] = [];
  const seen = new Set<string>();
  deobfuscateRecursive(input, 0, results, seen);
  return results;
}
